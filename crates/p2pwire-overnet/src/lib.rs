//! Overnet's wire format, transcribed from MLDonkey's
//! `src/networks/donkey/donkeyProtoOvernet.ml` (the `ygrek/mldonkey` mirror).
//!
//! There is no Overnet specification. The protocol was described by its
//! implementation, and MLDonkey is the only reachable implementation, so the
//! three lines below are the whole normative statement of the framing:
//!
//! ```text
//! let udp_send sock ip port ping msg =
//!   Buffer.reset udp_buf;
//!   buf_int8 udp_buf 227;
//!   write udp_buf msg;
//! ```
//! ```text
//! if len < 2 || int_of_char pbuf.[0] <> 227 then   (* unknown UDP packet *)
//! else
//!   let t = parse ip port (int_of_char pbuf.[1]) (String.sub pbuf 2 (len-2)) in
//! ```
//!
//! A datagram is `<0xE3><opcode><body>`, the opcode is one byte, and `parse`
//! reads fixed offsets into the body — offset 0 is the body's own start, not the
//! datagram's. The debug line in `udp_send` confirms the reading: it prints
//! `get_uint8 s 1` as "op".
//!
//! Every integer comes from `src/utils/net/littleEndian.ml`, so all of them are
//! little-endian, and `get_int16` is `c1 lor (c2 lsl 8)` — **unsigned** despite
//! its name, so a port of 40000 round-trips as 40000.
//!
//! Three facts in the reference are easy to normalise away and must not be:
//!
//! 1. **The peer count width is per-message.** Opcode 11 (`ConnectReply`) uses
//!    `buf_list16`, a u16 LE prefix; opcode 15 (`SearchReply`) uses `buf_list8`,
//!    a single byte. The elements are the same 23-byte records.
//! 2. **The kind byte is written but never trusted.** `buf_peer` emits
//!    `md4, ip, int16 port, int8 kind`; `get_peer` reads only the first 22 bytes
//!    and hardcodes `peer_kind = 3`, with the `kind` read commented out in
//!    `get_peer` and in the opcode 10 and 12 cases. A decoder that believes the
//!    received kind disagrees with every MLDonkey on the network — this crate
//!    therefore preserves whatever byte arrived rather than inventing 3, and
//!    documents the divergence instead of hiding it.
//! 3. **Byte 227 is transport-scoped.** `donkeyMftp.read_request` asserts the
//!    same `227` as the first byte of the ed2k *TCP* file-transfer request and
//!    follows it with a u32 LE length, so the magic alone does not identify
//!    Overnet; the transport does.
//!
//! Where this crate is deliberately stricter than the reference: a body longer
//! than its modelled layout is refused (`TrailingBytes`) instead of ignored.
//! MLDonkey reads fixed offsets and drops the rest, which silently accepts a
//! version it does not understand; refusing keeps a half-understood packet from
//! being presented as a decoded one.

#![forbid(unsafe_code)]

/// The eDonkey UDP packet type that carries an Overnet message: `buf_int8 227`.
pub const ENVELOPE_MAGIC: u8 = 0xE3;

/// `buf_int8 227` followed by `buf_int8 opcode`.
pub const ENVELOPE_LEN: usize = 2;

/// `buf_md4` + `buf_ip` + `buf_int16` + `buf_int8`.
pub const PEER_LEN: usize = 23;

/// The largest peer count a `buf_list8` can express.
pub const MAX_LIST8: usize = 255;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OvernetError {
    /// `pbuf.[0] <> 227`: MLDonkey logs "Received unknown UDP packet" and stops.
    BadMagic { got: u8 },
    /// A read ran past the end of the buffer.
    Truncated { need: usize, got: usize },
    /// `parse` has no case for this opcode.
    UnknownOpcode(u8),
    /// The body is longer than the layout for its opcode.
    TrailingBytes { extra: usize },
    /// A peer list that `buf_list8` cannot express.
    PeerCountOverflow { max: usize, got: usize },
}

impl core::fmt::Display for OvernetError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            OvernetError::BadMagic { got } => {
                write!(f, "not an Overnet datagram: first byte is {got:#04X}, expected 0xE3")
            }
            OvernetError::Truncated { need, got } => {
                write!(f, "truncated: need {need} bytes, have {got}")
            }
            OvernetError::UnknownOpcode(o) => write!(f, "no MLDonkey case for opcode {o}"),
            OvernetError::TrailingBytes { extra } => {
                write!(f, "{extra} byte(s) past the end of this message's layout")
            }
            OvernetError::PeerCountOverflow { max, got } => {
                write!(f, "a u8 count holds at most {max} peers, {got} offered")
            }
        }
    }
}

impl std::error::Error for OvernetError {}

type Result<T> = core::result::Result<T, OvernetError>;

/// Split a UDP datagram into its opcode and body.
///
/// Mirrors `if len < 2 || int_of_char pbuf.[0] <> 227`: both halves are refused
/// before the opcode is looked at.
pub fn envelope(buf: &[u8]) -> Result<(u8, &[u8])> {
    if buf.len() < ENVELOPE_LEN {
        return Err(OvernetError::Truncated { need: ENVELOPE_LEN, got: buf.len() });
    }
    if buf[0] != ENVELOPE_MAGIC {
        return Err(OvernetError::BadMagic { got: buf[0] });
    }
    Ok((buf[1], &buf[ENVELOPE_LEN..]))
}

/// Wrap an already-encoded message (opcode first) in the `0xE3` envelope.
pub fn frame(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + message.len());
    out.push(ENVELOPE_MAGIC);
    out.extend_from_slice(message);
    out
}

/// A 23-byte peer record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Peer {
    pub md4: [u8; 16],
    pub ip: [u8; 4],
    pub port: u16,
    /// Written by `buf_peer`, ignored by `get_peer`. Preserved, not normalised.
    pub kind: u8,
}

impl Peer {
    pub fn read(s: &[u8], pos: usize) -> Result<Self> {
        if s.len() < pos + PEER_LEN {
            return Err(OvernetError::Truncated { need: pos + PEER_LEN, got: s.len() });
        }
        let mut md4 = [0u8; 16];
        md4.copy_from_slice(&s[pos..pos + 16]);
        let mut ip = [0u8; 4];
        ip.copy_from_slice(&s[pos + 16..pos + 20]);
        let port = u16::from_le_bytes([s[pos + 20], s[pos + 21]]);
        Ok(Peer { md4, ip, port, kind: s[pos + 22] })
    }

    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&self.md4);
        out.extend_from_slice(&self.ip);
        out.extend_from_slice(&self.port.to_le_bytes());
        out.push(self.kind);
    }
}

/// One decoded Overnet message, with the opcode that carries it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Message {
    /// opcode 10 — `OvernetConnect`
    Connect(Peer),
    /// opcode 11 — `OvernetConnectReply`, `buf_list16`
    ConnectReply(Vec<Peer>),
    /// opcode 12 — `OvernetPublicize`
    Publicize(Peer),
    /// opcode 13 — `OvernetPublicized`, no body
    Publicized,
    /// opcode 14 — `OvernetSearch`: `int8 kind, md4`
    Search { kind: u8, md4: [u8; 16] },
    /// opcode 15 — `OvernetSearchReply`, `buf_list8`
    SearchReply { md4: [u8; 16], peers: Vec<Peer> },
    /// opcode 16 — `OvernetGetSearchResults`: `md4, int8 0, int16 min, int16 max`
    GetSearchResults { md4: [u8; 16], kind: u8, min: u16, max: u16 },
    /// opcode 18 — `OvernetNoResult`: `md4`
    NoResult([u8; 16]),
    /// opcode 20 — `OvernetPublished`: `md4`
    Published([u8; 16]),
    /// opcode 21 — `OvernetUnknown21`: a bare peer
    Unknown21(Peer),
    /// opcode 24 — `OvernetFirewallConnection`: `md4, int16 port`
    FirewallConnection { md4: [u8; 16], port: u16 },
    /// opcode 25 — `OvernetFirewallConnectionACK`: `md4`
    FirewallConnectionAck([u8; 16]),
    /// opcode 26 — `OvernetFirewallConnectionNACK`: `md4`
    FirewallConnectionNack([u8; 16]),
    /// opcode 27 — `OvernetGetMyIP`: `int16 port`
    GetMyIp { port: u16 },
    /// opcode 28 — `OvernetGetMyIPResult`: `ip`
    GetMyIpResult { ip: [u8; 4] },
    /// opcode 29 — `OvernetGetMyIPDone`, no body
    GetMyIpDone,
    /// opcode 33 — `OvernetPeerNotFound`: a bare peer
    PeerNotFound(Peer),
    /// Opcodes 17 and 19 append an emule tag list (`buf_tags` in
    /// `donkeyMftp.ml`) after the md4s. No tag codec exists in this workspace,
    /// so the bytes are preserved verbatim rather than half-parsed; see
    /// `tests/claims.rs` for the UNVERIFIED marker.
    TagBodiesUnsupported { opcode: u8, body: Vec<u8> },
}

/// The opcode byte each message is written with (`write` starts every case with
/// `buf_int8 buf opcode`).
pub fn opcode_of(m: &Message) -> u8 {
    match m {
        Message::Connect(_) => 10,
        Message::ConnectReply(_) => 11,
        Message::Publicize(_) => 12,
        Message::Publicized => 13,
        Message::Search { .. } => 14,
        Message::SearchReply { .. } => 15,
        Message::GetSearchResults { .. } => 16,
        Message::TagBodiesUnsupported { opcode, .. } => *opcode,
        Message::NoResult(_) => 18,
        Message::Published(_) => 20,
        Message::Unknown21(_) => 21,
        Message::FirewallConnection { .. } => 24,
        Message::FirewallConnectionAck(_) => 25,
        Message::FirewallConnectionNack(_) => 26,
        Message::GetMyIp { .. } => 27,
        Message::GetMyIpResult { .. } => 28,
        Message::GetMyIpDone => 29,
        Message::PeerNotFound(_) => 33,
    }
}

fn u16_at(s: &[u8], pos: usize) -> Result<u16> {
    if s.len() < pos + 2 {
        return Err(OvernetError::Truncated { need: pos + 2, got: s.len() });
    }
    Ok(u16::from_le_bytes([s[pos], s[pos + 1]]))
}

fn u8_at(s: &[u8], pos: usize) -> Result<u8> {
    if s.len() < pos + 1 {
        return Err(OvernetError::Truncated { need: pos + 1, got: s.len() });
    }
    Ok(s[pos])
}

fn md4_at(s: &[u8], pos: usize) -> Result<[u8; 16]> {
    if s.len() < pos + 16 {
        return Err(OvernetError::Truncated { need: pos + 16, got: s.len() });
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&s[pos..pos + 16]);
    Ok(out)
}

/// Refuse a body that runs past `expected` — the strictness this crate adds on
/// top of MLDonkey's fixed-offset reads.
fn exact(s: &[u8], expected: usize) -> Result<()> {
    if s.len() < expected {
        return Err(OvernetError::Truncated { need: expected, got: s.len() });
    }
    if s.len() > expected {
        return Err(OvernetError::TrailingBytes { extra: s.len() - expected });
    }
    Ok(())
}

/// Decode a whole UDP datagram, envelope included.
pub fn decode_datagram(buf: &[u8]) -> Result<Message> {
    let (opcode, body) = envelope(buf)?;
    decode_body(opcode, body)
}

/// Decode an Overnet message body, given the opcode from `pbuf.[1]`.
pub fn decode_body(opcode: u8, s: &[u8]) -> Result<Message> {
    match opcode {
        10 => {
            exact(s, PEER_LEN)?;
            Ok(Message::Connect(Peer::read(s, 0)?))
        }
        11 => {
            let count = u16_at(s, 0)? as usize;
            let need = 2 + count * PEER_LEN;
            exact(s, need)?;
            let mut peers = Vec::with_capacity(count);
            for i in 0..count {
                peers.push(Peer::read(s, 2 + i * PEER_LEN)?);
            }
            Ok(Message::ConnectReply(peers))
        }
        12 => {
            exact(s, PEER_LEN)?;
            Ok(Message::Publicize(Peer::read(s, 0)?))
        }
        13 => {
            exact(s, 0)?;
            Ok(Message::Publicized)
        }
        14 => {
            exact(s, 17)?;
            Ok(Message::Search { kind: s[0], md4: md4_at(s, 1)? })
        }
        15 => {
            let md4 = md4_at(s, 0)?;
            let count = u8_at(s, 16)? as usize;
            let need = 17 + count * PEER_LEN;
            exact(s, need)?;
            let mut peers = Vec::with_capacity(count);
            for i in 0..count {
                peers.push(Peer::read(s, 17 + i * PEER_LEN)?);
            }
            Ok(Message::SearchReply { md4, peers })
        }
        16 => {
            exact(s, 21)?;
            Ok(Message::GetSearchResults {
                md4: md4_at(s, 0)?,
                kind: s[16],
                min: u16_at(s, 17)?,
                max: u16_at(s, 19)?,
            })
        }
        17 | 19 => {
            // The md4s are modelled; the tag list after them is not.
            md4_at(s, 0)?;
            Ok(Message::TagBodiesUnsupported { opcode, body: s.to_vec() })
        }
        18 => {
            exact(s, 16)?;
            Ok(Message::NoResult(md4_at(s, 0)?))
        }
        20 => {
            exact(s, 16)?;
            Ok(Message::Published(md4_at(s, 0)?))
        }
        21 => {
            exact(s, PEER_LEN)?;
            Ok(Message::Unknown21(Peer::read(s, 0)?))
        }
        24 => {
            exact(s, 18)?;
            Ok(Message::FirewallConnection { md4: md4_at(s, 0)?, port: u16_at(s, 16)? })
        }
        25 => {
            exact(s, 16)?;
            Ok(Message::FirewallConnectionAck(md4_at(s, 0)?))
        }
        26 => {
            exact(s, 16)?;
            Ok(Message::FirewallConnectionNack(md4_at(s, 0)?))
        }
        27 => {
            exact(s, 2)?;
            Ok(Message::GetMyIp { port: u16_at(s, 0)? })
        }
        28 => {
            exact(s, 4)?;
            Ok(Message::GetMyIpResult { ip: [s[0], s[1], s[2], s[3]] })
        }
        29 => {
            exact(s, 0)?;
            Ok(Message::GetMyIpDone)
        }
        33 => {
            exact(s, PEER_LEN)?;
            Ok(Message::PeerNotFound(Peer::read(s, 0)?))
        }
        other => Err(OvernetError::UnknownOpcode(other)),
    }
}

/// Encode a message body, without the envelope.
pub fn encode_body(m: &Message) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    match m {
        Message::Connect(p) | Message::Publicize(p) => p.write(&mut out),
        Message::ConnectReply(peers) => {
            if peers.len() > u16::MAX as usize {
                return Err(OvernetError::PeerCountOverflow { max: u16::MAX as usize, got: peers.len() });
            }
            out.extend_from_slice(&(peers.len() as u16).to_le_bytes());
            for p in peers {
                p.write(&mut out);
            }
        }
        Message::Publicized | Message::GetMyIpDone => {}
        Message::Search { kind, md4 } => {
            out.push(*kind);
            out.extend_from_slice(md4);
        }
        Message::SearchReply { md4, peers } => {
            if peers.len() > MAX_LIST8 {
                return Err(OvernetError::PeerCountOverflow { max: MAX_LIST8, got: peers.len() });
            }
            out.extend_from_slice(md4);
            out.push(peers.len() as u8);
            for p in peers {
                p.write(&mut out);
            }
        }
        Message::GetSearchResults { md4, kind, min, max } => {
            out.extend_from_slice(md4);
            out.push(*kind);
            out.extend_from_slice(&min.to_le_bytes());
            out.extend_from_slice(&max.to_le_bytes());
        }
        Message::NoResult(md4) | Message::Published(md4) => out.extend_from_slice(md4),
        Message::Unknown21(p) | Message::PeerNotFound(p) => p.write(&mut out),
        Message::FirewallConnection { md4, port } => {
            out.extend_from_slice(md4);
            out.extend_from_slice(&port.to_le_bytes());
        }
        Message::FirewallConnectionAck(md4) | Message::FirewallConnectionNack(md4) => {
            out.extend_from_slice(md4)
        }
        Message::GetMyIp { port } => out.extend_from_slice(&port.to_le_bytes()),
        Message::GetMyIpResult { ip } => out.extend_from_slice(ip),
        Message::TagBodiesUnsupported { body, .. } => out.extend_from_slice(body),
    }
    Ok(out)
}

/// Encode a whole UDP datagram: `0xE3, opcode, body`.
pub fn encode_datagram(m: &Message) -> Vec<u8> {
    let body = encode_body(m).unwrap_or_default();
    let mut framed = Vec::with_capacity(1 + body.len());
    framed.push(opcode_of(m));
    framed.extend_from_slice(&body);
    frame(&framed)
}
