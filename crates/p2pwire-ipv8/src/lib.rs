//! IPv8's overlay packet framing, as used by Tribler.
//!
//! Tribler has no transport of its own: content discovery, tunnels and the DHT all run over IPv8,
//! which multiplexes many *communities* onto one UDP port by prefixing every packet with a
//! community identity.
//!
//! # The packet
//!
//! ```text
//!  0        1        2                       22  22 23        ...
//!  +--------+--------+-----------------------+---+-----------+
//!  | 0x00   | version|    community_id       |id | body      | signature
//!  +--------+--------+-----------------------+---+-----------+
//!   1 byte   1 byte         20 bytes         1      auth ‖ dist ‖ payload
//! ```
//!
//! `community.py` builds `_prefix = b"\0" + self.version + self.community_id`; the dispatcher reads
//! `msg_id = data[22]` and hands the rest to a handler at **offset 23** - stated outright by
//! `_ez_unpack_auth`'s `unpack_serializable(..., offset=23)`.
//!
//! # All integers are big-endian
//!
//! `serialization.py` builds every packer from a `struct` format beginning `>`: `"H"` is `">H"`,
//! `"Q"` is `">Q"`, `"varlenH"` is `VarLen(">H")`. Nothing here is little-endian.
//!
//! # The prefix is compared, not parsed
//!
//! `if self._prefix != data[:22]` means a packet belonging to another community is *foreign*, not
//! malformed. [`ParsedPacket::matches`] keeps that distinction.
//!
//! # Not implemented
//!
//! Ed25519 signing and verification, the curve25519 key handling, the tunnel and DHT payloads, and
//! the serializer's full format registry - only the four shapes this framing needs.
//!
//! Sources: `ipv8/community.py`, `ipv8/lazy_community.py`, `ipv8/messaging/serialization.py`,
//! `ipv8/messaging/payload_headers.py`, `ipv8/keyvault/` in
//! <https://github.com/Tribler/py-ipv8>.

#![deny(missing_docs)]

use std::fmt;

/// The community id's length: 20 bytes, unhexlified from 40 hex characters.
pub const COMMUNITY_ID_LEN: usize = 20;

/// The prefix's length: the leading zero, the version, and the community id.
pub const PREFIX_LEN: usize = 1 + 1 + COMMUNITY_ID_LEN;

/// The offset of the message id: immediately after the prefix.
pub const MSG_ID_OFFSET: usize = PREFIX_LEN;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a packet could not be built or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ipv8Error {
    /// The buffer is shorter than the prefix plus the message id.
    Truncated,
    /// A length prefix inside the body overruns the body.
    LengthOverrun,
    /// A `varlenH` string is longer than a `uint16` can describe.
    StringTooLong,
    /// The first byte of a prefix is not 0x00.
    MissingLeadingZero,
}

impl fmt::Display for Ipv8Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Ipv8Error::Truncated => {
                write!(f, "the buffer is shorter than {PREFIX_LEN} bytes plus the message id")
            }
            Ipv8Error::LengthOverrun => f.write_str("a length prefix overruns the buffer"),
            Ipv8Error::StringTooLong => {
                f.write_str("a varlenH string must fit in a uint16 length")
            }
            Ipv8Error::MissingLeadingZero => {
                f.write_str("an IPv8 prefix begins with 0x00")
            }
        }
    }
}

impl std::error::Error for Ipv8Error {}

// ---------------------------------------------------------------------------
// the prefix
// ---------------------------------------------------------------------------

/// The 22-byte community prefix: `0x00`, a version, and a 20-byte community id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PacketPrefix {
    /// The first byte, which every IPv8 packet sets to zero.
    pub leading_zero: u8,
    /// `Community.version`, `b"\x02"` in the base class.
    pub version: u8,
    /// `Community.community_id`.
    pub community_id: [u8; COMMUNITY_ID_LEN],
}

impl PacketPrefix {
    /// A prefix with the required leading zero.
    pub fn new(version: u8, community_id: [u8; COMMUNITY_ID_LEN]) -> Self {
        PacketPrefix {
            leading_zero: 0,
            version,
            community_id,
        }
    }

    /// The 22 bytes, whatever [`PacketPrefix::leading_zero`] happens to hold.
    pub fn to_bytes(&self) -> [u8; PREFIX_LEN] {
        let mut out = [0u8; PREFIX_LEN];
        out[0] = self.leading_zero;
        out[1] = self.version;
        out[2..].copy_from_slice(&self.community_id);
        out
    }

    /// The 22 bytes, refusing a prefix that does not begin with zero.
    ///
    /// The zero is what every IPv8 packet carries; a prefix without it would shift the community id
    /// by a byte and be foreign to every peer.
    pub fn to_bytes_checked(&self) -> Result<[u8; PREFIX_LEN], Ipv8Error> {
        if self.leading_zero != 0 {
            return Err(Ipv8Error::MissingLeadingZero);
        }
        Ok(self.to_bytes())
    }

    /// Read a prefix from at least [`PREFIX_LEN`] bytes.
    pub fn from_bytes(buf: &[u8]) -> Result<Self, Ipv8Error> {
        if buf.len() < PREFIX_LEN {
            return Err(Ipv8Error::Truncated);
        }
        let mut community_id = [0u8; COMMUNITY_ID_LEN];
        community_id.copy_from_slice(&buf[2..PREFIX_LEN]);
        Ok(PacketPrefix {
            leading_zero: buf[0],
            version: buf[1],
            community_id,
        })
    }
}

// ---------------------------------------------------------------------------
// packets
// ---------------------------------------------------------------------------

/// A parsed packet, borrowing its body and signature from the input.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedPacket<'a> {
    /// The community prefix this packet belongs to.
    pub prefix: PacketPrefix,
    /// The message id, byte 22.
    pub msg_id: u8,
    /// Everything between the message id and the signature, as given to
    /// [`serialise_packet`]: `auth ‖ dist ‖ payload`.
    pub body: &'a [u8],
    /// The signature, if the packet carried one.
    pub signature: Option<&'a [u8]>,
}

impl<'a> ParsedPacket<'a> {
    /// Whether this packet belongs to `prefix` - the `self._prefix != data[:22]` check.
    ///
    /// A packet for another community is not a malformed packet; it is somebody else's.
    pub fn matches(&self, prefix: &PacketPrefix) -> bool {
        self.prefix == *prefix
    }
}

/// Build a packet: prefix, message id, body, and optionally a signature appended at the end.
///
/// The body is written verbatim - the caller assembles `auth ‖ dist ‖ payload` with
/// [`pack_auth_and_dist`] or its own equivalent - and the signature, when present, is the tail.
pub fn serialise_packet(
    prefix: &PacketPrefix,
    msg_id: u8,
    body: &[u8],
    signature: Option<&[u8]>,
) -> Result<Vec<u8>, Ipv8Error> {
    let mut out = Vec::with_capacity(PREFIX_LEN + 1 + body.len() + signature.map_or(0, |s| s.len()));
    out.extend_from_slice(&prefix.to_bytes());
    out.push(msg_id);
    out.extend_from_slice(body);
    if let Some(sig) = signature {
        out.extend_from_slice(sig);
    }
    Ok(out)
}

/// Parse a packet.
///
/// Without the signing key's length there is no way to tell where the body ends and the signature
/// begins, so this returns everything after the message id as the body and no signature; use
/// [`split_signature`] with the length from the auth block's key when the packet is signed.
pub fn parse_packet(buf: &[u8]) -> Result<ParsedPacket<'_>, Ipv8Error> {
    if buf.len() < MSG_ID_OFFSET + 1 {
        return Err(Ipv8Error::Truncated);
    }
    Ok(ParsedPacket {
        prefix: PacketPrefix::from_bytes(buf)?,
        msg_id: buf[MSG_ID_OFFSET],
        body: &buf[MSG_ID_OFFSET + 1..],
        signature: None,
    })
}

/// Split a signed packet's body from its signature, given the signature's length.
///
/// `_verify_signature` does exactly this: `remainder = data[2 + len(auth.public_key_bin):-signature_length]`
/// and `signature = data[-signature_length:]`. The length comes from the key, so it has to be
/// supplied.
pub fn split_signature(
    body: &[u8],
    signature_len: usize,
) -> Result<(&[u8], &[u8]), Ipv8Error> {
    if body.len() < signature_len {
        return Err(Ipv8Error::Truncated);
    }
    let split = body.len() - signature_len;
    Ok((&body[..split], &body[split..]))
}

// ---------------------------------------------------------------------------
// the body's two fixed headers
// ---------------------------------------------------------------------------

/// A `uint64`, big-endian (`"Q": DefaultStruct(">Q")`).
pub fn put_u64(v: u64) -> [u8; 8] {
    v.to_be_bytes()
}

/// Read a big-endian `uint64`.
pub fn get_u64(buf: &[u8]) -> Result<u64, Ipv8Error> {
    if buf.len() < 8 {
        return Err(Ipv8Error::Truncated);
    }
    Ok(u64::from_be_bytes([
        buf[0], buf[1], buf[2], buf[3], buf[4], buf[5], buf[6], buf[7],
    ]))
}

/// A `varlenH`: a big-endian `uint16` length, then the bytes.
pub fn put_varlen_h(data: &[u8]) -> Result<Vec<u8>, Ipv8Error> {
    if data.len() > u16::MAX as usize {
        return Err(Ipv8Error::StringTooLong);
    }
    let mut out = Vec::with_capacity(2 + data.len());
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    Ok(out)
}

/// Read a `varlenH`, returning the bytes and how many were used.
pub fn get_varlen_h(buf: &[u8]) -> Result<(&[u8], usize), Ipv8Error> {
    if buf.len() < 2 {
        return Err(Ipv8Error::Truncated);
    }
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return Err(Ipv8Error::LengthOverrun);
    }
    Ok((&buf[2..2 + len], 2 + len))
}

/// Assemble `BinMemberAuthenticationPayload ‖ GlobalTimeDistributionPayload ‖ payload`.
///
/// The auth block is a `varlenH` public key and the distribution block is a `Q` Lamport stamp. The
/// payload follows at a position that **depends on the key's length**, which is why a parser cannot
/// use a fixed offset for it.
pub fn pack_auth_and_dist(
    public_key: &[u8],
    global_time: u64,
    payload: &[u8],
) -> Result<Vec<u8>, Ipv8Error> {
    let mut out = put_varlen_h(public_key)?;
    out.extend_from_slice(&put_u64(global_time));
    out.extend_from_slice(payload);
    Ok(out)
}

/// The three fields an IPv8 body opens with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthAndDist<'a> {
    /// The auth block's public key.
    pub public_key: &'a [u8],
    /// The distribution block's Lamport stamp.
    pub global_time: u64,
    /// Everything after the stamp - the message payload and, if signed, a trailing signature.
    pub payload: &'a [u8],
    /// How many bytes of the input these fields used.
    pub used: usize,
}

/// Split an auth-and-dist body.
///
/// `payload` is everything after the distribution stamp; how much of it belongs to the message and
/// how much to a trailing signature is the caller's business, since only the key's signature length
/// says.
pub fn unpack_auth_and_dist(buf: &[u8]) -> Result<AuthAndDist<'_>, Ipv8Error> {
    let (public_key, key_used) = get_varlen_h(buf)?;
    let after_key = &buf[key_used..];
    let global_time = get_u64(after_key)?;
    let payload = &after_key[8..];
    Ok(AuthAndDist {
        public_key,
        global_time,
        payload,
        used: key_used + 8 + payload.len(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_packet_round_trips() {
        let prefix = PacketPrefix::new(2, [9u8; COMMUNITY_ID_LEN]);
        let p = serialise_packet(&prefix, 246, b"body", None).unwrap();
        let parsed = parse_packet(&p).unwrap();
        assert_eq!(parsed.msg_id, 246);
        assert_eq!(parsed.body, b"body");
        assert!(parsed.matches(&prefix));
    }
}
