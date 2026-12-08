//! IPFS Bitswap: a content-addressed block exchange protocol.
//!
//! # Framing
//!
//! "All protocol messages sent over a stream are prefixed with the message length in bytes,
//! encoded as an unsigned variable length integer as defined by the multiformats unsigned-varint
//! spec." That is LEB128 - seven bits per byte, low group first, the high bit set while more
//! follow - and it is the same integer encoding `p2pwire-hypercore` uses, which is why the ladder
//! below looks familiar.
//!
//! # The two hard limits
//!
//! The spec states them as *MUST*s, so they are refusals on both the encode and the decode side:
//! a message at most 4 MiB, a block at most 2 MiB. A crate that will happily send a 3 MiB block
//! produces data that many peers cannot accept, and finding that out at the receiving end is much
//! worse than finding it out here.
//!
//! # Versions
//!
//! 1.0.0 carries bare `blocks`; 1.1.0 adds a `payload` of CID-prefix+data pairs; 1.2.0 adds
//! `Have`/`DontHave`. This crate models 1.0.0's `blocks` field **and** 1.2.0's want types, and
//! documents the 1.1.0 payload difference rather than conflating the two: a `blocks` entry has no
//! prefix, so a receiver must know the CID it asked for.
//!
//! # Source
//!
//! <https://specs.ipfs.tech/bitswap-protocol/>.

#![deny(missing_docs)]

use std::fmt;

/// The 1.0.0 libp2p protocol id.
pub const PROTOCOL_V1_0_0: &str = "/ipfs/bitswap/1.0.0";
/// The 1.1.0 libp2p protocol id.
pub const PROTOCOL_V1_1_0: &str = "/ipfs/bitswap/1.1.0";
/// The 1.2.0 libp2p protocol id.
pub const PROTOCOL_V1_2_0: &str = "/ipfs/bitswap/1.2.0";

/// "All protocol messages MUST be less than or equal to 4MiB in size."
pub const MAX_MESSAGE: usize = 4 * 1024 * 1024;

/// "Bitswap implementations MUST support sending and receiving individual blocks of sizes less
/// than or equal to 2MiB."
pub const MAX_BLOCK: usize = 2 * 1024 * 1024;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a Bitswap message could not be read or written.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BitswapError {
    /// The message exceeds [`MAX_MESSAGE`].
    MessageTooLarge,
    /// A block exceeds [`MAX_BLOCK`]; carries its length.
    BlockTooLarge(usize),
    /// The buffer ended before the message did.
    Truncated {
        /// Bytes needed.
        want: usize,
        /// Bytes present.
        got: usize,
    },
    /// A varint was malformed, overlong or non-canonical.
    BadVarint,
    /// A protobuf tag had field number zero.
    ZeroFieldNumber,
    /// A protobuf wire type this crate does not implement.
    UnsupportedWireType(u8),
}

impl fmt::Display for BitswapError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            BitswapError::MessageTooLarge => {
                write!(f, "a message must be at most {MAX_MESSAGE} bytes")
            }
            BitswapError::BlockTooLarge(n) => {
                write!(f, "a {n}-byte block exceeds the {MAX_BLOCK}-byte limit")
            }
            BitswapError::Truncated { want, got } => {
                write!(f, "truncated: needed {want} bytes, got {got}")
            }
            BitswapError::BadVarint => write!(f, "malformed, overlong or non-canonical varint"),
            BitswapError::ZeroFieldNumber => write!(f, "protobuf field number 0 is invalid"),
            BitswapError::UnsupportedWireType(w) => {
                write!(f, "unsupported protobuf wire type {w}")
            }
        }
    }
}

impl std::error::Error for BitswapError {}

// ---------------------------------------------------------------------------
// multiformats unsigned varints
// ---------------------------------------------------------------------------

/// Encode a multiformats unsigned varint (LEB128, low group first).
pub fn varint_encode(mut v: u64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (v & 0x7f) as u8;
        v >>= 7;
        if v == 0 {
            out.push(byte);
            break;
        }
        out.push(byte | 0x80);
    }
    out
}

/// Decode a multiformats unsigned varint, refusing non-canonical and overlong forms.
pub fn varint_decode(buf: &[u8]) -> Result<(u64, usize), BitswapError> {
    let mut result = 0u64;
    let mut shift = 0u32;
    for (i, &b) in buf.iter().enumerate() {
        if i >= 10 {
            return Err(BitswapError::BadVarint);
        }
        let low = (b & 0x7f) as u64;
        if i == 9 && low > 1 {
            return Err(BitswapError::BadVarint);
        }
        result |= low << shift;
        if b & 0x80 == 0 {
            // The encoding must be the shortest one: a final zero group that contributes nothing
            // makes the byte string non-canonical.
            if i > 0 && low == 0 {
                return Err(BitswapError::BadVarint);
            }
            return Ok((result, i + 1));
        }
        shift += 7;
    }
    Err(BitswapError::BadVarint)
}

// ---------------------------------------------------------------------------
// the wantlist
// ---------------------------------------------------------------------------

/// What a want entry is asking for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(i32)]
pub enum WantType {
    /// Send the block itself.
    Block = 0,
    /// Send a `Have` if you have it, and a `DontHave` if you do not and `send_dont_have` is set.
    Have = 1,
}

/// One wantlist entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// The block key: a CIDv0 or CIDv1 in its binary form.
    pub block: Vec<u8>,
    /// Relative priority, normalised; the default is 1.
    pub priority: i32,
    /// Whether this revokes an earlier entry for the same block.
    pub cancel: bool,
    /// Block or Have.
    pub want_type: WantType,
    /// Whether the sender wants an explicit `DontHave` for this block.
    pub send_dont_have: bool,
}

/// A set of wants, flagged as either complete or a delta.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wantlist {
    /// The entries, in order.
    pub entries: Vec<Entry>,
    /// Whether this is the sender's COMPLETE wantlist rather than a delta.
    ///
    /// Load-bearing: a peer that receives `full = true` discards everything it knew about the
    /// sender's wants, and one that receives `full = false` merges. Getting it backwards loses
    /// outstanding wants or resurrects cancelled ones.
    pub full: bool,
}

impl Wantlist {
    /// An empty delta, which is the common case for a response.
    pub fn delta() -> Self {
        Wantlist {
            entries: Vec::new(),
            full: false,
        }
    }

    /// An empty complete wantlist.
    pub fn full() -> Self {
        Wantlist {
            entries: Vec::new(),
            full: true,
        }
    }

    /// Ask for a block.
    pub fn want(&mut self, block: &[u8], priority: i32) {
        self.entries.push(Entry {
            block: block.to_vec(),
            priority,
            cancel: false,
            want_type: WantType::Block,
            send_dont_have: false,
        });
    }

    /// Ask whether a peer has a block.
    pub fn have(&mut self, block: &[u8]) {
        self.entries.push(Entry {
            block: block.to_vec(),
            priority: 1,
            cancel: false,
            want_type: WantType::Have,
            send_dont_have: false,
        });
    }

    /// Revoke an earlier want.
    pub fn cancel(&mut self, block: &[u8]) {
        self.entries.push(Entry {
            block: block.to_vec(),
            priority: 1,
            cancel: true,
            want_type: WantType::Block,
            send_dont_have: false,
        });
    }
}

// ---------------------------------------------------------------------------
// the message
// ---------------------------------------------------------------------------

/// One Bitswap message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The wantlist, or `None` when this message carries only blocks.
    pub wantlist: Option<Wantlist>,
    /// The blocks, in 1.0.0's bare-bytes form.
    pub blocks: Vec<Vec<u8>>,
}

impl Message {
    /// A message that tells a peer this crate does not have a block.
    ///
    /// A `DontHave` is a wantlist entry with `want_type = Have` and `cancel = true`, not an empty
    /// block: an empty block would hash to the empty digest and could be stored as real data.
    pub fn new_dont_have(blocks: &[Vec<u8>]) -> Self {
        let mut wl = Wantlist::delta();
        for b in blocks {
            wl.entries.push(Entry {
                block: b.clone(),
                priority: 1,
                cancel: true,
                want_type: WantType::Have,
                send_dont_have: false,
            });
        }
        Message {
            wantlist: Some(wl),
            blocks: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// protobuf encoding of the message
// ---------------------------------------------------------------------------

const WIRE_VARINT: u8 = 0;
const WIRE_LEN: u8 = 2;

fn put_varint_field(out: &mut Vec<u8>, field: u32, v: u64) {
    out.extend_from_slice(&varint_encode(((field as u64) << 3) | WIRE_VARINT as u64));
    out.extend_from_slice(&varint_encode(v));
}

fn put_bytes_field(out: &mut Vec<u8>, field: u32, bytes: &[u8]) {
    out.extend_from_slice(&varint_encode(((field as u64) << 3) | WIRE_LEN as u64));
    out.extend_from_slice(&varint_encode(bytes.len() as u64));
    out.extend_from_slice(bytes);
}

fn encode_entry(e: &Entry) -> Vec<u8> {
    let mut out = Vec::new();
    put_bytes_field(&mut out, 1, &e.block);
    // proto3 omits default-valued scalars; priority defaults to 1 per the spec, but 1 is not the
    // proto3 zero, so a priority of 1 IS written. Only priority 0 and the defaults are omitted.
    if e.priority != 0 {
        put_varint_field(&mut out, 2, e.priority as u64);
    }
    if e.cancel {
        put_varint_field(&mut out, 3, 1);
    }
    if e.want_type != WantType::Block {
        put_varint_field(&mut out, 4, e.want_type as u64);
    }
    if e.send_dont_have {
        put_varint_field(&mut out, 5, 1);
    }
    out
}

fn encode_wantlist(wl: &Wantlist) -> Vec<u8> {
    let mut out = Vec::new();
    for e in &wl.entries {
        put_bytes_field(&mut out, 1, &encode_entry(e));
    }
    if wl.full {
        put_varint_field(&mut out, 2, 1);
    }
    out
}

/// Encode the protobuf body of a message.
pub fn encode_body(msg: &Message) -> Vec<u8> {
    let mut out = Vec::new();
    if let Some(wl) = &msg.wantlist {
        put_bytes_field(&mut out, 1, &encode_wantlist(wl));
    }
    for b in &msg.blocks {
        put_bytes_field(&mut out, 2, b);
    }
    out
}

/// Frame a message: the varint length, then the protobuf body.
///
/// Refuses a message above [`MAX_MESSAGE`] and a block above [`MAX_BLOCK`], both of which the
/// spec states as MUSTs.
pub fn frame(msg: &Message) -> Result<Vec<u8>, BitswapError> {
    for b in &msg.blocks {
        if b.len() > MAX_BLOCK {
            return Err(BitswapError::BlockTooLarge(b.len()));
        }
    }
    let body = encode_body(msg);
    if body.len() > MAX_MESSAGE {
        return Err(BitswapError::MessageTooLarge);
    }
    let mut out = varint_encode(body.len() as u64);
    out.extend_from_slice(&body);
    Ok(out)
}

impl Message {
    /// Decode one framed message, returning it and the bytes consumed.
    pub fn decode_framed(buf: &[u8]) -> Result<(Self, usize), BitswapError> {
        let (len, hdr) = varint_decode(buf)?;
        let len = len as usize;
        if len > MAX_MESSAGE {
            return Err(BitswapError::MessageTooLarge);
        }
        if buf.len() - hdr < len {
            return Err(BitswapError::Truncated {
                want: hdr + len,
                got: buf.len(),
            });
        }
        let body = &buf[hdr..hdr + len];
        let msg = decode_body(body)?;
        Ok((msg, hdr + len))
    }
}

fn read_varint_field(buf: &[u8], pos: &mut usize) -> Result<u64, BitswapError> {
    let (v, used) = varint_decode(&buf[*pos..])?;
    *pos += used;
    Ok(v)
}

fn decode_body(buf: &[u8]) -> Result<Message, BitswapError> {
    let mut wantlist = None;
    let mut blocks = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint_field(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        if field == 0 {
            return Err(BitswapError::ZeroFieldNumber);
        }
        match wire {
            WIRE_VARINT => {
                let _ = read_varint_field(buf, &mut pos)?;
            }
            WIRE_LEN => {
                let len = read_varint_field(buf, &mut pos)? as usize;
                if buf.len() - pos < len {
                    return Err(BitswapError::Truncated {
                        want: pos + len,
                        got: buf.len(),
                    });
                }
                let bytes = &buf[pos..pos + len];
                pos += len;
                match field {
                    1 => wantlist = Some(decode_wantlist(bytes)?),
                    2 => {
                        if bytes.len() > MAX_BLOCK {
                            return Err(BitswapError::BlockTooLarge(bytes.len()));
                        }
                        blocks.push(bytes.to_vec());
                    }
                    _ => {}
                }
            }
            other => return Err(BitswapError::UnsupportedWireType(other)),
        }
    }
    Ok(Message { wantlist, blocks })
}

fn decode_wantlist(buf: &[u8]) -> Result<Wantlist, BitswapError> {
    let mut entries = Vec::new();
    let mut full = false;
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint_field(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, WIRE_LEN) => {
                let len = read_varint_field(buf, &mut pos)? as usize;
                if buf.len() - pos < len {
                    return Err(BitswapError::Truncated {
                        want: pos + len,
                        got: buf.len(),
                    });
                }
                entries.push(decode_entry(&buf[pos..pos + len])?);
                pos += len;
            }
            (2, WIRE_VARINT) => {
                full = read_varint_field(buf, &mut pos)? != 0;
            }
            (_, WIRE_VARINT) => {
                let _ = read_varint_field(buf, &mut pos)?;
            }
            (_, other) => return Err(BitswapError::UnsupportedWireType(other)),
        }
    }
    Ok(Wantlist { entries, full })
}

fn decode_entry(buf: &[u8]) -> Result<Entry, BitswapError> {
    let mut block = Vec::new();
    let mut priority = 1i32;
    let mut cancel = false;
    let mut want_type = WantType::Block;
    let mut send_dont_have = false;
    let mut pos = 0usize;
    while pos < buf.len() {
        let tag = read_varint_field(buf, &mut pos)?;
        let field = (tag >> 3) as u32;
        let wire = (tag & 7) as u8;
        match (field, wire) {
            (1, WIRE_LEN) => {
                let len = read_varint_field(buf, &mut pos)? as usize;
                if buf.len() - pos < len {
                    return Err(BitswapError::Truncated {
                        want: pos + len,
                        got: buf.len(),
                    });
                }
                block = buf[pos..pos + len].to_vec();
                pos += len;
            }
            (f, WIRE_VARINT) => {
                let v = read_varint_field(buf, &mut pos)?;
                match f {
                    2 => priority = v as i32,
                    3 => cancel = v != 0,
                    4 => {
                        want_type = if v == 1 {
                            WantType::Have
                        } else {
                            WantType::Block
                        }
                    }
                    5 => send_dont_have = v != 0,
                    _ => {}
                }
            }
            (_, other) => return Err(BitswapError::UnsupportedWireType(other)),
        }
    }
    Ok(Entry {
        block,
        priority,
        cancel,
        want_type,
        send_dont_have,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_message_round_trips() {
        let mut wl = Wantlist::delta();
        wl.want(b"cid", 3);
        let m = Message {
            wantlist: Some(wl),
            blocks: vec![b"data".to_vec()],
        };
        let wire = frame(&m).unwrap();
        let (back, used) = Message::decode_framed(&wire).unwrap();
        assert_eq!(back, m);
        assert_eq!(used, wire.len());
    }
}
