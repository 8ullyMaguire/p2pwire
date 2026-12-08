//! Hypercore: the append-only signed-log replication protocol, encoded with
//! `compact-encoding`.
//!
//! The witness is the real implementation. `hypercore@11` from npm exports
//! `hypercore/messages`, whose `wire` object is the authoritative schema; every vector in
//! `tests/against_hypercore_js.rs` was produced by encoding with that package on this host
//! and is quoted there verbatim.
//!
//! # `compact-encoding`'s integer, which everything else sits on
//!
//! There is no fixed width. A value is a prefix byte and then a little-endian tail:
//!
//! ```text
//! 0x00-0xfc        the value itself, in that one byte
//! 0xfd + 2 bytes   little-endian u16
//! 0xfe + 4 bytes   little-endian u32
//! 0xff + 8 bytes   little-endian u64 (low word first, then high word)
//! ```
//!
//! So `0xfc` encodes as one byte and `0xfd` as `fd fd 00` — the value 253 costs three
//! bytes while 252 costs one. That discontinuity is the format, not a bug, and it is the
//! reason a decoder cannot assume "the first byte is the value".
//!
//! # Two traps in the wire messages
//!
//! * **`range` omits its length when the length is 1**, and says so with flag bit 2. So
//!   `length: 1` must be encoded as flag-only with no length field, and a decoder that
//!   always reads a length consumes the *next* message's first byte. Round-tripping a
//!   length-1 range through a naive codec produces a 2-byte message that reads back as
//!   length 0 or runs off the end.
//! * **`want`/`unwant`'s flags are optional and trailing.** `preencode` writes them only
//!   when non-zero, so the flags field is absent in the common case. A decoder must treat
//!   "no bytes left" as `any: false`, not as truncation.
//!
//! This crate implements the 12 wire messages, the `node` triple, and the two optional
//! middlewares the messages use. `tests/claims.rs` names the rest — the oplog, manifests,
//! multi-signatures, and merkle verification — as UNVERIFIED.

pub mod varint;

pub use varint::{decode_uint, encode_uint, VarintError};

/// Errors from framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum HyperError {
    /// The buffer ended before the message did.
    Truncated,
    /// A value fit a wider width than it needed, or a reserved prefix carried nothing.
    NonCanonical,
    /// A string was not valid UTF-8.
    NotUtf8,
}

impl std::fmt::Display for HyperError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HyperError::Truncated => write!(f, "buffer ended inside the message"),
            HyperError::NonCanonical => write!(f, "value not in compact-encoding's canonical form"),
            HyperError::NotUtf8 => write!(f, "string is not UTF-8"),
        }
    }
}

impl std::error::Error for HyperError {}

/// A merkle-tree node reference: index, size, hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Node {
    pub index: u64,
    pub size: u64,
    /// Always 32 bytes: `c.fixed32` in the schema.
    pub hash: [u8; 32],
}

/// The replication handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handshake {
    /// Whether this peer can serve seek requests. Flag bit 1.
    pub seeks: bool,
    /// The capability token, 32 bytes, which names the feed being replicated.
    pub capability: [u8; 32],
}

impl Handshake {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(33);
        encode_uint(if self.seeks { 1 } else { 0 }, &mut out);
        out.extend_from_slice(&self.capability);
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Handshake, usize), HyperError> {
        let (flags, mut at) = decode_uint(buf, 0)?;
        if buf.len() < at + 32 {
            return Err(HyperError::Truncated);
        }
        let mut capability = [0u8; 32];
        capability.copy_from_slice(&buf[at..at + 32]);
        at += 32;
        Ok((
            Handshake {
                // Only bit 1 is defined; higher bits are ignored by the reference decoder.
                seeks: flags & 1 != 0,
                capability,
            },
            at,
        ))
    }
}

/// The `block` and `hash` sub-messages of a request: an index and a node count.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestBlock {
    pub index: u64,
    pub nodes: u64,
}

impl RequestBlock {
    fn encode(&self, out: &mut Vec<u8>) {
        encode_uint(self.index, out);
        encode_uint(self.nodes, out);
    }

    fn parse(buf: &[u8], at: usize) -> Result<(RequestBlock, usize), HyperError> {
        let (index, at) = decode_uint(buf, at)?;
        let (nodes, at) = decode_uint(buf, at)?;
        Ok((RequestBlock { index, nodes }, at))
    }
}

/// A seek request: how many bytes the peer wants, and the padding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestSeek {
    pub bytes: u64,
    pub padding: u64,
}

/// An upgrade request: a byte range.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RequestUpgrade {
    pub start: u64,
    pub length: u64,
}

/// Message flags, from the reference encoder's bit assignments.
///
/// `manifest` and `priority` exist only on `request`; `noData`'s reason uses its own byte.
pub mod flag {
    pub const BLOCK: u64 = 1;
    pub const HASH: u64 = 2;
    pub const SEEK: u64 = 4;
    pub const UPGRADE: u64 = 8;
    pub const MANIFEST: u64 = 16;
    pub const PRIORITY: u64 = 32;
}

/// A `request` message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub id: u64,
    pub fork: u64,
    pub block: Option<RequestBlock>,
    pub hash: Option<RequestBlock>,
    pub seek: Option<RequestSeek>,
    pub upgrade: Option<RequestUpgrade>,
    /// A bare flag with no payload: bit 16.
    pub manifest: bool,
    /// Encoded only when non-zero, so `0` is absent from the wire.
    pub priority: u64,
}

impl Request {
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u64;
        if self.block.is_some() {
            flags |= flag::BLOCK;
        }
        if self.hash.is_some() {
            flags |= flag::HASH;
        }
        if self.seek.is_some() {
            flags |= flag::SEEK;
        }
        if self.upgrade.is_some() {
            flags |= flag::UPGRADE;
        }
        if self.manifest {
            flags |= flag::MANIFEST;
        }
        if self.priority != 0 {
            flags |= flag::PRIORITY;
        }

        let mut out = Vec::new();
        encode_uint(flags, &mut out);
        encode_uint(self.id, &mut out);
        encode_uint(self.fork, &mut out);
        if let Some(b) = &self.block {
            b.encode(&mut out);
        }
        if let Some(h) = &self.hash {
            h.encode(&mut out);
        }
        if let Some(s) = &self.seek {
            encode_uint(s.bytes, &mut out);
            encode_uint(s.padding, &mut out);
        }
        if let Some(u) = &self.upgrade {
            encode_uint(u.start, &mut out);
            encode_uint(u.length, &mut out);
        }
        if self.priority != 0 {
            encode_uint(self.priority, &mut out);
        }
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Request, usize), HyperError> {
        let (flags, at) = decode_uint(buf, 0)?;
        let (id, at) = decode_uint(buf, at)?;
        let (fork, at) = decode_uint(buf, at)?;
        let (block, at) = if flags & flag::BLOCK != 0 {
            let (b, at) = RequestBlock::parse(buf, at)?;
            (Some(b), at)
        } else {
            (None, at)
        };
        let (hash, at) = if flags & flag::HASH != 0 {
            let (h, at) = RequestBlock::parse(buf, at)?;
            (Some(h), at)
        } else {
            (None, at)
        };
        let (seek, at) = if flags & flag::SEEK != 0 {
            let (bytes, at) = decode_uint(buf, at)?;
            let (padding, at) = decode_uint(buf, at)?;
            (Some(RequestSeek { bytes, padding }), at)
        } else {
            (None, at)
        };
        let (upgrade, at) = if flags & flag::UPGRADE != 0 {
            let (start, at) = decode_uint(buf, at)?;
            let (length, at) = decode_uint(buf, at)?;
            (Some(RequestUpgrade { start, length }), at)
        } else {
            (None, at)
        };
        let (priority, at) = if flags & flag::PRIORITY != 0 {
            decode_uint(buf, at)?
        } else {
            (0, at)
        };
        Ok((
            Request {
                id,
                fork,
                block,
                hash,
                seek,
                upgrade,
                manifest: flags & flag::MANIFEST != 0,
                priority,
            },
            at,
        ))
    }
}

/// A `cancel` message: the id of the request being withdrawn.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Cancel {
    pub request: u64,
}

impl Cancel {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_uint(self.request, &mut out);
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Cancel, usize), HyperError> {
        let (request, at) = decode_uint(buf, 0)?;
        Ok((Cancel { request }, at))
    }
}

/// The `data` message's block: index, value, proof nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataBlock {
    pub index: u64,
    pub value: Vec<u8>,
    pub nodes: Vec<Node>,
}

/// The `data` message's hash: index and proof nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataHash {
    pub index: u64,
    pub nodes: Vec<Node>,
}

/// A `data` message, the reply to a `request`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Data {
    pub request: u64,
    pub fork: u64,
    pub block: Option<DataBlock>,
    pub hash: Option<DataHash>,
    /// The manifest rides along when `hasManifest` was set; kept as opaque bytes here,
    /// since the manifest's own schema is not implemented.
    pub manifest: Option<Vec<u8>>,
}

impl Data {
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u64;
        if self.block.is_some() {
            flags |= flag::BLOCK;
        }
        if self.hash.is_some() {
            flags |= flag::HASH;
        }
        if self.manifest.is_some() {
            flags |= flag::MANIFEST;
        }
        let mut out = Vec::new();
        encode_uint(flags, &mut out);
        encode_uint(self.request, &mut out);
        encode_uint(self.fork, &mut out);
        if let Some(b) = &self.block {
            encode_uint(b.index, &mut out);
            encode_buffer(&b.value, &mut out);
            encode_nodes(&b.nodes, &mut out);
        }
        if let Some(h) = &self.hash {
            encode_uint(h.index, &mut out);
            encode_nodes(&h.nodes, &mut out);
        }
        if let Some(m) = &self.manifest {
            out.extend_from_slice(m);
        }
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Data, usize), HyperError> {
        let (flags, at) = decode_uint(buf, 0)?;
        let (request, at) = decode_uint(buf, at)?;
        let (fork, at) = decode_uint(buf, at)?;
        let (block, at) = if flags & flag::BLOCK != 0 {
            let (index, at) = decode_uint(buf, at)?;
            let (value, at) = decode_buffer(buf, at)?;
            let (nodes, at) = decode_nodes(buf, at)?;
            (
                Some(DataBlock {
                    index,
                    value,
                    nodes,
                }),
                at,
            )
        } else {
            (None, at)
        };
        let (hash, at) = if flags & flag::HASH != 0 {
            let (index, at) = decode_uint(buf, at)?;
            let (nodes, at) = decode_nodes(buf, at)?;
            (Some(DataHash { index, nodes }), at)
        } else {
            (None, at)
        };
        // The manifest's schema is unimplemented, so whatever remains is kept raw.
        let manifest = if flags & flag::MANIFEST != 0 {
            Some(buf[at..].to_vec())
        } else {
            None
        };
        let end = if manifest.is_some() { buf.len() } else { at };
        Ok((
            Data {
                request,
                fork,
                block,
                hash,
                manifest,
            },
            end,
        ))
    }
}

/// A `noData` message: which request failed and why.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NoData {
    pub request: u64,
    pub reason: u64,
}

impl NoData {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_uint(self.request, &mut out);
        // A trailing flags byte, present only when a reason exists - the reference encoder
        // writes `m.reason ? 1 : 0` for the flags and then the reason.
        encode_uint(if self.reason != 0 { 1 } else { 0 }, &mut out);
        if self.reason != 0 {
            encode_uint(self.reason, &mut out);
        }
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(NoData, usize), HyperError> {
        let (request, at) = decode_uint(buf, 0)?;
        // The flags byte is optional: its absence means "no reason".
        if at >= buf.len() {
            return Ok((NoData { request, reason: 0 }, at));
        }
        let (flags, at) = decode_uint(buf, at)?;
        if flags & 1 == 0 {
            return Ok((NoData { request, reason: 0 }, at));
        }
        let (reason, at) = decode_uint(buf, at)?;
        Ok((NoData { request, reason }, at))
    }
}

/// A `want` or `unwant` message: a range, with an optional trailing `any` flag.
///
/// The flags field is written only when non-zero, so its absence is not truncation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Want {
    pub start: u64,
    pub length: u64,
    pub any: bool,
}

impl Want {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_uint(self.start, &mut out);
        encode_uint(self.length, &mut out);
        if self.any {
            encode_uint(1, &mut out);
        }
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Want, usize), HyperError> {
        let (start, at) = decode_uint(buf, 0)?;
        let (length, at) = decode_uint(buf, at)?;
        if at >= buf.len() {
            return Ok((
                Want {
                    start,
                    length,
                    any: false,
                },
                at,
            ));
        }
        let (flags, at) = decode_uint(buf, at)?;
        Ok((
            Want {
                start,
                length,
                any: flags & 1 != 0,
            },
            at,
        ))
    }
}

/// A `range` message, used for sparse and selective downloads.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Range {
    pub drop: bool,
    pub start: u64,
    pub length: u64,
}

impl Range {
    /// Encode, omitting the length when it is 1 and recording that in flag bit 2.
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u64;
        if self.drop {
            flags |= 1;
        }
        if self.length == 1 {
            flags |= 2;
        }
        let mut out = Vec::new();
        encode_uint(flags, &mut out);
        encode_uint(self.start, &mut out);
        if self.length != 1 {
            encode_uint(self.length, &mut out);
        }
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Range, usize), HyperError> {
        let (flags, at) = decode_uint(buf, 0)?;
        let (start, at) = decode_uint(buf, at)?;
        let (length, at) = if flags & 2 != 0 {
            (1, at)
        } else {
            decode_uint(buf, at)?
        };
        Ok((
            Range {
                drop: flags & 1 != 0,
                start,
                length,
            },
            at,
        ))
    }
}

/// A `bitfield` message: where a run of `u32` words starts and the words themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Bitfield {
    pub start: u64,
    /// Little-endian `u32` words, four bytes each, length implied by the buffer.
    pub bitfield: Vec<u32>,
}

impl Bitfield {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_uint(self.start, &mut out);
        // `c.uint32array` writes the WORD count and then that many words little-endian -
        // not a byte count. The reference vector for two words is `02`, not `08`.
        encode_uint(self.bitfield.len() as u64, &mut out);
        for w in &self.bitfield {
            out.extend_from_slice(&w.to_le_bytes());
        }
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Bitfield, usize), HyperError> {
        let (start, at) = decode_uint(buf, 0)?;
        let (words, at) = decode_uint(buf, at)?;
        // A word count larger than the remaining bytes could ever hold is a lie, and
        // pre-allocating on it would let a nine-byte count request gigabytes.
        if words > buf.len() as u64 {
            return Err(HyperError::Truncated);
        }
        let byte_len = words as usize * 4;
        if buf.len() < at + byte_len {
            return Err(HyperError::Truncated);
        }
        let mut bitfield = Vec::with_capacity(words as usize);
        for i in 0..words as usize {
            let o = at + i * 4;
            bitfield.push(u32::from_le_bytes([
                buf[o],
                buf[o + 1],
                buf[o + 2],
                buf[o + 3],
            ]));
        }
        Ok((Bitfield { start, bitfield }, at + byte_len))
    }
}

/// A `sync` message: the two peers' log lengths and capability flags.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sync {
    pub fork: u64,
    pub length: u64,
    pub remote_length: u64,
    pub can_upgrade: bool,
    pub uploading: bool,
    pub downloading: bool,
    pub has_manifest: bool,
    pub allow_push: bool,
}

impl Sync {
    pub fn encode(&self) -> Vec<u8> {
        let mut flags = 0u64;
        if self.can_upgrade {
            flags |= 1;
        }
        if self.uploading {
            flags |= 2;
        }
        if self.downloading {
            flags |= 4;
        }
        if self.has_manifest {
            flags |= 8;
        }
        if self.allow_push {
            flags |= 16;
        }
        let mut out = Vec::new();
        encode_uint(flags, &mut out);
        encode_uint(self.fork, &mut out);
        encode_uint(self.length, &mut out);
        encode_uint(self.remote_length, &mut out);
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Sync, usize), HyperError> {
        let (flags, at) = decode_uint(buf, 0)?;
        let (fork, at) = decode_uint(buf, at)?;
        let (length, at) = decode_uint(buf, at)?;
        let (remote_length, at) = decode_uint(buf, at)?;
        Ok((
            Sync {
                fork,
                length,
                remote_length,
                can_upgrade: flags & 1 != 0,
                uploading: flags & 2 != 0,
                downloading: flags & 4 != 0,
                has_manifest: flags & 8 != 0,
                allow_push: flags & 16 != 0,
            },
            at,
        ))
    }
}

/// A `reorgHint` message: a fork moved from one entry to another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReorgHint {
    pub from: u64,
    pub to: u64,
    pub ancestors: u64,
}

impl ReorgHint {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_uint(self.from, &mut out);
        encode_uint(self.to, &mut out);
        encode_uint(self.ancestors, &mut out);
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(ReorgHint, usize), HyperError> {
        let (from, at) = decode_uint(buf, 0)?;
        let (to, at) = decode_uint(buf, at)?;
        let (ancestors, at) = decode_uint(buf, at)?;
        Ok((ReorgHint { from, to, ancestors }, at))
    }
}

/// An `extension` message: a named payload two peers have agreed on out of band.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    pub name: String,
    pub message: Vec<u8>,
}

impl Extension {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        encode_buffer(self.name.as_bytes(), &mut out);
        // `c.raw` is the rest of the buffer with no length prefix.
        out.extend_from_slice(&self.message);
        out
    }

    pub fn parse(buf: &[u8]) -> Result<(Extension, usize), HyperError> {
        let (name, at) = decode_buffer(buf, 0)?;
        let name = String::from_utf8(name).map_err(|_| HyperError::NotUtf8)?;
        Ok((
            Extension {
                name,
                message: buf[at..].to_vec(),
            },
            buf.len(),
        ))
    }
}

// ---------------------------------------------------------------------------
// The shared middlewares
// ---------------------------------------------------------------------------

/// `c.buffer`: a length-prefixed byte string.
fn encode_buffer(bytes: &[u8], out: &mut Vec<u8>) {
    encode_uint(bytes.len() as u64, out);
    out.extend_from_slice(bytes);
}

fn decode_buffer(buf: &[u8], at: usize) -> Result<(Vec<u8>, usize), HyperError> {
    let (len, at) = decode_uint(buf, at)?;
    let len = len as usize;
    if buf.len() < at + len {
        return Err(HyperError::Truncated);
    }
    Ok((buf[at..at + len].to_vec(), at + len))
}

/// `c.array(node)`: a count and then that many nodes.
fn encode_nodes(nodes: &[Node], out: &mut Vec<u8>) {
    encode_uint(nodes.len() as u64, out);
    for n in nodes {
        encode_uint(n.index, out);
        encode_uint(n.size, out);
        out.extend_from_slice(&n.hash);
    }
}

fn decode_nodes(buf: &[u8], at: usize) -> Result<(Vec<Node>, usize), HyperError> {
    let (count, mut at) = decode_uint(buf, at)?;
    // A count larger than the remaining bytes could ever hold is a lie, and pre-allocating
    // on it would let a 9-byte count request gigabytes.
    if count > buf.len() as u64 {
        return Err(HyperError::Truncated);
    }
    let mut nodes = Vec::with_capacity(count as usize);
    for _ in 0..count {
        let (index, next) = decode_uint(buf, at)?;
        let (size, next) = decode_uint(buf, next)?;
        if buf.len() < next + 32 {
            return Err(HyperError::Truncated);
        }
        let mut hash = [0u8; 32];
        hash.copy_from_slice(&buf[next..next + 32]);
        nodes.push(Node { index, size, hash });
        at = next + 32;
    }
    Ok((nodes, at))
}
