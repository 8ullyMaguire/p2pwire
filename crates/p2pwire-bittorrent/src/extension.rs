//! BEP 10, the extension protocol, and BEP 9, metadata exchange over it.
//!
//! BEP 10 reuses one peer-wire message type (20) as a multiplexed channel:
//!
//! ```text
//! extended message = <4-byte length><20><extended id: 1 byte><payload>
//! extended id 0    = the extension handshake, itself a bencoded dict
//! ```
//!
//! The handshake is the part implementations get wrong, and both mistakes are
//! silent:
//!
//! * the dict is **bencoded and then length-prefixed inside** the peer message, so
//!   the bencode goes in the peer payload rather than in its own frame, and the
//!   `m` key maps *their* extension id to the extension's **name** as the key and
//!   the id they listen on as the value — `{"m": {"ut_metadata": 3}}`, so a client
//!   that reads it as name->id inverted will send on the wrong id;
//! * the id a peer assigns is **their** choice, per peer, per connection. Nothing
//!   stops two peers assigning different ids to `ut_metadata`, so the id must never
//!   be cached globally.
//!
//! BEP 9 then runs over that channel: a metadata request is
//! `{"msg_type": 0, "piece": N}` and the reply to piece N is the raw piece of
//! `metadata_size / 16384` pieces, prefixed by `{"msg_type": 1, "piece": N,
//! "total_size": S}`. The metadata is the **info dict bytes**, not the whole
//! torrent, so its SHA-1 must equal the info hash the connection was opened with —
//! which is the only check that the metadata is the one asked for.

use crate::bencode::{decode, encode, DecodeError, Value};
use crate::metainfo::sha1;

/// BEP 9's metadata piece size.
pub const METADATA_PIECE: usize = 16 * 1024;

/// A parsed extension handshake.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ExtensionHandshake {
    /// Extension name -> the id *that peer* will accept for it.
    ///
    /// Note the direction: the map is keyed by name and yields an id. It is
    /// per-connection, never global.
    pub ids: Vec<(String, u8)>,
    /// The peer's listening port, if it sent one.
    pub listen_port: Option<u16>,
    /// `metadata_size`, the total size of the info dict the peer is offering.
    pub metadata_size: Option<usize>,
    /// The client name, for logs only.
    pub client: Option<String>,
}

/// Errors from parsing an extension handshake.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtError {
    /// The payload was not a bencoded dict.
    NotADict,
    /// The bencode itself failed.
    Bencode(DecodeError),
    /// An extension id did not fit in a byte.
    IdOutOfRange(i64),
    /// `m` was not a dict.
    BadMap,
}

impl std::fmt::Display for ExtError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ExtError::NotADict => write!(f, "extension handshake must be a dict"),
            ExtError::Bencode(e) => write!(f, "extension handshake bencode: {e}"),
            ExtError::IdOutOfRange(n) => write!(f, "extension id {n} does not fit in a byte"),
            ExtError::BadMap => write!(f, "`m` must be a dict of name -> id"),
        }
    }
}

impl std::error::Error for ExtError {}

impl From<DecodeError> for ExtError {
    fn from(e: DecodeError) -> ExtError {
        ExtError::Bencode(e)
    }
}

fn as_int(v: &Value) -> Option<i64> {
    match v {
        Value::Int(i) => Some(*i),
        _ => None,
    }
}

fn as_str(v: &Value) -> Option<String> {
    match v {
        Value::Bytes(b) => String::from_utf8(b.clone()).ok(),
        _ => None,
    }
}

impl ExtensionHandshake {
    /// Build the handshake a client sends, from the extensions it supports.
    ///
    /// `supports` is (name, id this client will accept). The id is the caller's
    /// choice, and only has to be consistent for the connection's lifetime.
    pub fn local(supports: &[(&str, u8)], metadata_size: Option<usize>) -> ExtensionHandshake {
        ExtensionHandshake {
            ids: supports
                .iter()
                .map(|(n, i)| ((*n).to_string(), *i))
                .collect(),
            listen_port: None,
            metadata_size,
            client: Some("p2pwire".to_string()),
        }
    }

    /// Encode to the payload of an extended message with id 0.
    pub fn encode(&self) -> Vec<u8> {
        let mut entries: Vec<(Vec<u8>, Value)> = Vec::new();
        let mut m_entries: Vec<(Vec<u8>, Value)> = Vec::new();
        for (name, id) in &self.ids {
            m_entries.push((name.as_bytes().to_vec(), Value::Int(*id as i64)));
        }
        entries.push((b"m".to_vec(), Value::Dict(m_entries)));
        if let Some(size) = self.metadata_size {
            entries.push((b"metadata_size".to_vec(), Value::Int(size as i64)));
        }
        if let Some(port) = self.listen_port {
            entries.push((b"p".to_vec(), Value::Int(port as i64)));
        }
        if let Some(c) = &self.client {
            entries.push((b"v".to_vec(), Value::Bytes(c.as_bytes().to_vec())));
        }
        // The encoder sorts keys, which is what BEP 10's peers expect.
        encode(&Value::Dict(entries))
    }

    /// Parse a peer's handshake.
    pub fn parse(payload: &[u8]) -> Result<ExtensionHandshake, ExtError> {
        let v = decode(payload)?;
        let Value::Dict(entries) = v else {
            return Err(ExtError::NotADict);
        };
        let mut out = ExtensionHandshake::default();
        for (key, val) in entries {
            match key.as_slice() {
                b"m" => {
                    let Value::Dict(map) = val else {
                        return Err(ExtError::BadMap);
                    };
                    for (name, id) in map {
                        let Some(id) = as_int(&id) else { continue };
                        if !(0..=255).contains(&id) {
                            return Err(ExtError::IdOutOfRange(id));
                        }
                        let Ok(name) = String::from_utf8(name) else {
                            continue;
                        };
                        out.ids.push((name, id as u8));
                    }
                }
                b"metadata_size" => {
                    if let Some(n) = as_int(&val) {
                        if n >= 0 {
                            out.metadata_size = Some(n as usize);
                        }
                    }
                }
                b"p" => {
                    if let Some(n) = as_int(&val) {
                        if (0..=65535).contains(&n) {
                            out.listen_port = Some(n as u16);
                        }
                    }
                }
                b"v" => out.client = as_str(&val),
                _ => {}
            }
        }
        Ok(out)
    }

    /// The id this peer will accept for an extension, or `None` if it did not
    /// advertise it.
    pub fn id_for(&self, name: &str) -> Option<u8> {
        self.ids
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, id)| *id)
    }
}

/// A BEP 9 metadata message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MetadataMsg {
    /// `msg_type` 0: asking for a piece.
    Request { piece: u32 },
    /// `msg_type` 1: sending a piece. The piece bytes follow the bencode header.
    Data { piece: u32, total_size: u32 },
    /// `msg_type` 2: that piece is not available.
    Reject { piece: u32 },
}

/// Errors from BEP 9 messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MetadataError {
    Bencode(DecodeError),
    NotADict,
    UnknownMsgType(i64),
    MissingPiece,
    PieceOutOfRange(i64),
    /// The reply's bencode header ran past the end of the payload.
    HeaderTruncated,
    /// The declared `total_size` disagrees with the caller's expectation.
    TotalSizeMismatch { declared: u32, expected: u32 },
}

impl std::fmt::Display for MetadataError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            MetadataError::Bencode(e) => write!(f, "metadata message bencode: {e}"),
            MetadataError::NotADict => write!(f, "metadata message must be a dict"),
            MetadataError::UnknownMsgType(n) => write!(f, "unknown metadata msg_type {n}"),
            MetadataError::MissingPiece => write!(f, "metadata message has no `piece`"),
            MetadataError::PieceOutOfRange(n) => write!(f, "piece index {n} is out of range"),
            MetadataError::HeaderTruncated => write!(f, "metadata header ran past the payload"),
            MetadataError::TotalSizeMismatch { declared, expected } => write!(
                f,
                "metadata total_size is {declared}, expected {expected}"
            ),
        }
    }
}

impl std::error::Error for MetadataError {}

impl From<DecodeError> for MetadataError {
    fn from(e: DecodeError) -> MetadataError {
        MetadataError::Bencode(e)
    }
}

impl MetadataMsg {
    /// Encode the request form; it has no trailing bytes.
    pub fn encode(&self) -> Vec<u8> {
        let mut entries: Vec<(Vec<u8>, Value)> = Vec::new();
        match self {
            MetadataMsg::Request { piece } => {
                entries.push((b"msg_type".to_vec(), Value::Int(0)));
                entries.push((b"piece".to_vec(), Value::Int(*piece as i64)));
            }
            MetadataMsg::Data { piece, total_size } => {
                entries.push((b"msg_type".to_vec(), Value::Int(1)));
                entries.push((b"piece".to_vec(), Value::Int(*piece as i64)));
                entries.push((b"total_size".to_vec(), Value::Int(*total_size as i64)));
            }
            MetadataMsg::Reject { piece } => {
                entries.push((b"msg_type".to_vec(), Value::Int(2)));
                entries.push((b"piece".to_vec(), Value::Int(*piece as i64)));
            }
        }
        encode(&Value::Dict(entries))
    }

    /// Parse the header of a metadata message, returning it and how many bytes of
    /// bencode it consumed.
    ///
    /// The header is not length-prefixed: it is one bencoded dict at the start of
    /// the payload, and a `Data` reply then continues with the piece bytes. So the
    /// parse must report the boundary rather than assume the dict fills the frame.
    pub fn parse(payload: &[u8]) -> Result<(MetadataMsg, usize), MetadataError> {
        let (v, used) = crate::bencode::decode_one(payload)?;
        let Value::Dict(entries) = v else {
            return Err(MetadataError::NotADict);
        };
        let mut msg_type = None;
        let mut piece = None;
        let mut total_size = None;
        for (key, val) in entries {
            match key.as_slice() {
                b"msg_type" => msg_type = as_int(&val),
                b"piece" => piece = as_int(&val),
                b"total_size" => total_size = as_int(&val),
                _ => {}
            }
        }
        let msg_type = msg_type.ok_or(MetadataError::UnknownMsgType(-1))?;
        let piece = piece.ok_or(MetadataError::MissingPiece)?;
        if !(0..=(u32::MAX as i64)).contains(&piece) {
            return Err(MetadataError::PieceOutOfRange(piece));
        }
        let piece = piece as u32;
        let msg = match msg_type {
            0 => MetadataMsg::Request { piece },
            1 => {
                let total = total_size.ok_or(MetadataError::HeaderTruncated)?;
                if !(0..=(u32::MAX as i64)).contains(&total) {
                    return Err(MetadataError::PieceOutOfRange(total));
                }
                MetadataMsg::Data {
                    piece,
                    total_size: total as u32,
                }
            }
            2 => MetadataMsg::Reject { piece },
            other => return Err(MetadataError::UnknownMsgType(other)),
        };
        Ok((msg, used))
    }

    /// For a `Data` message, split the payload into its header and its piece bytes.
    pub fn split_data(payload: &[u8]) -> Result<(u32, u32, &[u8]), MetadataError> {
        let (msg, used) = MetadataMsg::parse(payload)?;
        match msg {
            MetadataMsg::Data { piece, total_size } => {
                Ok((piece, total_size, &payload[used..]))
            }
            _ => Err(MetadataError::UnknownMsgType(-1)),
        }
    }
}

/// How many pieces a metadata blob of `size` bytes has.
///
/// An exact multiple still yields exactly `size / 16384` pieces — unlike eD2K, there
/// is no trailing empty piece here, because the last piece is not required to be
/// full and a zero-length trailing piece would carry nothing.
pub fn metadata_pieces(size: usize) -> usize {
    size.div_ceil(METADATA_PIECE)
}

/// Why a metadata blob was rejected.
///
/// These are separate variants rather than one `None` on purpose. A client reacts
/// differently to each: a short or missing piece is worth re-requesting, a size
/// disagreement means the peer's `metadata_size` was wrong, and a hash mismatch means
/// the peer is offering a different torrent than the one asked for and the connection
/// should be dropped. Collapsing them loses the only information that decides what to
/// do next.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AssembleError {
    /// The number of pieces does not match the size.
    PieceCount { got: usize, want: usize },
    /// A piece before the last is not exactly `METADATA_PIECE` bytes.
    ShortPiece { index: usize, len: usize },
    /// The pieces concatenate to a different length than `total_size`.
    WrongLength { got: usize, want: usize },
    /// The blob is the wrong torrent: its SHA-1 is not the info hash.
    HashMismatch,
}

impl std::fmt::Display for AssembleError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AssembleError::PieceCount { got, want } => {
                write!(f, "metadata has {got} pieces, needs {want}")
            }
            AssembleError::ShortPiece { index, len } => write!(
                f,
                "metadata piece {index} is {len} bytes, must be {METADATA_PIECE}"
            ),
            AssembleError::WrongLength { got, want } => {
                write!(f, "assembled {got} bytes, expected {want}")
            }
            AssembleError::HashMismatch => write!(f, "metadata does not match the info hash"),
        }
    }
}

impl std::error::Error for AssembleError {}

/// Assemble metadata from its pieces and check it against the info hash.
///
/// This is the check BEP 9 exists to enable: the metadata is the info dict, so its
/// SHA-1 must be the info hash the peer connection was opened for. Without it, a
/// peer can hand over any torrent's metadata and the client will believe it.
pub fn assemble_metadata(
    pieces: &[Vec<u8>],
    total_size: usize,
    info_hash: [u8; 20],
) -> Result<Vec<u8>, AssembleError> {
    let want = metadata_pieces(total_size);
    if pieces.len() != want {
        return Err(AssembleError::PieceCount {
            got: pieces.len(),
            want,
        });
    }
    let mut out = Vec::with_capacity(total_size);
    for (i, p) in pieces.iter().enumerate() {
        // Every piece but the last must be exactly METADATA_PIECE bytes; a short
        // middle piece means a hole that concatenation would silently paper over.
        if i + 1 < want && p.len() != METADATA_PIECE {
            return Err(AssembleError::ShortPiece {
                index: i,
                len: p.len(),
            });
        }
        out.extend_from_slice(p);
    }
    if out.len() != total_size {
        return Err(AssembleError::WrongLength {
            got: out.len(),
            want: total_size,
        });
    }
    if sha1(&out) != info_hash {
        return Err(AssembleError::HashMismatch);
    }
    Ok(out)
}
