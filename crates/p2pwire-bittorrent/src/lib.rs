//! BitTorrent, starting with the piece every implementation is built on: **bencode**.
//!
//! This crate exists to be *strict* where the popular crates are permissive. The
//! rules below come from BEP 3 and BEP 52, and each one is a place where a lenient
//! decoder will accept a torrent that two clients disagree about:
//!
//! | rule | why it matters |
//! | --- | --- |
//! | an integer has no leading zero, no `-0`, and `i-0e` is invalid | `i03e` has two spellings |
//! | a string length has no leading zero | `03:abc` has two spellings |
//! | dictionary keys are sorted as **raw bytes** | otherwise the info-hash differs |
//! | a key appears once | duplicate keys make "the" value ambiguous |
//! | a length is what it says | `5:abc` is truncated, not a short string |
//!
//! The decoder here refuses all five. The encoder can only produce the canonical
//! form, so a round trip cannot agree with itself while being wrong.
//!
//! **Why this is worth writing when `librqbit-bencode` exists.** That crate sorts
//! keys on encode, but its decoder does not reject a duplicate key, an unsorted
//! dictionary or a non-canonical integer. Two implementations that disagree about
//! which of two spellings is legal produce different info-hashes for the same
//! file, which is the bug this crate is shaped to avoid. A dev-dependency on it
//! lets the tests use it as an oracle for the cases where both should agree, and
//! the tests assert where this one is deliberately stricter.

#![forbid(unsafe_code)]

pub mod bencode;
pub mod extension;
pub mod metainfo;
pub mod session;
pub mod transfer;
pub mod v2;
pub mod wire;

pub use bencode::{decode, decode_one, encode, DecodeError, Value};
pub use metainfo::{sha1, sha256, InfoHashes, MetaError, Span, Torrent};
pub use extension::{
    assemble_metadata, metadata_pieces, AssembleError, ExtError, ExtensionHandshake,
    MetadataError, MetadataMsg, METADATA_PIECE,
};
pub use transfer::{answer_request, fetch_piece, layer_roots, PieceError};
pub use session::{
	choke, handshake_hash, have, id, interested, parse_have, parse_piece, parse_request, piece,
	request, unchoke, Session, SessionError,
};
pub use wire::{
    encode_message, parse_message, parse_messages, FrameError, Handshake, HandshakeError, Message,
    Reserved, HANDSHAKE_LEN,
};
