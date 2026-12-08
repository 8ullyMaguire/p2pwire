//! Fopnu v1.68 datagram wire format, recovered by measurement.
//!
//! Everything here is backed by `evidence/kdf-proof.json` and checked by
//! `tools/verify_kdf_proof.py`. Claims that are not measured are marked
//! `UNVERIFIED` in the doc comments and must stay that way until a probe
//! proves them.

pub mod response;
pub mod search;
pub mod template;
pub mod transfer;
pub mod cipher;
pub mod fileinfo;
pub mod classify;
pub mod frame;

pub use cipher::{derive_key, derive_key_from_bytes, Cipher};
pub use classify::{class_bytes, family, Class, Family};
pub use fileinfo::{parse_file_info, tagged_strings, FileInfo, TaggedString};
pub use response::{scan_strings, ResultString, ResultStrings};
pub use search::SearchQuery;
pub use transfer::{reply_token, request_token, TransferPiece, PIECE_LEN};
pub use template::{find_marker, find_marker_general, Marker, Template, MARKER_LEN, MARKER_LEADS, MARKER_PREFIX, MARKER_SUFFIX, MARKER_TAIL};
pub use frame::{Datagram, HEADER_LEN};

/// Length of the per-connection, per-direction secret in bytes.
///
/// Measured: every KDF input in `captures/kdf-1.jsonl` is 20 bytes — a 4-byte
/// nonce followed by these 16 bytes.
pub const SECRET_LEN: usize = 16;

/// Length of the cleartext nonce that prefixes every datagram.
///
/// Measured: 216 of 425 KDF nonces appear verbatim as `datagram[0:4]`, and
/// 0 appear at `datagram[1:5]` (`captures/repro-1.jsonl`).
pub const NONCE_LEN: usize = 4;