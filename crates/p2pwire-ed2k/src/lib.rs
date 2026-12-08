//! eD2K (eDonkey2000), for building a client that interoperates with eMule.
//!
//! The pieces here are the ones every eD2K implementation needs and gets subtly
//! wrong at least once:
//!
//! * [`hash`] — the **two-level** MD4 file hash over 9,728,000-byte parts, and the
//!   part hashes. A file hash is `MD4(part hashes)`, never `MD4(file)`.
//! * [`userhash`] — the 16-byte user hash, including the form ed3k derives from a
//!   node ID so a dual-protocol client is still classified as eMule.
//! * [`link`] — `ed2k://` file, server and serverlist links.
//! * [`frame`] — the TCP frame: one opcode byte, then a little-endian length that
//!   counts the payload and **not** the header.
//!
//! Not here yet: the message bodies (hello, offer files, sources, parts), the
//! server protocol's states, Kad, and the RC4 obfuscation layer. The crate's
//! `tests/claims.rs` marks those `UNVERIFIED` rather than letting the module list
//! imply more than it does.

pub mod frame;
pub mod hash;
pub mod link;
pub mod userhash;

pub use frame::{encode, parse, parse_all, Message, HEADER_LEN};
pub use hash::{file_hash, hash_file, part_count, FileHash, PartHashes, PART_SIZE};
pub use link::{parse as parse_link, Ed2kLink};
pub use userhash::{Ed3kHint, UserHash};

/// The eD2K protocol version this crate describes.
pub const PROTOCOL_VERSION: u8 = 0x01;
