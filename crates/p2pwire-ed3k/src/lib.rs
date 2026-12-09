//! ed3k wire version 1, implemented from the specification.
//!
//! The specification is <https://github.com/ed3k-protocol/ed3k-spec> (public
//! domain, draft alpha). This crate implements the parts that are independent of
//! the QUIC transport, and it is checked against the spec's own test vectors
//! (`tests/vectors-v1.md`) rather than against a reading of the prose alone:
//! every module's tests name the section they pin.
//!
//! **Publication status.** The spec asks that implementations not be published
//! before review through GitHub issues. This crate is therefore built and tested
//! but not published, and `publish = false` in its manifest says so.
//!
//! What is here:
//!
//! * [`hash`] — `H(ctx, data)`, the one derivation primitive everything else uses.
//! * [`identity`] — node IDs, routing IDs (IP-bound and key-bound), the eD2K user
//!   hash that makes ed3k discoverable from eD2K source records.
//! * [`obfs`] — the `quic-obfs` datagram format: salt, masked header, four kinds,
//!   and per-direction keystreams.
//! * [`tree`] — the BLAKE3 file tree: block chaining values positioned inside the
//!   file, and the proof a downloader walks back to the root.
//!
//! What is deliberately not here yet (each has a section in the spec that a
//! later module will name): the protobuf messages and framing (§5), Kad targets
//! and routing (§10), NAT traversal (§9), and the transfer state machine (§12).

pub mod addr;
pub mod answer;
pub mod budget;
pub mod checks;
pub mod frag;
pub mod frame;
pub mod hash;
pub mod messages;
pub mod identity;
pub mod kad;
pub mod kadmsg;
pub mod nat;
pub mod obfs;
pub mod peer;
pub mod record;
pub mod store;
pub mod table;
pub mod transfer;
pub mod tree;

pub use hash::{h, h128, h_xof};
pub use identity::{node_id, routing_id, NodeId};
pub use obfs::{Dir, Kind, MAGIC};
pub use tree::{block_cv_of, block_count, parent, proof, root, verify_range, BLOCK};

/// The wire version this crate implements.
pub const WIRE_VERSION: u8 = 1;

/// The ALPN of the only binding in version 1 (§4.1).
pub const ALPN: &[u8] = b"ed3k/1";

/// The four capability bits defined in version 1's core (§2).
pub mod caps {
    pub const ROUTER: u32 = 1 << 0;
    pub const RELAY: u32 = 1 << 1;
    pub const INDEX: u32 = 1 << 2;
    pub const ED2K: u32 = 1 << 6;
}

/// A frame's maximum body after decompression (§5.2).
pub const MAX_FRAME_BODY: usize = 1024 * 1024;
