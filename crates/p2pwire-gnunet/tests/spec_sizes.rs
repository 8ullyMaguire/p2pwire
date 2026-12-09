//! The GNS/CHK sizes, pinned to absolute numbers rather than to themselves.
//!
//! `AEAD_TAG` is currently **read by no code** -- this crate implements the CHK tree and
//! the block sizes, not the AEAD layer. It is pinned anyway because it restates a number
//! the protocol fixes (a 16-byte tag), and a constant that claims a spec value should be
//! that value even before its consumer exists.

use p2pwire_gnunet::{AEAD_TAG, CHK_LEN, CHK_PER_INODE, DBLOCK_SIZE, HASH_LEN};

#[test]
fn the_sizes_are_the_protocols_numbers() {
    assert_eq!(DBLOCK_SIZE, 32768, "32 KiB dblocks");
    assert_eq!(CHK_PER_INODE, 256, "fanout 256");
    assert_eq!(CHK_LEN, 128, "a 128-byte CHK");
    assert_eq!(HASH_LEN, 64, "SHA-512");
    assert_eq!(AEAD_TAG, 16, "a 16-byte tag, unused by this crate today");
}
