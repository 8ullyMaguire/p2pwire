//! The 23-byte boundary: structurally long enough, but carrying an empty address.

use p2pwire_share::{NodeId, ShareError};

/// `[digest 20][len ^ d0][d1][ciphertext]` where the ciphertext is one byte, so the node is
/// 23 bytes — the shortest shape the length guard lets through and the decryption cannot use.
#[test]
fn a_one_byte_address_is_too_short_for_a_port_let_alone_a_host() {
    // SHA-1 of the single byte 0x61.
    let digest: [u8; 20] = [
        0x86, 0xf7, 0xe4, 0x37, 0xfa, 0xa5, 0xa7, 0xfc, 0xe1, 0x5d, 0x1d, 0xdc, 0xb9, 0xea, 0xea,
        0xea, 0x37, 0x76, 0x67, 0xb8,
    ];
    let mut raw = Vec::from(digest);
    raw.push(1u8 ^ digest[0]);
    raw.push(digest[1]);
    raw.push(0x61);
    assert_eq!(raw.len(), 23, "the smallest node the length guard admits");

    // The sum matches and the digest matches, so the refusal has to come from the address
    // itself: a two-byte port does not fit in one byte.
    assert_eq!(
        NodeId::from_bytes(&raw),
        Err(ShareError::TooShort { need: 2, got: 1 })
    );

    // One byte fewer is refused before anything is hashed.
    assert_eq!(
        NodeId::from_bytes(&raw[..22]),
        Err(ShareError::TooShort { need: 23, got: 22 })
    );
}
