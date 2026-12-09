//! The two facts `cipher.rs` argues for in prose, pinned by a value computed outside this crate.
//!
//! The module's evidence for the derivation order and the zero IV is a set of private captures
//! (237/237 and 5,907/5,907). Those are not on disk, so nothing in the test suite failed when the
//! order was reversed or when `Cipher::from_nonce` was made to use a zero key: both mutations
//! survived the gate. These two tests fix the order and the key path with a vector computed by an
//! independent implementation (Python's `hashlib.sha3_256`), which is the strongest thing that can
//! be done without the captures themselves.

use p2pwire_fopnu::cipher::{derive_key, Cipher};
use p2pwire_fopnu::{NONCE_LEN, SECRET_LEN};

/// `SHA3-256(0x11 * 4 || 0x22 * 16)` folded `[0:16] ^ [16:32]`, computed with `hashlib`.
const KEY_NONCE_THEN_SECRET: [u8; 16] = [
    0xb7, 0x9c, 0x47, 0xfc, 0x92, 0x64, 0x2f, 0x65, 0x76, 0x04, 0x0e, 0xde, 0xc0, 0x11, 0x8e, 0x59,
];

/// The same fold over `secret || nonce`. It must not be the key: the two orders are the whole
/// question, and a test that could not tell them apart would have caught nothing.
const KEY_SECRET_THEN_NONCE: [u8; 16] = [
    0xe5, 0xb0, 0x3a, 0x0e, 0xb3, 0x63, 0xe3, 0x30, 0xe9, 0xd9, 0xc2, 0x9f, 0x27, 0x4c, 0xee, 0xfc,
];

#[test]
fn the_derivation_hashes_the_nonce_before_the_secret() {
    let nonce = [0x11u8; NONCE_LEN];
    let secret = [0x22u8; SECRET_LEN];
    assert_eq!(derive_key(&nonce, &secret), KEY_NONCE_THEN_SECRET);
    assert_ne!(KEY_NONCE_THEN_SECRET, KEY_SECRET_THEN_NONCE);
}

#[test]
fn a_datagram_cipher_is_built_from_the_derived_key_and_a_zero_iv() {
    let nonce = [0x11u8; NONCE_LEN];
    let secret = [0x22u8; SECRET_LEN];
    let plain = b"the nonce is cleartext at the head of the datagram";

    // The same key by both doors.
    let by_nonce = Cipher::from_nonce(&nonce, &secret).seal(plain);
    let by_key = Cipher::new(derive_key(&nonce, &secret)).seal(plain);
    assert_eq!(by_nonce, by_key);

    // And not the ciphertext a zero key produces, which is what a stub would return.
    let zero = Cipher::new([0u8; 16]).seal(plain);
    assert_ne!(by_nonce, zero);
}
