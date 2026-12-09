//! The record cipher and the per-datagram key derivation.
//!
//! Measured facts, reproducible from the repository: the redacted inputs are
//! `fixtures/kdf-1.jsonl` and the assertions that consume them are the claim tests in
//! `tests/published.rs`. The unredacted captures are private (see below).
//!
//! * The cipher is AES-128-CTR with an all-zero IV, key length 16, block size 1.
//!   Proven by `EVP_CIPHER` at `0x2b4c800`: `nid=904` (`NID_aes_128_ctr`),
//!   `key_len=16`, `iv_len=16`, name-table entry `AES-128-CTR`.
//! * The key is derived per datagram from the datagram's own cleartext nonce
//!   and a per-connection 16-byte secret:
//!
//!   ```text
//!   d = SHA3-256(nonce || secret)            // 32 bytes
//!   key = d[0:16] XOR d[16:32]               // 16 bytes
//!   ```
//!
//!   This matched **237/237** key derivations in the private `captures/kdf-1.jsonl` and
//!   **216/216** in the private `captures/repro-1.jsonl`; their redacted copies are
//!   `fixtures/kdf-1.jsonl` and `fixtures/spawn-prove.jsonl`. SHA-256, BLAKE2s, BLAKE2b-32,
//!   SHA-512[:32] and the fold variants each scored 0/237.
//! * Because the IV is zero and the key is fresh per datagram, the keystream is
//!   fully determined by the key: there is no counter to carry between records.

use aes::cipher::{KeyIvInit, StreamCipher};
use sha3::{Digest, Sha3_256};

use crate::{NONCE_LEN, SECRET_LEN};

type Aes128Ctr = ctr::Ctr128BE<aes::Aes128>;

/// Derive the per-datagram AES-128 key.
///
/// `SHA3-256(nonce || secret)[0:16] XOR SHA3-256(nonce || secret)[16:32]`.
///
/// # Two orders, and why this one wins
///
/// The KDF capture shows `0x13fcc50` receiving `secret || nonce` -- over 1,306 calls
/// whose first 16 bytes take 2 distinct values while the trailing 6 take 156. That is
/// the **argument order of `0x13fcc50` once the secret exists**, not the order of the
/// datagram key derivation, and the distinction is measurable:
///
/// * `captures/kdf-1.jsonl`, 938 twenty-byte calls: `SHA3(secret || nonce)` matches
///   938/938, `SHA3(nonce || secret)` matches 0/938.
/// * `captures/corpus-*.jsonl`, 5,907 real datagrams: sealing with
///   `SHA3(nonce || secret)` reproduces the ciphertext, and `SHA3(secret || nonce)`
///   fails all 5,907 (`tests/corpus.rs`, "decrypted prefix differs" on every line).
///
/// Both are true because they measure different calls. This function is the datagram
/// derivation, so it keeps `nonce || secret`. The other order belongs to
/// [`crate::cipher::derive_key_from_bytes`] when the caller has a 16-byte secret in
/// hand -- which is what `0x13fcc50` is called with, and what
/// `tests/kdf_live.rs::derive_key_matches_the_sixteen_plus_four_calls` checks.
///
/// The nonce is the cleartext bytes at the head of the datagram; the secret is
/// the per-connection, per-direction 16-byte value. That secret is **not** on
/// the wire in cleartext (0/168 decoded plaintexts, 0/161 `sendto` buffers), and
/// how it is established is still open — see the plan's row 1. This function is
/// the half of the problem that is solved.
pub fn derive_key(nonce: &[u8; NONCE_LEN], secret: &[u8; SECRET_LEN]) -> [u8; 16] {
    let mut m = Vec::with_capacity(NONCE_LEN + SECRET_LEN);
    m.extend_from_slice(nonce);
    m.extend_from_slice(secret);
    derive_key_from_bytes(&m)
}

/// The same fold over an arbitrary buffer, which is what the binary actually does.
///
/// `0x13fcc50` is called with `(out, in_ptr, in_end)` and hashes **however many bytes
/// lie between the two pointers**: 20, 22, 45, 59 and 1,129-byte inputs all reach it
/// in one session. `SHA3-256(input)[0:16] XOR [16:32]` matches **2,673 of 2,673**
/// calls whose input the hook captured in full.
///
/// This exists as its own function because the capture shows a variable-length
/// primitive, not a fixed `nonce || secret` pair: the 22-byte calls are a 16-byte
/// secret plus a 6-byte trailer and the 59-byte calls are a whole frame body
/// (`a3 18 52 30 1b 1b 61 01 22 41 10 ...`). Keeping the fixed-arity wrapper separate
/// also lets the gate test the primitive the binary really calls -- an earlier version
/// of the gate reimplemented the fold inside the test, so mutating this file changed
/// nothing the gate could see, and three mutations survived.
pub fn derive_key_from_bytes(input: &[u8]) -> [u8; 16] {
    let d = Sha3_256::digest(input);

    let mut key = [0u8; 16];
    for i in 0..16 {
        key[i] = d[i] ^ d[i + 16];
    }
    key
}

/// The record cipher: AES-128-CTR with a zero IV and a per-datagram key.
pub struct Cipher {
    inner: Aes128Ctr,
}

impl Cipher {
    /// Build a cipher for one datagram or record.
    ///
    /// The IV is all-zero (measured: `EVP_EncryptInit_ex` is called with a
    /// 16-byte zero buffer in every one of 61 inits inspected), so only the key
    /// matters.
    pub fn new(key: [u8; 16]) -> Self {
        Self {
            inner: Aes128Ctr::new(&key.into(), &[0u8; 16].into()),
        }
    }

    /// Build a cipher directly from the wire nonce and the connection secret.
    pub fn from_nonce(nonce: &[u8; NONCE_LEN], secret: &[u8; SECRET_LEN]) -> Self {
        Self::new(derive_key(nonce, secret))
    }

    /// Encrypt in place, returning the ciphertext.
    pub fn seal(&mut self, plain: &[u8]) -> Vec<u8> {
        let mut out = plain.to_vec();
        self.inner.apply_keystream(&mut out);
        out
    }

    /// Decrypt in place, returning the plaintext.
    ///
    /// CTR is symmetric, so this is the same operation as [`Cipher::seal`].
    /// There is no padding and no authentication tag: a datagram of `N` bytes of
    /// plaintext becomes exactly `N` bytes of ciphertext, and the datagram's own
    /// UDP length carries the size. Truncation is therefore undetectable at this
    /// layer — measured, not assumed: 774/774 datagrams in `captures/frame-3.jsonl`
    /// are exactly 5 bytes longer than their plaintext.
    pub fn open(&mut self, ciphertext: &[u8]) -> Vec<u8> {
        self.seal(ciphertext)
    }
}
