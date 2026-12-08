//! Datagram framing.
//!
//! # Measured layout
//!
//! ```text
//! offset 0        4        5                              N
//!        +--------+--------+------------------------------+
//!        | nonce  |  ????  | AES-128-CTR ciphertext       |
//!        +--------+--------+------------------------------+
//! ```
//!
//! * `nonce` (4 bytes) — cleartext, and the value fed to the KDF. Proven: of 425
//!   KDF nonces, 216 appear verbatim here and 0 at offset 1 (`repro-1.jsonl`);
//!   no other 4-byte window of the datagram matched any nonce.
//! * `????` (1 byte) — **UNVERIFIED.** It is sent in the clear and it is unique
//!   per datagram (216 distinct values over 216 datagrams), but it is not
//!   `key[0]`, `key[15]`, `key[0]^key[1]`, any byte of the SHA3 digest, nor a
//!   sum or xor of them (each scored ≈0/278). The decompiled formula
//!   `header[0] = (conn[0x128] & 0xf | 0x30) ^ n0 ^ n1 ^ n2` is **refuted**
//!   (4/54 fall in range). It parses as one opaque byte and must be carried
//!   verbatim and echoed, not interpreted.
//! * `ciphertext` — AES-128-CTR output, same length as the plaintext. Proven
//!   774/774: the ciphertext captured at `EVP_EncryptUpdate` appears verbatim at
//!   offset 5 in the datagram that `sendto` emitted.
//!
//! There is **no length prefix** at this layer. The UDP datagram length is the
//! frame length, and 774/774 datagrams are exactly 5 bytes longer than their
//! plaintext.

use crate::cipher::Cipher;
use crate::{NONCE_LEN, SECRET_LEN};

/// Bytes preceding the ciphertext in every datagram: 4 nonce bytes + 1 opaque.
pub const HEADER_LEN: usize = NONCE_LEN + 1;

/// One UDP datagram, parsed but not decrypted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Datagram<'a> {
    /// The cleartext nonce, and the KDF input.
    pub nonce: [u8; NONCE_LEN],
    /// The fifth header byte. Carried verbatim; meaning UNVERIFIED.
    pub opaque: u8,
    /// The encrypted payload.
    pub body: &'a [u8],
}

impl<'a> Datagram<'a> {
    /// Split a datagram into its header and ciphertext.
    ///
    /// Returns `None` if the datagram is shorter than the 5-byte header.
    pub fn parse(buf: &'a [u8]) -> Option<Self> {
        if buf.len() < HEADER_LEN {
            return None;
        }
        let mut nonce = [0u8; NONCE_LEN];
        nonce.copy_from_slice(&buf[..NONCE_LEN]);
        Some(Self {
            nonce,
            opaque: buf[NONCE_LEN],
            body: &buf[HEADER_LEN..],
        })
    }

    /// Decrypt with the connection secret.
    pub fn open(&self, secret: &[u8; SECRET_LEN]) -> Vec<u8> {
        Cipher::from_nonce(&self.nonce, secret).open(self.body)
    }

    /// Re-serialise the datagram.
    pub fn to_vec(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.body.len());
        out.extend_from_slice(&self.nonce);
        out.push(self.opaque);
        out.extend_from_slice(self.body);
        out
    }
}

/// Build a datagram from a plaintext payload.
///
/// `opaque` must be supplied by the caller: its meaning is unknown, so this
/// function refuses to invent one.
pub fn seal(
    nonce: [u8; NONCE_LEN],
    opaque: u8,
    secret: &[u8; SECRET_LEN],
    plain: &[u8],
) -> Vec<u8> {
    let body = Cipher::from_nonce(&nonce, secret).seal(plain);
    let mut out = Vec::with_capacity(HEADER_LEN + body.len());
    out.extend_from_slice(&nonce);
    out.push(opaque);
    out.extend_from_slice(&body);
    out
}
