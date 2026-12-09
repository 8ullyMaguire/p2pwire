//! `FastCrypt1` — the stream cipher that precedes every Filetopia packet header.
//!
//! Transcribed from the shipping client's bytecode (`javap -c`, OpenJDK 21) and then checked
//! against the client **executing**: `java Ks` prints keystreams this module must reproduce.
//! Both sources are in `tests/fastcrypt.rs`.
//!
//! The cipher is byte-at-a-time with **ciphertext feedback**: the pad at index `i` comes from a
//! key byte updated at index `i - keylen` using the ciphertext byte at `i - keylen - 1`, so it is
//! independent of the plaintext up to and including index `keylen + 1` and dependent from
//! `keylen + 2` on. Byte zero is copied verbatim, which is why the protocol revision travels in
//! the clear.

/// Why a `crypt1` call could not be made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FastCryptError {
    /// `key[0]` would be read from an empty key. Java raises
    /// `ArrayIndexOutOfBoundsException` at bytecode offset 44.
    EmptyPassword,
}

impl core::fmt::Display for FastCryptError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            FastCryptError::EmptyPassword => f.write_str("FastCrypt1 needs at least one key byte"),
        }
    }
}

impl std::error::Error for FastCryptError {}

/// Which byte drives the feedback: the output for `Encrypt1`, the input for `Decrypt1`.
///
/// This is the *only* difference between the two methods — `javap` shows offset 116 loading
/// `arg 4` (the output array) in `Encrypt1` and `arg 0` (the input) in `Decrypt1`. Since the
/// input is the ciphertext when decrypting, both feed back the ciphertext.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Feedback {
    Output,
    Input,
}

/// Which of the two byte layouts to produce: `Decrypt1`/`Encrypt1` (the four-byte header, where
/// byte 0 is copied through and the loop starts at 1) or `Decrypt`/`Encrypt` (a body, where
/// every byte is transformed).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Layout {
    /// `Decrypt1`/`Encrypt1`: `out[0] = in[0]`, loop from index 1.
    Header,
    /// `Decrypt`/`Encrypt`: loop from index 0, no passthrough.
    Body,
}

fn crypt1(data: &[u8], password: &[u8], from: Feedback, layout: Layout) -> Result<Vec<u8>, FastCryptError> {
    let keylen = password.len();
    if keylen == 0 {
        return Err(FastCryptError::EmptyPassword);
    }
    let mut k = password.to_vec();
    let mut out = vec![0u8; data.len()];
    if data.is_empty() {
        // `Encrypt1` would raise at offset 136 (`out[0] = in[0]`); a zero-length run has no
        // byte to copy and no Filetopia packet is zero length, so this returns empty instead.
        return Ok(out);
    }
    // Offsets 43–51: `(byte)(k[0] - (byte)keylen)`, computed once from the *original* k[0].
    let mut prev = k[0].wrapping_sub(keylen as u8);
    let mut j = 0usize;
    let start = match layout {
        Layout::Header => 1,
        Layout::Body => 0,
    };
    for i in start..data.len() {
        if j == keylen {
            j = 0;
        }
        // Offsets 75–88: `k[j] = (byte)(1 + k[j] * 13)`. Not `k[j] * 14`.
        k[j] = k[j].wrapping_mul(13).wrapping_add(1);
        // Offsets 89–103.
        out[i] = data[i] ^ k[j];
        // Offsets 104–116.
        k[j] ^= prev;
        // Offsets 116–121.
        prev = match from {
            Feedback::Output => out[i],
            Feedback::Input => data[i],
        };
        j += 1;
    }
    // Offsets 132–139 in `Encrypt1`/`Decrypt1` only: byte zero is never transformed there.
    // `Decrypt`/`Encrypt` have no such instruction and return the transformed byte.
    if layout == Layout::Header {
        out[0] = data[0];
    }
    Ok(out)
}

/// `FastCrypt.Encrypt1(data, password, n)`: the first `n` bytes, encrypted.
pub fn encrypt1(data: &[u8], password: &[u8]) -> Result<Vec<u8>, FastCryptError> {
    crypt1(data, password, Feedback::Output, Layout::Header)
}

/// `FastCrypt.Decrypt1(data, password, n)`: the first `n` bytes, decrypted.
pub fn decrypt1(data: &[u8], password: &[u8]) -> Result<Vec<u8>, FastCryptError> {
    crypt1(data, password, Feedback::Input, Layout::Header)
}

/// `FastCrypt.Decrypt` — the cipher a packet **body** arrives under.
///
/// Different from [`decrypt1`] in exactly two bytecode facts: the loop starts at index 0 and
/// there is no `out[0] = in[0]`. A body is therefore the header cipher shifted one byte with
/// the passthrough removed.
pub fn decrypt_body(data: &[u8], password: &[u8]) -> Result<Vec<u8>, FastCryptError> {
    crypt1(data, password, Feedback::Input, Layout::Body)
}

/// `FastCrypt.Encrypt` — the inverse of [`decrypt_body`].
///
/// The client's writer is the `ByteBuffer` overload; this is the byte-slice form of the same
/// recurrence with the feedback taken from the output.
pub fn encrypt_body(data: &[u8], password: &[u8]) -> Result<Vec<u8>, FastCryptError> {
    crypt1(data, password, Feedback::Output, Layout::Body)
}

/// The pad for `n` bytes under `password` — `Encrypt1` applied to zeros.
///
/// Equal to `encrypt1(&vec![0; n], password)` for any `n`, and independent of any plaintext
/// only while `n <= password.len()`.
pub fn keystream(password: &[u8], n: usize) -> Result<Vec<u8>, FastCryptError> {
    encrypt1(&vec![0u8; n], password)
}
