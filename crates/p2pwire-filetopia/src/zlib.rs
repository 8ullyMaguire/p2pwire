//! The body codec: zlib-wrapped deflate (RFC 1950).
//!
//! The client uses `new Deflater()` / `new Inflater()` — no-argument constructors — so a body is
//! a **zlib stream**, not raw deflate: the first byte is `0x78` (CMF), not a deflate block
//! header.
//!
//! This module implements the codec **correctly**, which is a deliberate difference from the
//! client: `org.filetopia.core.util.Zlib` sizes both buffers from the length it was handed, so
//! it truncates a compressed stream that grows and a plaintext that expands past
//! `CalcSize(compressed)`. Measured on the client: `compress(1000 * 'a')` is 17 bytes and its
//! own `decompress` of that returns **512**. Reproducing that would mean shipping a codec that
//! corrupts data, so this crate does not; `tests/zlib.rs` records the defect and proves that the
//! client's streams inflate here.

/// Hex decoding, exposed for the fixtures in this crate's tests.
pub fn unhex_pub(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}

/// A zlib body could not be produced or read.
#[derive(Debug)]
pub enum ZlibError {
    /// The stream is not valid zlib, or is truncated.
    Invalid(String),
}

impl core::fmt::Display for ZlibError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            ZlibError::Invalid(e) => write!(f, "not a zlib stream: {e}"),
        }
    }
}

impl std::error::Error for ZlibError {}

/// Compress a body into a zlib stream.
pub fn deflate(plain: &[u8]) -> Result<Vec<u8>, ZlibError> {
    use flate2::write::ZlibEncoder;
    use std::io::Write;
    let mut e = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
    e.write_all(plain).map_err(|e| ZlibError::Invalid(e.to_string()))?;
    e.finish().map_err(|e| ZlibError::Invalid(e.to_string()))
}

/// Inflate a zlib stream back to a body.
///
/// A truncated stream is an error rather than a short result: a body that ends early is a
/// corrupt packet, and returning the prefix would hide it.
pub fn inflate(comp: &[u8]) -> Result<Vec<u8>, ZlibError> {
    use flate2::read::ZlibDecoder;
    use std::io::Read;
    let mut d = ZlibDecoder::new(comp);
    let mut out = Vec::new();
    d.read_to_end(&mut out).map_err(|e| ZlibError::Invalid(e.to_string()))?;
    Ok(out)
}
