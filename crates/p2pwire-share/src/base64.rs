//! Base64 without padding, as Share's node strings are written.
//!
//! The reference uses Java's `BASE64Encoder` (which wraps lines and pads) and then
//! `replaceAll("=", "")`; decoding re-pads to a multiple of four before handing the text
//! back. That round trip is exactly what [`encode`] and [`decode`] do — no line breaks,
//! because `replaceAll` strips only `=` and the strings Share carries contain none.
//!
//! The alphabet is RFC 4648's standard one, which is what `sun.misc.BASE64Encoder` emits.

use crate::ShareError;

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

fn value(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'+' => Some(62),
        b'/' => Some(63),
        _ => None,
    }
}

/// Encode with trailing `=` stripped.
pub fn encode(src: &[u8]) -> String {
    let mut out = String::with_capacity(src.len().div_ceil(3) * 4);
    for chunk in src.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = *chunk.get(1).unwrap_or(&0) as u32;
        let b2 = *chunk.get(2).unwrap_or(&0) as u32;
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(ALPHABET[(n >> 18) as usize & 63] as char);
        out.push(ALPHABET[(n >> 12) as usize & 63] as char);
        if chunk.len() > 1 {
            out.push(ALPHABET[(n >> 6) as usize & 63] as char);
        }
        if chunk.len() > 2 {
            out.push(ALPHABET[n as usize & 63] as char);
        }
    }
    out
}

/// Decode, padding the text first the way the reference's `shareBase64Decode` does.
pub fn decode(src: &str) -> Result<Vec<u8>, ShareError> {
    let bytes = src.as_bytes();
    let mut values = Vec::with_capacity(bytes.len());
    for &c in bytes {
        match value(c) {
            Some(v) => values.push(v),
            None => return Err(ShareError::Base64),
        }
    }
    // A text whose length is not a multiple of four carries 1 or 2 leftover chars; 1 cannot
    // occur in base64 (a single char has six bits, fewer than one byte).
    if values.len() % 4 == 1 {
        return Err(ShareError::Base64);
    }
    let mut out = Vec::with_capacity(values.len() / 4 * 3);
    for chunk in values.chunks(4) {
        let mut n = 0u32;
        for (i, v) in chunk.iter().enumerate() {
            n |= (*v as u32) << (18 - 6 * i);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Ok(out)
}
