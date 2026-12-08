//! The obfuscated filename field — `CKey::mf_CKey_0280` (`71/CKey.cpp`) and the cipher
//! it calls, `CRC4::{setupkey,crypter}` (`71/CRC4.cpp`).
//!
//! The class is named `CRC4` and is **RC4**: a 256-byte identity permutation, a
//! Fisher-Yates shuffle over repeating key material, then the PRGA. The known answer for
//! key `Key` and text `Plaintext` is `bbf316e8d940af0ad3`; no four-bit CRC produces that,
//! and the cipher's state is the 256-byte table, not a register.
//!
//! The field is delimited by whatever record contains it, so the two-byte prefix is the
//! only self-description:
//!
//! ```text
//! checksum form:  [sum: u16 LE][rc4(name)][00]
//! bare form:      [rc4(name)][00]
//! ```
//!
//! The key is one byte — the low byte of the plaintext byte-sum — plus a NUL, and
//! `setupkey` takes its length from `strlen`, so a sum of zero gives an **empty** key
//! and therefore all-zero key material rather than a zero-length key.
//!
//! `mf_CKey_0280` serves both directions and picks between them on the prefix: all zero
//! means "this is plaintext, encipher it", anything else means "this is ciphertext,
//! decipher it and verify". Because the cipher XORs, one call does both. That is why a
//! name whose sum is zero cannot round-trip — see
//! [`encode`]/[`decode`]'s handling and the `a_name_whose_sum_is_zero` test.

use crate::{Rc4, WinnyError};

/// What a name that fails its checksum decodes to: `local_02[0]='@'; ... local_02[2]='@';`
pub const CORRUPT_MARKER: u8 = b'@';

/// The 16-bit sum `mf_CKey_0280` computes over the plaintext.
pub fn checksum(name: &[u8]) -> u16 {
    name.iter()
        .fold(0u32, |a, &b| a.wrapping_add(b as u32)) as u16
}

/// Apply the cipher in place: `setupkey` + `crypter` for one buffer.
///
/// The key is `{byte, 0}` in the reference and its length comes from `strlen`, so the
/// NUL is not part of it. [`Rc4::new`] already stops the seed at its first zero, which is
/// the same rule, so the byte is passed alone and a zero byte gives the all-zero
/// key material a zero-length key produces.
pub fn cipher(name: &mut [u8], key_byte: u8) {
    let mut rc4 = Rc4::new(&[key_byte]);
    rc4.apply(name);
}

/// Encode a name, either with the checksum prefix or bare.
pub fn encode(name: &[u8], with_checksum: bool) -> Vec<u8> {
    let sum = checksum(name);
    let mut out = Vec::with_capacity(name.len() + 3);
    if with_checksum {
        out.extend_from_slice(&sum.to_le_bytes());
    }
    let mut body = name.to_vec();
    cipher(&mut body, sum as u8);
    out.extend_from_slice(&body);
    out.push(0);
    out
}

/// Decode a field, returning the name or [`CORRUPT_MARKER`].
///
/// `with_checksum` selects the framing; the length is the field's own length minus the
/// prefix and the NUL. The bare form is refused: it carries no checksum and therefore no
/// key.
pub fn decode(field: &[u8], with_checksum: bool) -> Result<Vec<u8>, WinnyError> {
    let head = if with_checksum { 2 } else { 0 };
    if field.len() < head + 1 {
        return Err(WinnyError::Truncated {
            need: head + 1,
            got: field.len(),
        });
    }
    let body_len = field.len() - head - 1;
    let mut body = field[head..head + body_len].to_vec();

    if !with_checksum {
        // There is nothing to decode *with*: the key is the low byte of the plaintext's
        // byte-sum, and the bare form transmits neither. `mf_CKey_0280` does not decode
        // this arm either — its bare arm writes `local_02+2`, a buffer that is already
        // deciphered — so a refusal is the honest answer rather than a guess that only
        // works when the sum happens to be recoverable.
        return Err(WinnyError::UnkeyedField);
    }

    let stored = u16::from_le_bytes([field[0], field[1]]);
    if stored == 0 {
        // Branch A: the prefix is zero, so the artefact assumes plaintext and enciphers.
        // Reproduced, not repaired — a name summing to zero cannot survive a round trip.
        let mut again = body;
        let sum = checksum(&again);
        cipher(&mut again, sum as u8);
        return Ok(again);
    }
    cipher(&mut body, stored as u8);
    if checksum(&body) == stored {
        Ok(body)
    } else {
        Ok(vec![CORRUPT_MARKER])
    }
}
