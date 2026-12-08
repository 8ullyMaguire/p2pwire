//! The textual form of a key hash and the `%` reference built on it.
//!
//! `ny_binhash2aschash` (`71/util.cpp:196`) writes each byte with `sprintf("%02x")` and
//! `strcat`s the pieces, so the text is thirty-two lowercase hex characters with no
//! separators. `mf_CKey_0040` (`71/CKey.cpp:214`) recognises a key reference as exactly
//! thirty-three bytes beginning with `'%'`:
//!
//! ```text
//!   if (! ((int)*arg_0!='%' || local_00!=33)) { ny_aschash2binhash(arg_0+1, local_05); ... }
//! ```
//!
//! and compares the result against the key's own sixteen bytes.
//!
//! The reader `ny_aschash2binhash` is `sscanf(src + i*2, "%2x", &v)` with `break` on
//! failure, which leaves every later byte of the destination as it was — a malformed
//! reference yields a hash that is partly whatever the caller's buffer already held. This
//! module refuses malformed text instead of reproducing that, because a hash that is
//! silently half-stale cannot be reported as a failure at the point it happens.

use crate::WinnyError;

/// A hash renders as this many characters.
pub const HASH_TEXT_LEN: usize = 32;
/// A key reference is `'%'` followed by [`HASH_TEXT_LEN`] characters.
pub const HASH_REF_LEN: usize = 1 + HASH_TEXT_LEN;
/// The sign a key reference begins with.
pub const HASH_REF_SIGN: u8 = b'%';

/// Render sixteen bytes the way `ny_binhash2aschash` does.
pub fn to_text(hash: &[u8; 16]) -> String {
    let mut s = String::with_capacity(HASH_TEXT_LEN);
    for b in hash {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn nibble(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

/// Parse thirty-two hex characters. Upper case is accepted, as `%2x` does.
pub fn from_text(text: &str) -> Result<[u8; 16], WinnyError> {
    let bytes = text.as_bytes();
    if bytes.len() != HASH_TEXT_LEN {
        return Err(WinnyError::BadHashText { len: bytes.len() });
    }
    let mut out = [0u8; 16];
    for (i, slot) in out.iter_mut().enumerate() {
        let hi = nibble(bytes[i * 2]).ok_or(WinnyError::BadHashText { len: bytes.len() })?;
        let lo = nibble(bytes[i * 2 + 1]).ok_or(WinnyError::BadHashText { len: bytes.len() })?;
        *slot = (hi << 4) | lo;
    }
    Ok(out)
}

/// A key reference: `'%'` then the hash's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct HashRef {
    /// The sixteen bytes the reference names.
    pub hash: [u8; 16],
}

impl HashRef {
    /// The thirty-three bytes `mf_CKey_0040` compares.
    pub fn to_bytes(self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HASH_REF_LEN);
        out.push(HASH_REF_SIGN);
        out.extend_from_slice(to_text(&self.hash).as_bytes());
        out
    }

    /// Read a reference, requiring the sign and the exact length.
    pub fn from_bytes(bytes: &[u8]) -> Result<HashRef, WinnyError> {
        if bytes.len() != HASH_REF_LEN || bytes[0] != HASH_REF_SIGN {
            return Err(WinnyError::BadHashRef { len: bytes.len() });
        }
        let text = std::str::from_utf8(&bytes[1..]).map_err(|_| WinnyError::BadHashRef {
            len: bytes.len(),
        })?;
        Ok(HashRef { hash: from_text(text)? })
    }
}

impl std::fmt::Display for HashRef {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "%{}", to_text(&self.hash))
    }
}

impl std::str::FromStr for HashRef {
    type Err = WinnyError;
    fn from_str(s: &str) -> Result<Self, Self::Err> {
        HashRef::from_bytes(s.as_bytes())
    }
}
