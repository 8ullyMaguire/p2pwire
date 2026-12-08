//! The sixteen-bit bucket a search string is keyed under.
//!
//! `CMainControl::mf_CMainControl_0590` (`71/CMainControl.cpp:3423`) returns the bucket
//! that `m_KeySearchTable_.insert(make_pair(local_03, hash))` uses, so it decides which
//! keys a query is even compared against. Being wrong here loses hits silently — nothing
//! errors, the search simply returns less.
//!
//! ```text
//! if (s[0] == '%') { ny_aschash2binhash(s+1, h); return (h[0] << 8) | h[1]; }
//! for (i = 0; s[i] != 0; ) {
//!     if (s[i] == 0x81 && s[i+1] == 0x40) { i += 2; continue; }   // dead, see below
//!     if (iskanji(s[i]))                  return (s[i] << 8) | s[i+1];
//!     if (iskanji(s[i]) || iskanji(s[i+1])) { i += 1; continue; }
//!     a = s[i]; b = s[i+1];
//!     if ('a' <= a && a <= 'z') a += 224;                          // wraps, see below
//!     if ('a' <= b && b <= 'z') b += 224;
//!     return (a << 8) | b;
//! }
//! return 0;
//! ```
//!
//! The skip branch looks like it discards Shift-JIS ideographic spaces, and it never runs.
//! The comparison is written `(short)((int)*(arg_0+local_00)) != 129` on a **signed**
//! `char`, so for any byte above `0x7F` the left side is negative and the test is true
//! whatever the second byte is; `!(true || x)` is false. Compiling the function and
//! running it (`scratch/bucket_check.c`) returns `0x8140` for `81 40`, which is the
//! double-byte pair, not a skip. The crate reproduces the compiled behaviour — the
//! source's evident intent is unobservable in the artefact.
//!
//! The fold is `unsigned char` arithmetic, so `'a' + 224` is `0x141` in an `int` and
//! `0x41` once stored back — which is `'A'`. The case fold therefore lands on the
//! upper-case range by wrapping, and `"ab"` and `"AB"` share a bucket.
//!
//! "Rather than subtracting 32" is not a distinction: 224 and -32 are the same residue
//! modulo 256, so `c.wrapping_add(224)` and `c.wrapping_sub(32)` agree for every byte and
//! no test can separate them. A mutation run that swaps one for the other *will* survive,
//! and that survivor is equivalent code rather than an uncovered branch — the guard, not
//! the constant, is what the tests own.

use crate::hashref;

/// `ny_iskanji` (`71/util.cpp:88`): a Shift-JIS lead byte, and nothing else.
pub fn is_kanji(ch: u8) -> bool {
    (129..=159).contains(&ch) || ch >= 224
}

fn fold(c: u8) -> u8 {
    if c.is_ascii_lowercase() {
        c.wrapping_add(224)
    } else {
        c
    }
}

/// The bucket `mf_CMainControl_0590` returns for `s`.
pub fn query_bucket(s: &[u8]) -> u16 {
    if s.first() == Some(&b'%') {
        // The artefact parses the text leniently; here a malformed reference is not a
        // bucket at all, and returning zero would silently hide the key.
        if let Some(text) = s.get(1..33).and_then(|t| std::str::from_utf8(t).ok()) {
            if let Ok(h) = hashref::from_text(text) {
                return u16::from_be_bytes([h[0], h[1]]);
            }
        }
        return 0;
    }

    let mut i = 0usize;
    while let Some(&c) = s.get(i) {
        // A terminator ends the scan, as the reference's `while (s[i] != 0)` does. It has
        // to be checked before `next` is defaulted, or a zero byte looks like a pair
        // whose second byte is also zero and the loop never advances.
        if c == 0 {
            break;
        }
        let next = s.get(i + 1).copied().unwrap_or(0);
        if is_kanji(c) {
            return u16::from_be_bytes([c, next]);
        }
        if is_kanji(next) {
            i += 1;
            continue;
        }
        return u16::from_be_bytes([fold(c), fold(next)]);
    }
    0
}
