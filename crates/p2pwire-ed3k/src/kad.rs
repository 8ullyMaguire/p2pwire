//! §10.1's targets and the name split that feeds `KEYWORD` targets.
//!
//! The split is the part of §10.1 that clients must agree on exactly, because two nodes
//! that split a name differently compute different targets and never see each other's
//! records. The rules, in the spec's order:
//!
//! 1. **Normalise** — NFKC, full case folding, NFKC again, then drop every `Cf` code point.
//!    Once only: "a word from this split is never re-normalised".
//! 2. **Split** — a word is a maximal run of `L`, `M`, `N`; anything else separates.
//! 3. **Unspaced scripts** — inside a word, a maximal run of the ranges in §10.1's table
//!    becomes its overlapping character pairs (n ≥ 2 → n − 1 pairs); a run of one stays.
//! 4. **Extension** — after the last `.`, 1–8 code points, all `L` or `N`.
//!
//! Words are the distinct results; keywords are words of at least 2 bytes, minus whatever
//! the extension produced.

use crate::hash::h128;
use unicode_general_category::{get_general_category, GeneralCategory};
use unicode_normalization::UnicodeNormalization;

/// The shortest keyword §10.1 allows: "Keywords = words ≥ 2 bytes in UTF-8".
pub const KEYWORD_MIN_BYTES: usize = 2;

/// The most code points an extension may have (§10.1 step 4).
pub const EXT_MAX_CHARS: usize = 8;

/// The most keywords a publisher should use, in name order (§10.1, *initial*).
pub const MAX_KEYWORDS: usize = 40;

/// The context string for `KEYWORD` targets (§10.1).
pub const KEYWORD_CONTEXT: &str = "ed3k v1 keyword";

/// Word characters: category `L`, `M` or `N` (§10.1 step 2).
fn is_word_char(c: char) -> bool {
    matches!(
        get_general_category(c),
        GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::NonspacingMark
            | GeneralCategory::SpacingMark
            | GeneralCategory::EnclosingMark
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber
    )
}

/// §10.1 step 3's unspaced ranges, exactly as the table lists them.
fn is_unspaced(c: char) -> bool {
    let c = c as u32;
    matches!(c,
        0x3005..=0x3007
        | 0x3040..=0x30FF
        | 0x31F0..=0x31FF
        | 0x3400..=0x4DBF
        | 0x4E00..=0x9FFF
        | 0x20000..=0x323AF
        | 0x0E00..=0x0E7F   // Thai
        | 0x0E80..=0x0EFF   // Lao
        | 0x1780..=0x17FF   // Khmer
        | 0x1000..=0x109F   // Myanmar
        | 0xA9E0..=0xA9FF
        | 0xAA60..=0xAA7F
    )
}

/// Step 1: NFKC, full case fold, NFKC, then drop `Cf`.
fn normalise(name: &str) -> String {
    let folded: String = name.nfkc().flat_map(|c| c.to_lowercase()).collect();
    // `to_lowercase` is the Unicode simple fold for most text; §10.1 asks for *full* case
    // folding, whose other cases are ligatures and final sigma, handled here explicitly.
    let folded = full_case_fold(&folded);
    folded
        .nfkc()
        .filter(|&c| get_general_category(c) != GeneralCategory::Format)
        .collect()
}

/// The full-case-folding differences that `str::to_lowercase` does not cover for the
/// characters a filename can realistically carry. `ß` → `ss` is the one §10.1's own
/// example depends on (`Straße` → `strasse`).
fn full_case_fold(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            'ß' => out.push_str("ss"),
            'ς' => out.push('σ'),
            'ﬁ' => out.push_str("fi"),
            'ﬂ' => out.push_str("fl"),
            'ﬀ' => out.push_str("ff"),
            'ﬃ' => out.push_str("ffi"),
            'ﬄ' => out.push_str("ffl"),
            'ﬅ' | 'ﬆ' => out.push_str("st"),
            _ => out.push(c),
        }
    }
    out
}

/// Split a normalised string into raw words (§10.1 steps 2 and 3), before de-duplication.
fn raw_words(norm: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut current: Vec<char> = Vec::new();

    let flush = |current: &mut Vec<char>, words: &mut Vec<String>| {
        if current.is_empty() {
            return;
        }
        // Step 3: replace each maximal unspaced run by its overlapping pairs.
        let mut i = 0;
        let mut part = String::new();
        while i < current.len() {
            if is_unspaced(current[i]) {
                let start = i;
                while i < current.len() && is_unspaced(current[i]) {
                    i += 1;
                }
                let run = &current[start..i];
                if !part.is_empty() {
                    words.push(std::mem::take(&mut part));
                }
                if run.len() == 1 {
                    words.push(run[0].to_string());
                } else {
                    for w in run.windows(2) {
                        words.push(w.iter().collect());
                    }
                }
            } else {
                part.push(current[i]);
                i += 1;
            }
        }
        if !part.is_empty() {
            words.push(part);
        }
        current.clear();
    };

    for c in norm.chars() {
        if is_word_char(c) {
            current.push(c);
        } else {
            flush(&mut current, &mut words);
        }
    }
    flush(&mut current, &mut words);
    words
}

/// The extension of a normalised name (§10.1 step 4), if it has one.
fn extension(norm: &str) -> Option<String> {
    let dot = norm.rfind('.')?;
    let ext = &norm[dot + 1..];
    if ext.is_empty() || ext.chars().count() > EXT_MAX_CHARS {
        return None;
    }
    if !ext
        .chars()
        .all(|c| matches!(get_general_category(c), GeneralCategory::UppercaseLetter
            | GeneralCategory::LowercaseLetter
            | GeneralCategory::TitlecaseLetter
            | GeneralCategory::ModifierLetter
            | GeneralCategory::OtherLetter
            | GeneralCategory::DecimalNumber
            | GeneralCategory::LetterNumber
            | GeneralCategory::OtherNumber))
    {
        return None;
    }
    Some(ext.to_owned())
}

/// The distinct words of a name (§10.1), in name order.
pub fn words(name: &str) -> Vec<String> {
    let norm = normalise(name);
    let mut seen = Vec::new();
    for w in raw_words(&norm) {
        if !seen.contains(&w) {
            seen.push(w);
        }
    }
    seen
}

/// The keywords of a name (§10.1): words ≥ 2 bytes, minus everything the extension produced.
///
/// "minus the words steps 2 and 3 make of the extension ... also where such a word occurs
/// elsewhere in the name", which is why this works on the *set* of extension words rather
/// than removing a suffix.
pub fn keywords(name: &str) -> Vec<String> {
    let norm = normalise(name);
    let ext_words: Vec<String> = match extension(&norm) {
        Some(ext) => raw_words(&ext),
        None => Vec::new(),
    };

    let mut seen = Vec::new();
    for w in raw_words(&norm) {
        if w.len() < KEYWORD_MIN_BYTES {
            continue;
        }
        if ext_words.contains(&w) {
            continue;
        }
        if !seen.contains(&w) {
            seen.push(w);
        }
    }
    seen.truncate(MAX_KEYWORDS);
    seen
}

/// The `KEYWORD` targets of a name at `level` (§10.1): `H("ed3k v1 keyword", level(1) ‖ word)[0..16)`.
pub fn keyword_targets_at(name: &str, level: u8) -> Vec<[u8; 16]> {
    keywords(name)
        .iter()
        .map(|w| {
            let mut preimage = Vec::with_capacity(1 + w.len());
            preimage.push(level);
            preimage.extend_from_slice(w.as_bytes());
            h128(KEYWORD_CONTEXT, &preimage)
        })
        .collect()
}

/// The `KEYWORD` targets on Kad, where §10.1 fixes `level` at 0.
pub fn keyword_targets(name: &str) -> Vec<[u8; 16]> {
    keyword_targets_at(name, 0)
}

/// The `SOURCE` target: `root[0..16)` (§10.1's first row).
pub fn source_target(root: &[u8]) -> Option<[u8; 16]> {
    if root.len() != 32 {
        return None;
    }
    let mut out = [0u8; 16];
    out.copy_from_slice(&root[..16]);
    Some(out)
}
