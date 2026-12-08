//! Search response frames: the strings a result carries.
//!
//! # Where the plaintext is
//!
//! **Not** in the `in` field. For an outbound frame `enc` records
//! `EVP_EncryptUpdate(dst, &outl, src, inl)`, so `in` is plaintext and `out` is
//! ciphertext. For an inbound frame `dec` records
//! `EVP_DecryptUpdate(dst, &outl, src, inl)`, so `in` is **ciphertext** and `out`
//! is the **plaintext**. Scanning `in` for the file names the GUI displayed gave
//! 0 hits across 3,732 inbound frames; scanning `out` found every one of them.
//!
//! # Measured layout
//!
//! Response plaintexts are sequences of `[1-byte length][that many ASCII bytes]`,
//! interleaved with binary fields. The strings are the user-visible parts of a
//! result: folder path components, file name, and the sharing user.
//!
//! From `captures/search-frozen.jsonl`, the 480-byte response that carried the
//! result the GUI listed as `olefonken - ubuntu tutu.mp3` from user
//! `Because_i_lives_is_you_Gawd.`:
//!
//! ```text
//!   @212  len 27  "olefonken - ubuntu tutu.mp3"     file name
//!   @398  len 28  "Because_i_lives_is_you_Gawd."    the user column
//! ```
//!
//! and the 860-byte response behind `065 Linux - Ubuntu.mp4`:
//!
//! ```text
//!   @294  len 22  "065 Linux - Ubuntu.mp4"
//!   @345  len 20  "Personal Development"            folder
//!   @367  len 31  "Mungi Ngomane - Everyday Ubuntu"
//!   @516  len 35  "Mungi Ngomane - Everyday Ubuntu.m4a"
//! ```
//!
//! Results appear twice in one frame, which is why each name shows up at two
//! offsets: 212/368 and 294/etc. That repetition is left alone rather than
//! de-duplicated, because it is in the captured bytes.
//!
//! # What this module does not claim
//!
//! * It does not know which string is the name, which is the folder, and which is
//!   the user: all three are plain length-prefixed strings and nothing measured
//!   distinguishes them structurally. [`ResultStrings::likely_file_name`] is a
//!   heuristic (the string with a file extension) and is documented as one.
//! * The numeric fields -- size, token counts -- are **not** located. The GUI shows
//!   `8,84 MB`; no 8,836,000-ish integer was matched to a field.
//! * Only lengths 3..=120 are scanned, which is where every observed string falls.

/// A length-prefixed ASCII string found inside a response plaintext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultString {
    /// Offset of the length byte.
    pub at: usize,
    /// The string.
    pub text: String,
}

/// Shortest string treated as one of a result's fields.
pub const MIN_STRING: usize = 3;

/// Longest string treated as one of a result's fields.
pub const MAX_STRING: usize = 120;

/// Every length-prefixed printable string in a response plaintext, in order.
pub fn scan_strings(pt: &[u8]) -> Vec<ResultString> {
    let mut out = Vec::new();
    let mut i = 0usize;
    while i < pt.len() {
        let n = pt[i] as usize;
        if (MIN_STRING..=MAX_STRING).contains(&n) && i + 1 + n <= pt.len() {
            let seg = &pt[i + 1..i + 1 + n];
            if seg.iter().all(|&c| (32..127).contains(&c)) {
                out.push(ResultString {
                    at: i,
                    text: String::from_utf8_lossy(seg).into_owned(),
                });
                i += 1 + n;
                continue;
            }
        }
        i += 1;
    }
    out
}

/// The strings of one response, with a marker for the one that looks like a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResultStrings {
    /// Every string found, in capture order.
    pub strings: Vec<ResultString>,
}

/// Extensions that make a string look like a file name rather than a folder or a
/// user. Measured against the GUI's list for the two searches captured.
const EXTENSIONS: [&str; 7] = [".mp3", ".mp4", ".mkv", ".m4a", ".avi", ".txt", ".flac"];

impl ResultStrings {
    /// Scan a response plaintext.
    pub fn parse(pt: &[u8]) -> Self {
        Self { strings: scan_strings(pt) }
    }

    /// The first string that ends in a known media/document extension.
    ///
    /// **A heuristic, not a decode.** It matches every result the GUI listed in
    /// this capture, but three of the GUI's rows had names truncated in the list
    /// view, and a name with no extension would not match at all.
    pub fn likely_file_name(&self) -> Option<&str> {
        self.strings
            .iter()
            .map(|s| s.text.as_str())
            .find(|t| {
                let l = t.to_ascii_lowercase();
                EXTENSIONS.iter().any(|e| l.ends_with(e))
            })
    }

    /// Every distinct string, in first-seen order.
    pub fn distinct(&self) -> Vec<&str> {
        let mut out: Vec<&str> = Vec::new();
        for s in &self.strings {
            if !out.contains(&s.text.as_str()) {
                out.push(&s.text);
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn scans_length_prefixed_strings() {
        let mut pt = vec![0x00, 0x1b];
        pt.extend_from_slice(b"olefonken - ubuntu tutu.mp3");
        pt.extend_from_slice(&[0xa2, 0x1e, 0x41]);
        pt.push(28);
        pt.extend_from_slice(b"Because_i_lives_is_you_Gawd.");
        let got = scan_strings(&pt);
        assert_eq!(got.len(), 2);
        assert_eq!(got[0].at, 1);
        assert_eq!(got[0].text, "olefonken - ubuntu tutu.mp3");
        assert_eq!(got[1].text, "Because_i_lives_is_you_Gawd.");
    }

    #[test]
    fn skips_a_length_byte_whose_string_is_not_printable() {
        let mut pt = vec![0x04];
        pt.extend_from_slice(&[0x01, 0x02, 0x03, 0x04]);
        assert!(scan_strings(&pt).is_empty());
    }

    #[test]
    fn picks_the_file_name_and_not_the_user() {
        let mut pt = vec![20];
        pt.extend_from_slice(b"Personal Development");
        pt.push(31);
        pt.extend_from_slice(b"Mungi Ngomane - Everyday Ubuntu");
        pt.push(35);
        pt.extend_from_slice(b"Mungi Ngomane - Everyday Ubuntu.m4a");
        let r = ResultStrings::parse(&pt);
        assert_eq!(r.likely_file_name(), Some("Mungi Ngomane - Everyday Ubuntu.m4a"));
        assert_eq!(r.distinct().len(), 3);
    }

    #[test]
    fn no_file_name_when_nothing_has_an_extension() {
        let mut pt = vec![20];
        pt.extend_from_slice(b"Personal Development");
        let r = ResultStrings::parse(&pt);
        assert_eq!(r.likely_file_name(), None);
    }
}
