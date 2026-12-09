//! The query bucket: `CMainControl::mf_CMainControl_0590` (`71/CMainControl.cpp:3423`),
//! which maps a search string to the sixteen-bit bucket
//! `m_KeySearchTable_` is keyed on.
//!
//! A string beginning with `'%'` is a key reference: its hash is decoded and the first
//! two bytes form the bucket. Anything else is scanned for the first usable *pair* of
//! bytes:
//!
//! * the pair `0x81 0x40` (an ideographic space in Shift-JIS) is skipped, two bytes at a
//!   time;
//! * a lead byte of a double-byte character is paired with its trail byte and returned;
//! * a pair that straddles a double-byte character advances one byte;
//! * otherwise the two bytes are folded — `'a'..='z'` gains 224, which **wraps to the
//!   upper-case range** — and `(a << 8) | b` is the bucket.
//!
//! `ny_iskanji` (`71/util.cpp:88`) is the definition of a lead byte here:
//! `(ch >= 129 && ch <= 159) || ch >= 224`.

use p2pwire_winny::bucket::{is_kanji, query_bucket};

#[test]
fn a_lead_byte_is_shift_jis_lead_range_only() {
    assert!(!is_kanji(0x80));
    assert!(is_kanji(0x81) && is_kanji(0x9F));
    assert!(!is_kanji(0xA0) && !is_kanji(0xDF));
    assert!(is_kanji(0xE0) && is_kanji(0xFF));
}

#[test]
fn two_ascii_bytes_are_folded_and_packed_high_byte_first() {
    // 'a' + 224 = 321, which is 0x141 in an int and 0x41 in an unsigned char: the fold
    // wraps into the upper-case range, so "ab" and "AB" share a bucket.
    assert_eq!(query_bucket(b"ab"), 0x4142);
    assert_eq!(query_bucket(b"AB"), 0x4142);
    assert_eq!(query_bucket(b"AB"), query_bucket(b"ab"));
    assert_eq!(query_bucket(b" a"), 0x2041, "a space is not folded");
    assert_eq!(query_bucket(b"a"), 0x4100, "a lone character pairs with the terminator");
}

#[test]
fn a_key_reference_uses_the_first_two_hash_bytes() {
    let text = b"%00010f107f80abcddeadbeef12345678";
    assert_eq!(query_bucket(text), 0x0001);
    let text = b"%ff001f107f80abcddeadbeef12345678";
    assert_eq!(query_bucket(text), 0xFF00);
}

#[test]
fn a_double_byte_pair_is_returned_whole() {
    // 日本 in Shift-JIS is 93 FA 96 7B.
    assert_eq!(query_bucket(&[0x93, 0xFA, 0x96, 0x7B]), 0x93FA);
    // And a pair that would straddle a double-byte character advances instead.
    assert_eq!(query_bucket(&[b'a', 0x93, 0xFA]), 0x93FA);
}

#[test]
fn the_ideographic_space_skip_never_fires_and_the_pair_is_returned() {
    // The skip is written `(short)((int)*(arg_0+i)) != 129` on a signed char, so for
    // 0x81 the left side is -127 and the condition is always true; the skip cannot run.
    // Compiled and run, the artefact returns 0x8140 for both of these — I had this
    // skipping when I read it, and the compiler disagreed.
    assert_eq!(query_bucket(&[0x81, 0x40]), 0x8140);
    assert_eq!(query_bucket(&[0x81, 0x40, b'a', b'b']), 0x8140,
        "the pair is taken before the fold is ever reached");
}

#[test]
fn nothing_usable_is_bucket_zero() {
    assert_eq!(query_bucket(b""), 0);
    assert_eq!(query_bucket(&[0]), 0, "a terminator is not a pair");
}

// --- two branches a mutation found unguarded ----------------------------------------------

#[test]
fn a_leading_zero_byte_is_bucket_zero_not_the_fold_of_a_pair() {
    // `while (s[i] != 0)` ends the scan before `next` is defaulted. Without that check the
    // zero byte is read as a pair member and the bucket becomes `00 41` instead of nothing.
    assert_eq!(p2pwire_winny::bucket::query_bucket(b"\0A"), 0);
    assert_eq!(p2pwire_winny::bucket::query_bucket(b""), 0);
}

#[test]
fn a_leading_kanji_pair_is_returned_unfolded() {
    // Only the ASCII path folds; a lead byte's partner is taken verbatim. `0x82 0x61` is a
    // kanji lead and a lowercase `a`, which would fold to `0x41` if the fold were applied.
    assert_eq!(p2pwire_winny::bucket::query_bucket(&[0x82, b'a']), 0x8261);
    assert_eq!(p2pwire_winny::bucket::query_bucket(&[0x82, b'A']), 0x8241);
}
