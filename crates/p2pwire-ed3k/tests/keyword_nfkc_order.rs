//! The NFKC-before-fold step, tested with the one character that can tell it from
//! fold-then-NFKC: U+FF21, FULLWIDTH LATIN CAPITAL LETTER A.
//!
//! §10.1 step 1: "NFKC, then full case folding, then NFKC again." For U+FF21 that means
//! NFKC gives `A`, folding gives `a`. Remove the leading NFKC and folding gives fullwidth
//! `ａ` (U+FF41) instead — a different string, and a 3-byte keyword where there was 1.

use p2pwire_ed3k::kad::{keywords, words};

#[test]
fn a_fullwidth_capital_folds_to_plain_ascii() {
    assert_eq!(words("\u{ff21}.txt"), vec!["a", "txt"], "U+FF21 -> A -> a");
    // The keyword is one byte, so it is dropped: a fullwidth name has no keyword at all.
    assert_eq!(keywords("\u{ff21}.txt"), Vec::<String>::new());
    // Under fold-then-NFKC the word would be `ａ`, three bytes, and it would survive.
    assert_eq!(keywords("\u{ff21}.bin"), Vec::<String>::new(), "still nothing: `a` is 1 byte");
}

#[test]
fn a_fullwidth_word_becomes_ascii_and_keeps_its_keyword() {
    // Four fullwidth letters: NFKC makes them ASCII `test`, 4 bytes, so it IS a keyword.
    assert_eq!(words("\u{ff54}\u{ff45}\u{ff53}\u{ff54}.mkv"), vec!["test", "mkv"]);
    assert_eq!(keywords("\u{ff54}\u{ff45}\u{ff53}\u{ff54}.mkv"), vec!["test"]);
}

#[test]
fn the_trailing_nfkc_recomposes_a_decomposed_letter() {
    // `a` + U+0301 composes to `á`; without the trailing NFKC the word would be two code
    // points and 3 bytes, and the byte count is what the keyword rule looks at.
    assert_eq!(words("a\u{0301}.txt"), vec!["á", "txt"]);
    assert_eq!(keywords("a\u{0301}.txt"), vec!["\u{e1}"], "one precomposed code point");
}

#[test]
fn a_math_bold_capital_proves_nfkc_precedes_folding() {
    // U+1D400 MATHEMATICAL BOLD CAPITAL A. NFKC gives `A`, then folding gives `a` —
    // a 1-byte keyword, so nothing survives. Fold first and U+1D400's lowercase is itself
    // (it has no lowercase mapping), so NFKC then yields `A`: a 1-byte word too, but a
    // CAPITAL one, and the two implementations would disagree on the target bytes.
    assert_eq!(words("\u{1d400}.txt"), vec!["a", "txt"], "NFKC before fold gives lowercase");
    assert_eq!(keywords("\u{1d400}.txt"), Vec::<String>::new());

    // With more letters the difference reaches the keyword itself: `\u{1d400}bc` -> `abc`,
    // where fold-then-NFKC would give `Abc`.
    assert_eq!(words("\u{1d400}bc.mkv"), vec!["abc", "mkv"]);
    assert_eq!(keywords("\u{1d400}bc.mkv"), vec!["abc"]);
}
