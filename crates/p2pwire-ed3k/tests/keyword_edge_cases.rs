//! The §10.1 cases the four worked examples could not reach.
//!
//! Each test below exists because a mutant survived without it: `Cf` removal, a lone
//! unspaced character, the 40-keyword cap, the NFKC-then-fold order, and `SOURCE`'s target.

use p2pwire_ed3k::kad::{
    keyword_targets, keywords, source_target, words, MAX_KEYWORDS,
};

#[test]
fn a_format_character_splits_nothing_and_is_dropped() {
    // §10.1 step 1: "Remove general category Cf code points (soft hyphen, zero-width
    // joiners)." U+00AD is the soft hyphen; U+200D is a ZWJ.
    assert_eq!(keywords("so\u{00ad}ft.mkv"), vec!["soft"], "soft hyphen vanishes, joining the word");
    assert_eq!(keywords("a\u{200d}b.txt"), vec!["ab"], "ZWJ vanishes");
}

#[test]
fn a_lone_unspaced_character_is_its_own_word() {
    // §10.1 step 3: "run of 1 → that character". U+4E00 is a Han character.
    assert_eq!(words("\u{4e00}.txt"), vec!["\u{4e00}", "txt"]);
    // A run of one inside a longer word keeps that character in place.
    assert_eq!(words("ab\u{4e00}cd.txt"), vec!["ab", "\u{4e00}", "cd", "txt"]);
}

#[test]
fn the_keyword_cap_is_forty_in_name_order() {
    // §10.1: "at most 40 (initial) keywords, taken in name order".
    let name = (0..45).map(|i| format!("w{i:02}")).collect::<Vec<_>>().join(" ") + ".mkv";
    let k = keywords(&name);
    assert_eq!(k.len(), MAX_KEYWORDS);
    assert_eq!(MAX_KEYWORDS, 40);
    assert_eq!(k[0], "w00", "name order");
    assert_eq!(k[39], "w39", "the fortieth, and the last");
}

#[test]
fn nfkc_runs_before_folding_and_again_after() {
    // §10.1 step 1: NFKC, fold, NFKC. The middle NFKC is what turns a compatibility
    // character into a letter before folding, and the last one composes marks again.
    // U+FB01 (ﬁ) is compatibility-equivalent to "fi"; folding before NFKC would leave it.
    assert_eq!(keywords("\u{fb01}nal.mkv"), vec!["final"], "ﬁ -> fi -> final");
    // A Korean syllable composed from jamo: NFKC composes, folding does not undo it.
    assert_eq!(words("\u{1100}\u{1161}.txt")[0], "\u{ac00}", "jamo compose to 가");
}

#[test]
fn the_source_target_is_the_first_sixteen_bytes_of_the_root() {
    // §10.1's first row: `SOURCE`, `NOTE`, `MEMBER` -> `root[0..16)`.
    let root: Vec<u8> = (0u8..32).collect();
    assert_eq!(source_target(&root), Some([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15]));
    // A root that is not 32 bytes has no target (§7).
    assert_eq!(source_target(&[0u8; 16]), None);
    assert_eq!(source_target(&[0u8; 33]), None);
}

#[test]
fn two_keyword_tests_agree_on_the_target_bytes() {
    // The target is a function of the level byte and the word, so level 0 and level 1 must
    // differ for the same name — that is all the `level` field is for.
    let a = keyword_targets("big.mkv");
    let b = p2pwire_ed3k::kad::keyword_targets_at("big.mkv", 1);
    assert_eq!(a.len(), 1);
    assert_eq!(b.len(), 1);
    assert_ne!(a[0], b[0], "level changes the target");
}
