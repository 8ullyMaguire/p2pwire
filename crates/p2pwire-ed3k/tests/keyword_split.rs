//! §10.1's name split: words, the unspaced-pair rule, and the keywords that give targets.
//!
//! The spec carries four worked examples (§10.1's table), and they are the oracle here —
//! `The.Big_Sleep (1946) [1080p].mkv`, `Ça-va_ÉTÉ.MP3`, `Straße.ﬁnal.txt` and
//! `東京物語 Tokyo Story.avi`. They cover the four things that are easy to get wrong:
//! case folding across non-ASCII, ligature normalisation, an extension that also occurs
//! in the name, and an unspaced script's overlapping pairs.

use p2pwire_ed3k::kad::{keywords, words, EXT_MAX_CHARS, KEYWORD_MIN_BYTES};

#[test]
fn the_big_sleep() {
    // §10.1: words `the` `big` `sleep` `1946` `1080p` `mkv`, keywords all but `mkv`.
    let name = "The.Big_Sleep (1946) [1080p].mkv";
    assert_eq!(words(name), vec!["the", "big", "sleep", "1946", "1080p", "mkv"]);
    assert_eq!(keywords(name), vec!["the", "big", "sleep", "1946", "1080p"]);
}

#[test]
fn ca_va_ete() {
    // Case folding: `Ça` -> `ça`, `ÉTÉ` -> `été`. The extension `MP3` -> `mp3`.
    let name = "Ça-va_ÉTÉ.MP3";
    assert_eq!(words(name), vec!["ça", "va", "été", "mp3"]);
    assert_eq!(keywords(name), vec!["ça", "va", "été"]);
}

#[test]
fn strasse_final_txt() {
    // `Straße` -> `strasse` (full case folding), `ﬁnal` -> `final` (NFKC of U+FB01).
    let name = "Straße.ﬁnal.txt";
    assert_eq!(words(name), vec!["strasse", "final", "txt"]);
    assert_eq!(keywords(name), vec!["strasse", "final"]);
}

#[test]
fn tokyo_story_overlapping_pairs() {
    // §10.1: `東京物語` is one unspaced run of 4, so its pairs are `東京` `京物` `物語`.
    let name = "東京物語 Tokyo Story.avi";
    assert_eq!(words(name), vec!["東京", "京物", "物語", "tokyo", "story", "avi"]);
    assert_eq!(keywords(name), vec!["東京", "京物", "物語", "tokyo", "story"]);
}

#[test]
fn a_word_of_one_byte_is_not_a_keyword() {
    // §10.1: "Keywords = words ≥ 2 bytes in UTF-8". `a` is 1 byte, and in `a.bin` the only
    // other word IS the extension, so nothing survives — the first version of this test
    // expected `bin` and the code was right to drop it.
    assert_eq!(keywords("a.bin"), Vec::<String>::new(), "`a` too short, `bin` is the extension");
    assert_eq!(keywords("a.bin.dat"), vec!["bin"], "`a` dropped, `.dat` is the extension");
    assert_eq!(keywords("Été.txt"), vec!["été"], "été is 5 bytes in UTF-8");
    assert_eq!(KEYWORD_MIN_BYTES, 2);
}

#[test]
fn the_extension_must_be_one_to_eight_letters_or_digits() {
    // §10.1 step 4: "1 to 8 code points, all category L or N". `mkv` qualifies.
    assert_eq!(words("file.mkv"), vec!["file", "mkv"]);
    // Nine characters is not an extension, so it stays a word and a keyword.
    assert_eq!(keywords("file.abcdefghi"), vec!["file", "abcdefghi"]);
    // A digit-only extension qualifies.
    assert_eq!(keywords("file.1080"), vec!["file"]);
    // A name without a dot has no extension.
    assert_eq!(keywords("noext"), vec!["noext"]);
    assert_eq!(EXT_MAX_CHARS, 8);
}

#[test]
fn an_extension_word_is_removed_even_where_it_recurs() {
    // §10.1: "minus the words steps 2 and 3 make of the extension ... also where such a word
    // occurs elsewhere in the name: words are distinct, so `Avi.Love.avi` has the keyword
    // `love` alone."
    assert_eq!(words("Avi.Love.avi"), vec!["avi", "love"]);
    assert_eq!(keywords("Avi.Love.avi"), vec!["love"]);
}

#[test]
fn targets_are_the_keywords_hashed_with_the_keyword_context() {
    // §10.1: `H("ed3k v1 keyword", level(1) ‖ word)[0..16)`, level 0 on Kad in version 1.
    use p2pwire_ed3k::hash::h128;
    use p2pwire_ed3k::kad::keyword_targets;

    let targets = keyword_targets("The.Big_Sleep (1946) [1080p].mkv");
    assert_eq!(targets.len(), 5, "five keywords");

    let mut preimage = Vec::from([0u8]); // level 0
    preimage.extend_from_slice(b"the");
    assert_eq!(targets[0], h128("ed3k v1 keyword", &preimage), "first keyword target");
}
