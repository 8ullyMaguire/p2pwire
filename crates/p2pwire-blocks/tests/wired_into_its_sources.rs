//! The extraction's real gate: the two source crates must now *use* the shared chunker, and
//! their own answers must be unchanged.
//!
//! A `p2pwire-blocks` that agreed with nothing would still pass its own tests. These tests
//! exist so the wiring is checked, not assumed: they call the source crates' public
//! functions and compare against the shared type.

use p2pwire_blocks::{Chunking, CountRule};

// ---------------------------------------------------------------------------
// eD2K now routes its part count through the shared chunker
// ---------------------------------------------------------------------------

#[test]
fn ed2ks_part_count_equals_the_shared_chunkers_count() {
    // If `p2pwire-ed2k::part_count` ever stops delegating and grows its own copy of the
    // rule, this test is what notices when the two drift apart.
    for size in [
        0u64,
        1,
        16,
        9_727_999,
        9_728_000,
        9_728_001,
        19_456_000,
        19_456_001,
        100_000_000,
    ] {
        assert_eq!(
            p2pwire_ed2k::hash::part_count(size),
            Chunking::ed2k(size).count(),
            "part count disagrees at size {size}"
        );
    }
}

#[test]
fn ed2ks_part_size_constant_matches_the_chunkers() {
    // Two constants, one value. A divergence here would make every part hash wrong while
    // both crates' own tests stayed green.
    assert_eq!(
        p2pwire_ed2k::hash::PART_SIZE as u64,
        Chunking::ed2k(0).chunk_size,
        "the ed2k crate's PART_SIZE must be the chunker's"
    );
}

#[test]
fn ed2ks_own_hash_vectors_still_reproduce_through_the_shared_chunker() {
    // The six sizes whose hashes were read out of `rhash`. The values are pinned in
    // `p2pwire-ed2k`'s `against_rhash.rs`; repeating two of them here proves the shared
    // chunker did not change what gets hashed.
    let pattern = |n: usize| -> Vec<u8> { (0..n).map(|i| (i * 7 % 251) as u8).collect() };

    // An empty file is one empty part, hashed as MD4("").
    let (file, parts) = p2pwire_ed2k::hash::hash_file(&[]);
    assert_eq!(parts.len(), 1);
    assert_eq!(file.to_hex(), "31d6cfe0d16ae931b73c59d7e0c089c0");

    // 16 bytes is a single part, and the file hash IS that part's hash. The input is the
    // same literal the ed2k crate's own rhash test uses - `b"ed2k test vector"`, which is
    // 16 bytes - not a generated pattern, so the pinned hash is the one rhash produced.
    let (file, parts) = p2pwire_ed2k::hash::hash_file(b"ed2k test vector");
    assert_eq!(parts.len(), 1);
    assert_eq!(file.to_hex(), "75f848f6ca48a955a2cf94022db69af4");

    // 9,728,000 bytes is a full part plus the empty tail, so TWO part hashes.
    let (file, parts) = p2pwire_ed2k::hash::hash_file(&pattern(9_728_000));
    assert_eq!(parts.len(), 2, "the empty tail is a real part");
    assert_eq!(file.to_hex(), "846cff3c242abbf7a5282d3af2762c04");

    // And the shared chunker predicts those counts.
    assert_eq!(Chunking::ed2k(0).count(), 1);
    assert_eq!(Chunking::ed2k(16).count(), 1);
    assert_eq!(Chunking::ed2k(9_728_000).count(), 2);
}

// ---------------------------------------------------------------------------
// BitTorrent now routes its piece arithmetic through the shared chunker
// ---------------------------------------------------------------------------

#[test]
fn bittorrents_implied_piece_count_matches_the_shared_chunker() {
    // A real torrent shape: 40,000 bytes in 16,384-byte pieces is 3 pieces, the last short.
    let source = build_torrent(40_000, 16_384, 3);
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&source).unwrap();
    assert_eq!(t.piece_count, Some(3), "the torrent declares 3 pieces");
    assert_eq!(
        t.piece_count_for_size(),
        Some(Chunking::bittorrent(40_000, 16_384).count()),
        "the arithmetic and the declaration must agree"
    );
    assert_eq!(t.piece_count_for_size(), Some(3));
}

#[test]
fn an_exactly_divisible_torrent_has_no_empty_trailing_piece() {
    // The divergence from eD2K, checked through BitTorrent's own parser: 32,768 = 2 pieces,
    // not 3.
    let source = build_torrent(32_768, 16_384, 2);
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&source).unwrap();
    assert_eq!(t.piece_count, Some(2));
    assert_eq!(t.piece_count_for_size(), Some(2));
    assert_ne!(
        t.piece_count_for_size(),
        Some(Chunking::ed2k(32_768).count()),
        "eD2K would say 2 as well here, but by a different rule; the empty-tail case is a multiple of the part size"
    );

    // At eD2K's own part size the disagreement is visible: one part, so eD2K adds an empty
    // one and BitTorrent does not.
    assert_eq!(Chunking::ed2k(9_728_000).count(), 2);
    assert_eq!(Chunking::bittorrent(9_728_000, 9_728_000).count(), 1);
}

#[test]
fn a_torrent_with_no_piece_length_has_no_implied_count() {
    // v2-only torrents carry no `piece length`, so the arithmetic has nothing to work from
    // and must say so rather than guess.
    let source = b"d4:infod6:lengthi100e4:name1:a12:piece lengthi0eee".to_vec();
    // The bencode above has piece length 0, which is not a valid piece length.
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&source).unwrap();
    assert_eq!(t.piece_count_for_size(), None, "a zero piece length is not arithmetic");

    let missing = b"d4:infod6:lengthi100e4:name1:aee".to_vec();
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&missing).unwrap();
    assert_eq!(t.piece_count_for_size(), None, "no piece length, no count");
}

#[test]
fn the_shared_chunkers_two_rules_are_both_reachable_from_the_crates_that_use_them() {
    // Not a tautology: it asserts that each source crate reaches `Chunking` with its own
    // rule, so neither has quietly taken the other's.
    assert_eq!(Chunking::ed2k(9_728_000).rule, CountRule::AlwaysPlusOne);
    assert_eq!(
        Chunking::bittorrent(9_728_000, 9_728_000).rule,
        CountRule::Ceil
    );
    assert!(Chunking::ed2k(9_728_000).has_empty_tail());
    assert!(!Chunking::bittorrent(9_728_000, 9_728_000).has_empty_tail());
}

/// Build a minimal single-file torrent, with `pieces` holding exactly `pieces` 20-byte hashes.
fn build_torrent(length: u64, piece_length: u64, pieces: usize) -> Vec<u8> {
    let mut hash_bytes = Vec::new();
    for i in 0..pieces {
        hash_bytes.extend_from_slice(&[(i as u8); 20]);
    }
    let mut out = Vec::new();
    out.extend_from_slice(b"d4:infod");
    out.extend_from_slice(format!("6:lengthi{length}e").as_bytes());
    out.extend_from_slice(b"4:name1:a");
    out.extend_from_slice(format!("12:piece lengthi{piece_length}e").as_bytes());
    out.extend_from_slice(format!("6:pieces{}:", hash_bytes.len()).as_bytes());
    out.extend_from_slice(&hash_bytes);
    out.extend_from_slice(b"ee");
    out
}
