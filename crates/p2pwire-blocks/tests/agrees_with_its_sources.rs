//! `Chunking` must reproduce the two implementations it was extracted from.
//!
//! The vectors are not invented here. The eD2K sizes are the ones in
//! `p2pwire-ed2k/src/hash.rs`'s own tests and the six files whose hashes were confirmed
//! against `rhash` (0, 16, 9,728,000, 9,728,001, 19,456,000 and 19,456,001 bytes). The
//! BitTorrent expectations come from `p2pwire-bittorrent`'s metainfo tests.
//!
//! If this crate and those crates disagree, one of them is wrong and the extraction is not
//! finished.

use p2pwire_blocks::{Chunking, CountRule};

const ED2K_PART: u64 = 9_728_000;

// ---------------------------------------------------------------------------
// eD2K: 9,728,000-byte parts, always size/part + 1
// ---------------------------------------------------------------------------

#[test]
fn ed2k_part_count_is_always_the_division_plus_one() {
    // The exact sizes whose hashes were read out of rhash. The counts are the ones the
    // ed2k crate asserts, restated here so a change in either place breaks this test.
    for (size, parts) in [
        (0u64, 1u64),
        (16, 1),
        (ED2K_PART - 1, 1),
        (ED2K_PART, 2),
        (ED2K_PART + 1, 2),
        (ED2K_PART * 2, 3),
        (ED2K_PART * 2 + 1, 3),
    ] {
        let c = Chunking::ed2k(size);
        assert_eq!(c.count(), parts, "size {size}");
    }
}

#[test]
fn an_exactly_divisible_ed2k_file_has_an_empty_trailing_part() {
    // This is why the rule is +1 rather than ceil: 9,728,000 bytes is one full part AND one
    // empty one, and the file hash is MD4 over both. A ceil-based count would give 1 and
    // produce the wrong hash for every exactly-divisible file.
    let exact = Chunking::ed2k(ED2K_PART);
    assert_eq!(exact.count(), 2);
    assert!(exact.has_empty_tail());
    assert_eq!(exact.range(1), Some((ED2K_PART, 0)), "the tail is empty");

    let odd = Chunking::ed2k(ED2K_PART + 1);
    assert_eq!(odd.count(), 2);
    assert!(!odd.has_empty_tail());
    assert_eq!(odd.range(1), Some((ED2K_PART, 1)));
}

#[test]
fn an_empty_ed2k_file_is_one_empty_part() {
    let c = Chunking::ed2k(0);
    assert_eq!(c.count(), 1);
    assert!(c.has_empty_tail());
    assert_eq!(c.range(0), Some((0, 0)));
    assert_eq!(c.ranges().collect::<Vec<_>>(), vec![(0, 0)]);
}

#[test]
fn every_ed2k_chunk_but_the_last_is_exactly_the_part_size() {
    // The property the hashing depends on: a chunker that emitted a short middle chunk
    // would silently produce a file hash that no peer agrees with.
    for size in [1u64, ED2K_PART, ED2K_PART + 1, ED2K_PART * 3, ED2K_PART * 3 + 7] {
        let c = Chunking::ed2k(size);
        let ranges: Vec<(u64, u64)> = c.ranges().collect();
        assert_eq!(ranges.len() as u64, c.count(), "size {size}");
        for (i, (start, len)) in ranges.iter().enumerate() {
            assert_eq!(*start, i as u64 * ED2K_PART, "chunk {i} start, size {size}");
            if (i as u64) < c.count() - 1 {
                assert_eq!(*len, ED2K_PART, "chunk {i} must be full, size {size}");
            } else {
                assert!(len <= &ED2K_PART, "last chunk cannot exceed a part");
            }
        }
        // The ranges tile the file exactly.
        let covered: u64 = ranges.iter().map(|(_, l)| l).sum();
        assert_eq!(covered, size, "the ranges must cover the file exactly");
    }
}

#[test]
fn the_ed2k_ranges_are_contiguous_with_no_gaps_and_no_overlaps() {
    let c = Chunking::ed2k(ED2K_PART * 2 + 12345);
    let mut expected_start = 0u64;
    for (start, len) in c.ranges() {
        assert_eq!(start, expected_start, "chunks must be contiguous");
        expected_start += len;
    }
    assert_eq!(expected_start, c.size, "and end at the file size");
}

// ---------------------------------------------------------------------------
// BitTorrent: ceil(size/piece), and an empty file has no pieces
// ---------------------------------------------------------------------------

#[test]
fn the_ceil_rule_never_produces_a_piece_for_an_empty_file_at_any_piece_length() {
    // `div_ceil(0)` is 0 for every divisor, so the explicit zero branch looks redundant at
    // size 0 - and it is, for the count. It is NOT redundant for the invariant that a
    // BitTorrent file has no empty piece: `range(0)` must be None, which is what
    // `count() == 0` buys. A guard that is subsumed by the arithmetic still has to be
    // pinned, or the next person deletes it thinking nothing uses it.
    for piece in [1u64, 2, 50, 16_384, 9_728_000, u64::MAX] {
        let c = Chunking::bittorrent(0, piece);
        assert_eq!(c.count(), 0, "piece length {piece}");
        assert_eq!(c.range(0), None, "an empty file has no piece 0");
        assert_eq!(c.ranges().count(), 0);
        assert!(!c.has_empty_tail());
    }
}

#[test]
fn bittorrent_piece_count_rounds_up_and_an_empty_file_has_none() {
    for (size, piece, pieces) in [
        (0u64, 16384u64, 0u64),
        (1, 16384, 1),
        (16383, 16384, 1),
        (16384, 16384, 1),   // exactly one piece, NOT two
        (16385, 16384, 2),
        (32768, 16384, 2),
        (32769, 16384, 3),
    ] {
        let c = Chunking::bittorrent(size, piece);
        assert_eq!(c.count(), pieces, "size {size} piece {piece}");
    }
}

#[test]
fn the_two_rules_disagree_exactly_where_they_are_supposed_to() {
    // The same file, two protocols, two answers. Recording the disagreement is the point of
    // having one type instead of two copies of the arithmetic.
    let size = 9_728_000;
    let ed2k = Chunking::ed2k(size);
    let bt = Chunking::bittorrent(size, ED2K_PART);
    assert_eq!(ed2k.count(), 2, "eD2K: a full part plus an empty one");
    assert_eq!(bt.count(), 1, "BitTorrent: exactly one full piece");
    assert_ne!(ed2k.count(), bt.count());

    // And for a non-multiple they agree on the count, which is why the difference is easy
    // to miss until an exactly-divisible file goes wrong.
    let size = 9_728_001;
    assert_eq!(Chunking::ed2k(size).count(), 2);
    assert_eq!(Chunking::bittorrent(size, ED2K_PART).count(), 2);
}

#[test]
fn a_bittorrent_last_piece_is_short_but_never_empty() {
    let c = Chunking::bittorrent(16_384 * 2 + 100, 16_384);
    let ranges: Vec<(u64, u64)> = c.ranges().collect();
    assert_eq!(ranges, vec![(0, 16_384), (16_384, 16_384), (32_768, 100)]);
    assert!(!c.has_empty_tail(), "BitTorrent never has an empty tail");
    assert_eq!(
        c.range(2),
        Some((32_768, 100)),
        "the last piece is exactly the remainder"
    );
}

#[test]
fn a_single_piece_bittorrent_file_covers_the_whole_file() {
    // The one-piece case is where eD2K's rule famously differs: eD2K hashes the file
    // directly, BitTorrent hashes the single piece. Both agree the range is (0, size).
    for size in [1u64, 100, 16_383, 16_384] {
        let bt = Chunking::bittorrent(size, 16_384);
        assert_eq!(bt.count(), 1);
        assert_eq!(bt.range(0), Some((0, size)));
        assert_eq!(bt.expected_len(0), Some(size));
    }
}

// ---------------------------------------------------------------------------
// Bounds
// ---------------------------------------------------------------------------

#[test]
fn a_range_past_the_end_is_none_not_a_wrapped_index() {
    // An off-by-one here would return a chunk beyond the file, and a hasher reading it would
    // receive zero bytes where it expected data.
    let c = Chunking::ed2k(ED2K_PART);
    assert_eq!(c.range(0), Some((0, ED2K_PART)));
    assert_eq!(c.range(1), Some((ED2K_PART, 0)));
    assert_eq!(c.range(2), None);

    let bt = Chunking::bittorrent(100, 50);
    assert_eq!(bt.count(), 2);
    assert_eq!(bt.range(1), Some((50, 50)));
    assert_eq!(bt.range(2), None);

    let empty = Chunking::bittorrent(0, 50);
    assert_eq!(empty.range(0), None, "an empty torrent has no piece 0");
    assert_eq!(empty.ranges().count(), 0);
}

#[test]
fn the_count_rule_is_inspectable_rather_than_hidden_in_the_arithmetic() {
    // A caller that needs to know which protocol's rule it is holding can ask, instead of
    // inferring it from a count.
    assert_eq!(Chunking::ed2k(10).rule, CountRule::AlwaysPlusOne);
    assert_eq!(Chunking::bittorrent(10, 4).rule, CountRule::Ceil);
}

#[test]
fn a_large_file_computes_its_last_chunk_without_overflow() {
    // 4 GiB and change, which is past u32 and where a naive `index * chunk_size` in u32
    // would wrap.
    let size = 4u64 * 1024 * 1024 * 1024 + 12345;
    let c = Chunking::ed2k(size);
    // 4,294,979,641 / 9,728,000 = 441 remainder 4,931,641, plus the mandatory one = 442.
    assert_eq!(c.count(), 442);
    let last = c.count() - 1;
    let (start, len) = c.range(last).unwrap();
    assert_eq!(start + len, size, "the last chunk must end at the file size");
    assert_eq!(c.ranges().map(|(_, l)| l).sum::<u64>(), size);
}
