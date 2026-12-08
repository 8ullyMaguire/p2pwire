//! `p2pwire-blocks`'s evidence rule.
//!
//! This crate was **extracted, not designed**: its two source crates existed first, each
//! with its own tests and its own independently-verified vectors (eD2K's against `rhash`,
//! BitTorrent's against `librqbit`'s writer and the bencode rules). So the evidence here is
//! not a spec citation — it is that the extraction reproduces those crates' answers and that
//! they now route through it.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "blocks.ed2k.count_rule",
            "eD2K's part count is size / 9_728_000 + 1 unconditionally: an exactly-divisible file gets a final empty part and an empty file gets one empty part",
            Tier::Derived,
        )
        .with(Evidence::probe("aMule src/GapList.cpp: m_iPartCount = fileSize / PARTSIZE + 1, cited by the ed2k crate before this extraction existed"))
        .with(Evidence::probe("rhash -E --simple over six generated files confirmed the resulting file hashes, which is only possible with the +1 rule"))
        .with(Evidence::probe("tests/agrees_with_its_sources.rs::ed2k_part_count_is_always_the_division_plus_one covers 0, 16, PART-1, PART, PART+1, 2*PART and 2*PART+1"))
        .with(Evidence::probe("mutation: 'AlwaysPlusOne becomes ceil' is CAUGHT")),
        Claim::new(
            "blocks.bittorrent.count_rule",
            "BitTorrent's piece count is ceil(size / piece length), and an empty file has zero pieces rather than one empty piece",
            Tier::Derived,
        )
        .with(Evidence::probe("the bittorrent crate's own metainfo tests, which already pinned 0 pieces for an empty torrent and 1 piece for an exactly-one-piece file"))
        .with(Evidence::probe("tests/agrees_with_its_sources.rs::bittorrent_piece_count_rounds_up_and_an_empty_file_has_none covers 16383/16384/16385/32768/32769 at a 16384 piece length"))
        .with(Evidence::probe("tests/wired_into_its_sources.rs::an_exactly_divisible_torrent_has_no_empty_trailing_piece checks it through Torrent::piece_count_for_size on a real bencoded torrent")),
        Claim::new(
            "blocks.the_two_rules_disagree_at_exact_multiples",
            "the two rules give different counts for the same file exactly when the size is a multiple of the chunk size, which is the case that motivates having both explicit",
            Tier::Derived,
        )
        .with(Evidence::probe("tests/agrees_with_its_sources.rs::the_two_rules_disagree_exactly_where_they_are_supposed_to: 9,728,000 bytes is 2 parts in eD2K and 1 piece in BitTorrent, but the same 9,728,001 bytes is 2 in both"))
        .with(Evidence::probe("tests/wired_into_its_sources.rs::the_shared_chunkers_two_rules_are_both_reachable_from_the_crates_that_use_them")),
        Claim::new(
            "blocks.ranges_tile_the_file",
            "the chunk ranges are contiguous, non-overlapping, and sum to the file size, for both rules",
            Tier::Derived,
        )
        .with(Evidence::probe("tests/agrees_with_its_sources.rs::every_ed2k_chunk_but_the_last_is_exactly_the_part_size checks the sum equals the size for five sizes"))
        .with(Evidence::probe("tests/agrees_with_its_sources.rs::the_ed2k_ranges_are_contiguous_with_no_gaps_and_no_overlaps"))
        .with(Evidence::probe("tests/agrees_with_its_sources.rs::a_large_file_computes_its_last_chunk_without_overflow: 4 GiB + 12345 sums exactly, past the u32 boundary")),
        Claim::new(
            "blocks.the_extraction_is_wired_in",
            "both source crates now route their counting through this crate, proven by calling their public functions and comparing to Chunking",
            Tier::Derived,
        )
        .with(Evidence::probe("p2pwire-ed2k::hash::part_count now delegates to Chunking::ed2k(size).count() and hash_file iterates Chunking::ranges()"))
        .with(Evidence::probe("p2pwire-bittorrent::metainfo::Torrent::piece_count_for_size uses Chunking::bittorrent"))
        .with(Evidence::probe("tests/wired_into_its_sources.rs::ed2ks_part_count_equals_the_shared_chunkers_count would fail if ed2k stopped delegating and grew its own copy"))
        .with(Evidence::probe("tests/wired_into_its_sources.rs::ed2ks_part_size_constant_matches_the_chunkers catches the two PART_SIZE constants diverging"))
        .with(Evidence::probe("mutation: 'ed2k part_count stops delegating' and 'hash_file drops the empty tail' are both CAUGHT")),
        Claim::new(
            "blocks.both_source_suites_stay_green",
            "the source crates' own suites are unchanged after the move: ed2k 37 passed, bittorrent 95 passed",
            Tier::Derived,
        )
        .with(Evidence::probe("cargo test -p p2pwire-ed2k -> 37 passed, 0 failed, including the six rhash vectors"))
        .with(Evidence::probe("cargo test -p p2pwire-bittorrent -> 95 passed, 0 failed"))
        .with(Evidence::probe("this is the roadmap's stated gate for this row: 'both crates' suites stay green after the move'")),
        Claim::new(
            "blocks.ceil_guard_mutant_is_equivalent",
            "the explicit `size == 0` branch in the Ceil rule is redundant and its mutant survives; that is recorded as an equivalent mutant, not counted as a catch",
            Tier::Derived,
        )
        .with(Evidence::probe("u64::div_ceil(0, n) is 0 for every n > 0, so `size.div_ceil(chunk_size)` and the explicit zero branch agree at size 0"))
        .with(Evidence::probe("mutation 'ceil applies to the empty file too' SURVIVES because no input distinguishes the two expressions"))
        .with(Evidence::probe("tests/agrees_with_its_sources.rs::the_ceil_rule_never_produces_a_piece_for_an_empty_file_at_any_piece_length pins the invariant the branch documents, across six piece lengths including u64::MAX")),
        Claim::new(
            "blocks.hashing_is_not_here",
            "the digests deliberately stayed in their own crates: eD2K's MD4-per-part plus MD4-of-hashes and BitTorrent's SHA-1 per piece are different operations with different assembly rules",
            Tier::Derived,
        )
        .with(Evidence::probe("moving the hashes here would have been a forced extraction: nothing about them is shared except the chunk boundaries"))
        .with(Evidence::probe("tests/wired_into_its_sources.rs::ed2ks_own_hash_vectors_still_reproduce_through_the_shared_chunker proves the shared chunker did not change what gets hashed, by reproducing rhash's 31d6cfe0..., 75f848f6... and 846cff3c...")),
        // -- out of scope for an extraction
        Claim::new(
            "blocks.scheduling",
            "UNVERIFIED, not implemented: piece scheduling, rarest-first selection, request pipelining and choke/unchoke interaction - the roadmap's row described this crate as piece scheduling, and what the two protocols actually share is the arithmetic, not a scheduler",
            Tier::Unverified,
        ),
        Claim::new(
            "blocks.verification",
            "UNVERIFIED, not implemented: verifying a received chunk against its expected hash. Each crate still does that itself, with its own digest, and nothing here compares a chunk's bytes to an expected value",
            Tier::Unverified,
        ),
    ];

    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }

    let unverified: Vec<&str> = claims
        .iter()
        .filter(|c| c.tier == Tier::Unverified)
        .map(|c| c.id.as_str())
        .collect();
    for must in ["blocks.scheduling", "blocks.verification"] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
