//! What this crate's v2 support claims, and what proves each claim.
//!
//! The workspace rule: a claim cites the vector, spec section, capture or independent
//! implementation behind it, and anything not measured says so. BEP 52 is unusual in that it
//! names its own reference implementation, so the merkle figures below are **definitional** -
//! they are what the spec's own generator prints, not one implementation's opinion that
//! another is asked to match.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn v2_claims_are_backed_by_the_spec_or_its_reference_generator() {
    let claims = vec![
        Claim::new(
            "bittorrent.v2.block_size",
            "the leaf hash size is 16 KiB of file data",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "BEP 52: the leaf nodes are the SHA2-256 hashes of 16 KiB blocks of the file",
        ))
        .with(Evidence::probe(
            "v2::BLOCK_SIZE is 16384 and a 15-byte file roots to the reference's \
             d251e9e8...e7c5; changing the constant to 8 KiB or 32 KiB fails 4 tests",
        )),
        Claim::new(
            "bittorrent.v2.root_40000",
            "the merkle root of a 40,000-byte file at a 16 KiB piece length is a3442ce8...0107",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "bep_0052_torrent_creator.py --piece-length 16384 --v2-only over dir1/dir2/fileB.txt \
             of 40,000 'A' bytes printed this root; tests/v2_merkle_and_tree.rs reproduces it",
        )),
        Claim::new(
            "bittorrent.v2.root_25600",
            "the merkle root of a 25,600-byte file at a 16 KiB piece length is 07bc3b09...59df",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "the same reference run over small.bin (bytes(range(256))*100); reproduced in \
             tests/v2_merkle_and_tree.rs",
        )),
        Claim::new(
            "bittorrent.v2.sub_piece_padding",
            "a file smaller than one piece pads its leaves to the next power of two, not to the \
             piece boundary",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "BEP 52 reference generator, FileHasher: 'If the file is smaller than one piece then \
             the block hashes should be padded to the next power of two instead of the next \
             piece boundary'",
        ))
        .with(Evidence::probe(
            "the 5-block 256 KiB-piece case: reference root fbb4e447...9cced0, which is 8 leaves \
             where the piece width is 16 - the case that distinguishes the two rules",
        )),
        Claim::new(
            "bittorrent.v2.piece_layer",
            "the piece layer for a 40,000-byte file at a 16 KiB piece length is three hashes in \
             file order, and a file no larger than one piece contributes no layer",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "the reference wrote 96 bytes for that file and none for the 15-byte file; the order \
             is pinned to the reference's bytes in \
             the_piece_layer_hashes_are_in_file_order_not_reversed",
        )),
        Claim::new(
            "bittorrent.v2.info_hash",
            "the v2 info hash of the three-file reference torrent is d19736c7...5895, and it is \
             SHA-256 over the info dict's source bytes",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "BEP 52: 'The info-hash must be the hash of the encoded form as found in the \
             .torrent file'",
        ))
        .with(Evidence::probe(
            "printed by bep_0052_torrent_creator.py --v2-only; \
             tests/fixtures/reference-v2-only.torrent is the reference's own 621-byte output and \
             the hash is recomputed from those bytes",
        )),
        Claim::new(
            "bittorrent.v2.v2_only_has_no_v1_hash",
            "a v2-only torrent has no v1 info hash, and this crate returns None rather than \
             inventing one",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "BEP 52: a v2-only torrent carries meta version 2 and no pieces, and the v1 hash is \
             defined over an info dict that contains pieces",
        ))
        .with(Evidence::probe(
            "the reference's --v2-only output parses with info_hash_v1 == None and \
             meta_version == Some(2); a mutant that invented a v1 hash was caught",
        )),
        Claim::new(
            "bittorrent.v2.file_tree_shape",
            "a file tree entry may not have sibling entries, and the tree root may not itself be \
             a file",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "BEP 52: 'Presence of this field indicates that the dictionary describes a file, not \
             a directory. Which means it must not have any sibling entries' and 'The file tree \
             root dictionary itself must not be a file'",
        ))
        .with(Evidence::probe(
            "walk_file_tree returns FileWithSiblings and RootIsAFile; both are asserted as exact \
             variants, because a mutant returning a different error survived an is_err() \
             assertion",
        )),
        Claim::new(
            "bittorrent.v2.pieces_root_width",
            "a pieces root must be exactly 32 bytes and a negative length is refused rather than \
             cast to a u64",
            Tier::Derived,
        )
        .with(Evidence::spec("BEP 52: the root is a SHA2-256 hash, so 32 bytes"))
        .with(Evidence::probe(
            "31, 28, 33 and 0-byte roots are all refused with BadRoot, and length -1 with \
             BadLength; both mutants were caught only after these tests existed",
        )),
        Claim::new(
            "bittorrent.v2.piece_layers_outside_info",
            "piece layers lives at the top level of the metainfo file, outside the info dict",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "BEP 52: the top-level dictionary is announce, info and piece layers; the \
             reference's create() returns exactly those three keys",
        ))
        .with(Evidence::probe(
            "the reference's torrent parses and its piece-layers keys are exactly the pieces \
             roots of the two files larger than one piece; a non-dict piece layers is refused",
        )),
        Claim::new(
            "bittorrent.v2.what_is_not_here",
            "UNVERIFIED, not implemented: creating a v2 torrent from files on disk (this crate \
             reads and hashes, it does not walk a directory and write metainfo), hybrid v1+v2 \
             torrents, and verifying a downloaded piece against a piece layer",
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
    assert_eq!(
        unverified,
        vec!["bittorrent.v2.what_is_not_here"],
        "exactly one claim is the not-implemented list, and it must stay visible"
    );
}

#[test]
fn the_reference_fixture_is_the_reference_generators_own_output() {
    // A fixture this crate built would prove nothing. The committed bytes are the reference's,
    // and the arithmetic below identifies them: 621 bytes total, a 320-byte info dict and a
    // 258-byte file tree, all three printed by the reference run.
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/reference-v2-only.torrent"
    );
    let bytes = std::fs::read(path).expect("the fixture is committed");
    assert_eq!(bytes.len(), 621, "the reference printed V2_ONLY_RAW_LEN 621");

    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&bytes).expect("parses");
    let info_len = t.info_span.end - t.info_span.start;
    assert_eq!(info_len, 320, "the reference printed V2_INFO_LEN 320");

    let tree_len = match &t.info {
        p2pwire_bittorrent::bencode::Value::Dict(p) => p
            .iter()
            .find(|(k, _)| k.as_slice() == b"file tree")
            .map(|(_, v)| p2pwire_bittorrent::bencode::encode(v).len())
            .expect("v2 info has a file tree"),
        _ => panic!("info is a dict"),
    };
    assert_eq!(
        tree_len, 258,
        "the reference printed FILE_TREE_BENCODE_LEN 258"
    );
}
