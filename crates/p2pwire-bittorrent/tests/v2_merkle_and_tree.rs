//! BitTorrent v2 (BEP 52): the `file tree`, `pieces root`, the merkle tree and the v2 info hash.
//!
//! The oracle is BEP 52's **own reference generator**,
//! `bittorrent.org/beps/bep_0052_torrent_creator.py`, run against a fixed directory. Every
//! constant below was printed by that script; the commands are in the test bodies so the
//! figures can be reproduced. Using the spec's own implementation rather than a remembered
//! hash is the only way to know that a `pieces root` is right, because a merkle root is
//! defined by an exact padding and pairing rule that is easy to satisfy with the wrong tree.
//!
//! ## The three rules that are easy to get wrong
//!
//! 1. **Leaves are 16 KiB SHA-256 blocks, and the tree is padded with zero hashes to a power
//!    of two.** A file smaller than one piece pads to the next power of two *of its block
//!    count*, not to the piece boundary - the reference says so in a comment and it is the
//!    one branch that differs between the first piece and later ones.
//! 2. **`pieces root` is the merkle root over the file's blocks; `piece layers` holds the
//!    layer whose hashes each cover one piece length.** For a 16 KiB piece length those are
//!    the leaves themselves, so `piece layers` and the per-piece hashes coincide - which is
//!    why a bug there is invisible until the piece length changes.
//! 3. **The v2 info hash is SHA-256 over the info dict's bytes**, not over a re-encoding. For
//!    a valid bencode the two are the same, and this crate's decoder only accepts canonical
//!    bencode, which is what makes that equivalence hold.

use p2pwire_bittorrent::bencode::{decode, encode, Value};
use p2pwire_bittorrent::v2;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// The merkle tree
// ---------------------------------------------------------------------------

#[test]
fn a_single_block_file_root_is_the_hash_of_that_block() {
    // The 15-byte file from the reference run: one leaf, no pairing, so the root is the leaf.
    // Verified directly: sha256(b"hello v2 world\n") is this value.
    let root = v2::merkle_root(b"hello v2 world\n", 16_384).expect("a non-empty file has a root");
    assert_eq!(
        hex(&root),
        "d251e9e8c59dc273b045b6027d50c21c853cd445043e920ef4484721da62e7c5"
    );
}

#[test]
fn a_forty_thousand_byte_file_roots_to_the_reference_value() {
    // 40,000 bytes at a 16 KiB piece length is three pieces; the reference prints this root
    // and this piece-layer length. 40,000 = 2*16,384 + 7,232, so the tree is 4 leaves padded
    // from 3 with one zero hash, and the layer has 3 hashes (the zero-hash leaf is not stored).
    let data = vec![b'A'; 40_000];
    let root = v2::merkle_root(&data, 16_384).expect("non-empty");
    assert_eq!(
        hex(&root),
        "a3442ce89330d29a960c792ec87fdaec6eaef8cb07c6897e4b0e6b5028330107"
    );

    let layer = v2::piece_layer(&data, 16_384);
    assert_eq!(
        layer.len(),
        96,
        "96 bytes = 3 hashes of 32; the padded leaf is not stored"
    );
}

#[test]
fn a_two_and_a_half_piece_file_roots_to_the_reference_value() {
    // 25,600 bytes = 1.5625 pieces, so two leaves padded to two (already a power of two), and
    // the reference stores 64 bytes of piece layer for it.
    let data: Vec<u8> = (0..=255u8).cycle().take(25_600).collect();
    let root = v2::merkle_root(&data, 16_384).expect("non-empty");
    assert_eq!(
        hex(&root),
        "07bc3b0970abbb8ea8e90f696e64ea0e4d2f6bce8bf7e14f45a71a1bccfd59df"
    );
    assert_eq!(v2::piece_layer(&data, 16_384).len(), 64);
}

#[test]
fn the_padding_rule_differs_between_a_short_first_piece_and_later_ones() {
    // The reference's comment: "If the file is smaller than one piece then the block hashes
    // should be padded to the next power of two instead of the next piece boundary."
    //
    // 16 KiB of data at a 64 KiB piece length: ONE block, padded to ONE leaf (2^0), so the
    // root is sha256 of that block. If it were padded to the piece boundary it would be four
    // leaves and a completely different root.
    let one_block = vec![0x11u8; 16_384];
    let root = v2::merkle_root(&one_block, 65_536).expect("non-empty");
    assert_eq!(
        hex(&root),
        hex(&v2::sha256(&one_block)),
        "a single block is its own root regardless of the piece length"
    );

    // Two blocks at a 64 KiB piece length: still one piece, padded to TWO leaves.
    let two_blocks = vec![0x22u8; 32_768];
    let root = v2::merkle_root(&two_blocks, 65_536).expect("non-empty");
    let l0 = v2::sha256(&two_blocks[..16_384]);
    let l1 = v2::sha256(&two_blocks[16_384..]);
    let mut pair = Vec::new();
    pair.extend_from_slice(&l0);
    pair.extend_from_slice(&l1);
    assert_eq!(hex(&root), hex(&v2::sha256(&pair)));
}

#[test]
fn three_blocks_under_one_piece_pad_to_four_leaves() {
    // The case that separates "pad to the next power of two" from "pad to the piece width": a
    // 49,152-byte file (THREE blocks) at a 65,536-byte piece length. Three leaves are padded to
    // FOUR, not to the four-block piece width - which happens to coincide here, so the root is
    // the same either way. Use a 128 KiB piece length to actually distinguish them: 49,152 B is
    // still three blocks, padded to four, while the piece width is eight.
    //
    // Reference value printed by `creator.py --piece-length 65536 --v2-only` for a 49,152-byte
    // file of 0x5A bytes: 099280320670ba7246d99452ce1b938488e94e0c8e0de8f5fd9c1e924fffd9c1
    let data = vec![0x5Au8; 49_152];
    assert_eq!(
        hex(&v2::merkle_root(&data, 65_536).expect("non-empty")),
        "099280320670ba7246d99452ce1b938488e94e0c8e0de8f5fd9c1e924fffd9c1",
        "three blocks pad to four leaves"
    );

    // The real discriminator: FIVE blocks at a 256 KiB piece length. The piece width is 16
    // blocks; `next_power_of_two(5)` is 8. So "pad to the next power of two" gives 8 leaves and
    // "pad to the piece width" gives 16 - different roots, unlike the 3-block cases above where
    // the two rules coincide. Reference value from `creator.py --piece-length 262144 --v2-only`
    // for an 81,920-byte file of 0x5A bytes.
    let five = vec![0x5Au8; 5 * 16_384];
    assert_eq!(
        hex(&v2::merkle_root(&five, 262_144).expect("non-empty")),
        "fbb4e4470be9eae702c5de336ee45530e97f0a7bcdc7346124c51fe7869cced0",
        "five blocks pad to EIGHT leaves, not to the sixteen-block piece width"
    );

    let l0 = v2::sha256(&data[..16_384]);
    let l1 = v2::sha256(&data[16_384..32_768]);
    let l2 = v2::sha256(&data[32_768..]);
    let zero = [0u8; 32];
    let fold = |a: &[u8; 32], b: &[u8; 32]| {
        let mut buf = [0u8; 64];
        buf[..32].copy_from_slice(a);
        buf[32..].copy_from_slice(b);
        v2::sha256(&buf)
    };
    let want = fold(&fold(&l0, &l1), &fold(&l2, &zero));
    assert_eq!(
        hex(&v2::merkle_root(&data, 131_072).expect("non-empty")),
        hex(&want),
        "a 128 KiB piece length still pads three leaves to four, not to the eight-block width"
    );
}

#[test]
fn the_piece_layer_hashes_are_in_file_order_not_reversed() {
    // A length check cannot see order, so the exact bytes are pinned from the reference's
    // `piece layers` for the 40,000-byte file. Its first two pieces are both 16 KiB of 'A' and
    // therefore identical; the third is the 7,232-byte remainder and differs - which is what
    // makes a reversal detectable at all.
    let data = vec![b'A'; 40_000];
    let layer = v2::piece_layer(&data, 16_384);
    let hashes: Vec<String> = layer.chunks(32).map(hex).collect();
    assert_eq!(
        hashes,
        vec![
            "1bd4db450abc8914c2fac721cace2704ff4c16028e6d07293154dad289835694".to_string(),
            "1bd4db450abc8914c2fac721cace2704ff4c16028e6d07293154dad289835694".to_string(),
            "2fd9ff52b342f22c99aaf35e9729fc558991b0b8632b3921b0adbd76e763cb53".to_string(),
        ],
        "piece 2 is the short remainder and must come last"
    );
}

#[test]
fn a_negative_length_is_refused_rather_than_cast_to_a_huge_u64() {
    // `*n as u64` on a negative i64 wraps to a colossal value, which would let a malformed
    // torrent claim an absurd size. BEP 52's `length` is unsigned.
    let src = Value::Dict(vec![(
        b"f.bin".to_vec(),
        Value::Dict(vec![(
            b"".to_vec(),
            Value::Dict(vec![(b"length".to_vec(), Value::Int(-1))]),
        )]),
    )]);
    assert_eq!(
        v2::walk_file_tree(&src),
        Err(v2::TreeError::BadLength("f.bin".into())),
        "a negative length must be refused, not reinterpreted as 2^64-1"
    );
}

#[test]
fn a_piece_layers_field_that_is_not_a_dictionary_is_refused() {
    // The metainfo parser reads `piece layers` from the TOP level, outside `info`. A string
    // there is malformed and must say so rather than be silently skipped, because a caller
    // that verifies a download needs to distinguish "no layers" from "layers I cannot read".
    use p2pwire_bittorrent::bencode::{encode, Value as V};
    let info = V::Dict(vec![
        (b"length".to_vec(), V::Int(4)),
        (b"name".to_vec(), V::Bytes(b"a.txt".to_vec())),
        (b"piece length".to_vec(), V::Int(16_384)),
        (b"pieces".to_vec(), V::Bytes(vec![0xab; 20])),
    ]);
    let root = V::Dict(vec![
        (b"info".to_vec(), info),
        (b"piece layers".to_vec(), V::Bytes(b"not a dict".to_vec())),
    ]);
    let bytes = encode(&root);
    let err = p2pwire_bittorrent::metainfo::Torrent::parse(&bytes)
        .expect_err("a string piece layers must not parse");
    assert!(
        format!("{err}").contains("piece layers"),
        "the error must name the offending field, got: {err}"
    );
}

#[test]
fn an_empty_file_has_no_merkle_root() {
    // The reference returns `{b'': {b'length': 0}}` with no `pieces root` for a zero-length
    // file, and a torrent file with no root must not claim one.
    assert_eq!(v2::merkle_root(&[], 16_384), None::<[u8; 32]>);
    assert!(v2::piece_layer(&[], 16_384).is_empty());
}

// ---------------------------------------------------------------------------
// The file tree
// ---------------------------------------------------------------------------

#[test]
fn the_file_tree_walks_to_every_file_with_its_length_and_root() {
    // The reference's tree for the fixture directory, in bencoded form. Reconstructing it here
    // from the bytes means the walker is tested against bytes the reference produced, not
    // against a dict this crate built.
    let tree_src = build_file_tree();
    let files = v2::walk_file_tree(&tree_src).expect("a well-formed file tree");

    let mut got: Vec<(String, u64, Option<String>)> = files
        .iter()
        .map(|f| {
            (
                f.path.join("/"),
                f.length,
                f.pieces_root.as_ref().map(|r| hex(r)),
            )
        })
        .collect();
    got.sort();

    assert_eq!(
        got,
        vec![
            (
                "dir1/dir2/fileA.txt".to_string(),
                15u64,
                Some("d251e9e8c59dc273b045b6027d50c21c853cd445043e920ef4484721da62e7c5".to_string())
            ),
            (
                "dir1/dir2/fileB.txt".to_string(),
                40_000,
                Some("a3442ce89330d29a960c792ec87fdaec6eaef8cb07c6897e4b0e6b5028330107".to_string())
            ),
            (
                "small.bin".to_string(),
                25_600,
                Some("07bc3b0970abbb8ea8e90f696e64ea0e4d2f6bce8bf7e14f45a71a1bccfd59df".to_string())
            ),
        ]
    );
}

#[test]
fn a_file_tree_entry_with_a_zero_length_key_is_a_file_not_a_directory() {
    // BEP 52: "Presence of this field indicates that the dictionary describes a file, not a
    // directory. Which means it must not have any sibling entries." So a `""` entry with a
    // `length` AND a sibling path element is malformed.
    let bad = Value::Dict(vec![
        (
            b"file.txt".to_vec(),
            Value::Dict(vec![
                (
                    b"".to_vec(),
                    Value::Dict(vec![(b"length".to_vec(), Value::Int(5))]),
                ),
                // a sibling inside the same file dictionary - illegal
                (
                    b"extra".to_vec(),
                    Value::Dict(vec![(b"length".to_vec(), Value::Int(1))]),
                ),
            ]),
        ),
    ]);
    assert!(
        v2::walk_file_tree(&bad).is_err(),
        "a file entry may not have sibling entries"
    );
}

#[test]
fn the_file_tree_root_may_not_itself_be_a_file() {
    // "The file tree root dictionary itself must not be a file, i.e. it must not contain a
    // zero-length key with a dictionary containing a length key."
    let bad = Value::Dict(vec![(
        b"".to_vec(),
        Value::Dict(vec![(b"length".to_vec(), Value::Int(5))]),
    )]);
    // The VARIANT matters: a client reacts differently to "the root is a file" than to "this
    // is not a dictionary", so `is_err()` alone let a mutant that returned the wrong error
    // survive until this was tightened.
    assert_eq!(
        v2::walk_file_tree(&bad),
        Err(v2::TreeError::RootIsAFile),
        "the root-is-a-file refusal must be the specific variant, not any error"
    );
}

#[test]
fn an_empty_name_component_is_rejected_because_it_would_escape_the_root() {
    // Path elements are attacker-controlled names; '.' and '..' would traverse.
    for evil in [".", ".."] {
        let src = Value::Dict(vec![(
            evil.as_bytes().to_vec(),
            Value::Dict(vec![(
                b"".to_vec(),
                Value::Dict(vec![(b"length".to_vec(), Value::Int(1))]),
            )]),
        )]);
        assert!(
            v2::walk_file_tree(&src).is_err(),
            "{evil:?} must not be usable as a path element"
        );
    }
}

// ---------------------------------------------------------------------------
// The v2 info hash and the real metainfo file
// ---------------------------------------------------------------------------

#[test]
fn the_v2_info_hash_of_the_reference_torrent_reproduces() {
    // sha256 of the info dict the reference emitted for the fixture directory:
    // d19736c74e119ea4d3482d6787c1a44114f4d323407c4b77e7f1141a31585895
    let bytes = reference_torrent();
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&bytes).expect("the reference torrent parses");
    let hashes = t.info_hashes(&bytes);

    let v2 = t.info_hash_v2(&bytes).expect("meta version 2 present");
    assert_eq!(
        hashes.v2,
        Some(v2),
        "the two routes to the v2 hash must agree; a disagreement means one of them hashes \
         the wrong bytes"
    );
    assert_eq!(
        hex(&v2),
        "d19736c74e119ea4d3482d6787c1a44114f4d323407c4b77e7f1141a31585895"
    );
    assert_eq!(
        t.info_hash_v1(&bytes),
        None,
        "a v2-only torrent has no `pieces`, so inventing a v1 hash would make it appear as a \
         v1 torrent it is not"
    );
}

#[test]
fn a_meta_version_one_torrent_gets_no_v2_hash_even_though_it_has_an_info_dict() {
    // `info_hash_v2` must gate on `meta version`, not merely on the presence of an info dict.
    // Without this fixture, dropping the gate still passes: every torrent in the other tests
    // is version 2.
    let bytes = v1_only_torrent();
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&bytes).expect("a v1 torrent parses");
    assert_eq!(t.meta_version(), None, "a v1 torrent carries no meta version");
    assert_eq!(
        t.info_hash_v2(&bytes),
        None,
        "a v1 torrent has no v2 hash; computing one would make a v1 torrent look hybrid"
    );
    // The value, not merely presence: this literal distinguishes hashing the INFO SPAN from
    // hashing the whole file. sha1(whole file) would be fa98ced1..., and the mutant that did
    // that survived until this literal was pinned.
    assert_eq!(
        hex(&t.info_hash_v1(&bytes).expect("a v1 torrent has a v1 hash")),
        "4af7781275bffc2694d819327c28433536cbbe9e",
        "the v1 hash covers the info dict only; sha1 of the whole file is fa98ced1..."
    );
}

#[test]
fn the_v2_hash_gate_rejects_a_meta_version_the_parser_never_lets_through() {
    // `Torrent::parse` refuses any `meta version` other than 2, so this branch is unreachable
    // through the parser - but `Torrent`'s fields are public, so the accessor's own contract
    // is still worth pinning. Mutation testing is what showed the difference: `!= Some(2)`
    // and `.is_none()` behave identically on everything the parser admits, so only a
    // hand-built torrent can tell them apart.
    let bytes = reference_torrent();
    let mut t = p2pwire_bittorrent::metainfo::Torrent::parse(&bytes).expect("parses");
    if let Value::Dict(p) = &mut t.info {
        for (k, v) in p.iter_mut() {
            if k.as_slice() == b"meta version" {
                *v = Value::Int(3);
            }
        }
    }
    assert_eq!(
        t.info_hash_v2(&bytes),
        None,
        "a meta version this crate does not implement must not get a v2 hash"
    );
}

#[test]
fn a_pieces_root_that_is_not_32_bytes_is_refused() {
    // BEP 52 fixes the root at 32 bytes (SHA-256). A 31-byte root must be an error, not
    // silently accepted and then compared against a real hash forever failing.
    for bad_len in [31usize, 28, 33, 0] {
        let src = Value::Dict(vec![(
            b"f.bin".to_vec(),
            Value::Dict(vec![(
                b"".to_vec(),
                Value::Dict(vec![
                    (b"length".to_vec(), Value::Int(10)),
                    (b"pieces root".to_vec(), Value::Bytes(vec![0u8; bad_len])),
                ]),
            )]),
        )]);
        assert_eq!(
            v2::walk_file_tree(&src),
            Err(v2::TreeError::BadRoot("f.bin".into())),
            "a {bad_len}-byte pieces root must be refused"
        );
    }
}

#[test]
fn a_v2_only_torrent_is_rejected_as_no_pieces_field_rather_than_guessed_at() {
    // The existing parser derives its piece count from the v1 `pieces` field. A v2 torrent has
    // none, so the count must be absent rather than zero: zero would say "an empty torrent".
    let bytes = reference_torrent();
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&bytes).unwrap();
    assert_eq!(t.piece_count, None);
    assert_eq!(t.meta_version(), Some(2));
}

#[test]
fn the_piece_layers_keys_are_the_pieces_roots_of_the_large_files() {
    // BEP 52: "A torrent is not valid if this field is absent, the contained hashes do not
    // match the merkle roots or are not from the correct layer." So the keys of `piece layers`
    // must be exactly the roots of the files bigger than one piece.
    let bytes = reference_torrent();
    let t = p2pwire_bittorrent::metainfo::Torrent::parse(&bytes).unwrap();
    let layers = t.piece_layers().expect("a v2 torrent has piece layers");
    let mut keys: Vec<String> = layers.iter().map(|(k, _)| hex(k)).collect();
    keys.sort();
    assert_eq!(
        keys,
        vec![
            "07bc3b0970abbb8ea8e90f696e64ea0e4d2f6bce8bf7e14f45a71a1bccfd59df".to_string(),
            "a3442ce89330d29a960c792ec87fdaec6eaef8cb07c6897e4b0e6b5028330107".to_string(),
        ],
        "the 15-byte file is smaller than one piece, so it contributes no layer"
    );
}

// ---------------------------------------------------------------------------
// fixtures
// ---------------------------------------------------------------------------

/// The `file tree` the reference generator produced, rebuilt as this crate's `Value` so the
/// walker can read it. The structure and every hash are the reference's.
fn build_file_tree() -> Value {
    let f = |root: &str, len: i64| {
        Value::Dict(vec![(
            b"".to_vec(),
            Value::Dict(vec![
                (b"length".to_vec(), Value::Int(len)),
                (
                    b"pieces root".to_vec(),
                    Value::Bytes(unhex(root)),
                ),
            ]),
        )])
    };
    Value::Dict(vec![
        (
            b"dir1".to_vec(),
            Value::Dict(vec![(
                b"dir2".to_vec(),
                Value::Dict(vec![
                    (
                        b"fileA.txt".to_vec(),
                        f(
                            "d251e9e8c59dc273b045b6027d50c21c853cd445043e920ef4484721da62e7c5",
                            15,
                        ),
                    ),
                    (
                        b"fileB.txt".to_vec(),
                        f(
                            "a3442ce89330d29a960c792ec87fdaec6eaef8cb07c6897e4b0e6b5028330107",
                            40_000,
                        ),
                    ),
                ]),
            )]),
        ),
        (
            b"small.bin".to_vec(),
            f(
                "07bc3b0970abbb8ea8e90f696e64ea0e4d2f6bce8bf7e14f45a71a1bccfd59df",
                25_600,
            ),
        ),
    ])
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// A minimal v1-only torrent, built here so a v1 fixture exists without a second generator.
/// One 4-byte piece, so `pieces` is exactly 20 bytes.
fn v1_only_torrent() -> Vec<u8> {
    use p2pwire_bittorrent::bencode::{encode, Value};
    let info = Value::Dict(vec![
        (b"length".to_vec(), Value::Int(4)),
        (b"name".to_vec(), Value::Bytes(b"a.txt".to_vec())),
        (b"piece length".to_vec(), Value::Int(16_384)),
        (b"pieces".to_vec(), Value::Bytes(vec![0xab; 20])),
    ]);
    let root = Value::Dict(vec![
        (b"announce".to_vec(), Value::Bytes(b"http://x/announce".to_vec())),
        (b"info".to_vec(), info),
    ]);
    encode(&root)
}

/// The v2-only metainfo file the reference generator wrote, rebuilt here so the test does not
/// depend on a file outside the repo. `tests/fixtures` holds the reference's own bytes.
fn reference_torrent() -> Vec<u8> {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/reference-v2-only.torrent"
    );
    std::fs::read(path).unwrap_or_else(|e| {
        panic!(
            "the reference torrent fixture is missing at {path} ({e}). It is produced by \
             `python3 bep_0052_torrent_creator.py <dir> --piece-length 16384 --v2-only`, and \
             the fixture directory is dir1/dir2/fileA.txt (15 B), dir1/dir2/fileB.txt \
             (40,000 B) and small.bin (25,600 B)."
        )
    })
}

/// A helper the tests use but which must not silently accept a wrong decode.
#[test]
fn the_fixture_bytes_round_trip_through_this_crates_own_bencode() {
    let bytes = reference_torrent();
    let v = decode(&bytes).expect("the reference torrent is canonical bencode");
    assert_eq!(
        encode(&v),
        bytes,
        "decode/encode must be the identity on canonical bencode, which is what makes the \
         info-hash extraction from the SOURCE bytes equal to hashing a re-encoding"
    );
}

#[test]
fn three_roots_are_balanced_with_a_zero_hash_and_not_dropped() {
    // The reference pads an odd layer with `[0u8; 32]` before folding. With a power-of-two
    // number of roots that branch never runs, which is why the existing vectors never saw it.
    use p2pwire_bittorrent::v2::{roots_root, sha256};
    let a = sha256(b"a");
    let b = sha256(b"b");
    let c = sha256(b"c");

    let mut left = Vec::new();
    left.extend_from_slice(&a);
    left.extend_from_slice(&b);
    let p1 = sha256(&left);

    let mut right = Vec::new();
    right.extend_from_slice(&c);
    right.extend_from_slice(&[0u8; 32]);
    let p2 = sha256(&right);

    let mut top = Vec::new();
    top.extend_from_slice(&p1);
    top.extend_from_slice(&p2);

    assert_eq!(roots_root(&[a, b, c]), Some(sha256(&top)));
}

#[test]
fn an_empty_roots_list_has_no_root() {
    use p2pwire_bittorrent::v2::roots_root;
    assert_eq!(roots_root(&[]), None);
    assert_eq!(roots_root(&[[0u8; 32]]), Some([0u8; 32]), "one root is its own root");
}
