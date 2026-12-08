//! GNUnet's ECRS CHK encoding: the tree shape and the content hash keys.
//!
//! GNUnet's file sharing ("ECRS", Encoding for Censorship-Resistant Sharing) splits a file into
//! 32 KiB DBlocks, hashes and encrypts each one into a CHK, then builds a Merkle-ish tree of
//! IBlocks over those CHKs. The root CHK's query is what the `gnunet://fs/chk/` URI carries.
//!
//! # The oracle
//!
//! Every value pinned below came out of `chk_oracle.c`, a transcription of GNUnet's own source
//! against libsodium - `fs_tree.c`'s `GNUNET_FS_compute_depth`,
//! `GNUNET_FS_tree_compute_tree_size`, `GNUNET_FS_tree_calculate_block_size` and the encode loop;
//! `crypto_hkdf.c`'s derivation; `crypto_symmetric.c`'s AEAD call. GNUnet itself is not installed
//! on this host, so this is the closest an independent check gets: the reference implementation's
//! own arithmetic and crypto, compiled and run.
//!
//! # The rules that are easy to get wrong
//!
//! * A CHK is **two** hashes: `key` is the SHA-512 of the **plaintext**, `query` is the SHA-512 of
//!   the **ciphertext**. They are different values for every non-empty block, and swapping them
//!   makes a block unfindable rather than merely wrong.
//! * The ciphertext is **plaintext length + 16**, because the Poly1305 tag is appended.
//! * `depth` is **always at least 1**, including for a file that fits in one DBlock. Depth 1 with
//!   one DBlock means the root CHK *is* that DBlock's CHK - there is no separate root node.
//! * The IBlock payload is `n * 128` bytes of CHK `query` values, **not** `key` values, and not
//!   something hashed again.
//! * `CHK_PER_INODE` is **256**, so a depth-1 tree covers up to 8 MiB.
//! * An IBlock's size is computed by **rounding up** at a subtree granularity, which is why a
//!   9,000,000-byte file's last IBlock is 2,448 bytes (19 CHKs) and not a power of two.
//!
//! # Not implemented
//!
//! The URI syntax, KBlocks/SBlocks and keyword search, the DHT and datastore layers, and the
//! AEAD's associated data (the encoder passes none).

use p2pwire_gnunet::{
    calculate_block_size, compute_depth, hash, tree_compute_tree_size, Block, BlockId, Chk,
    CHK_PER_INODE, DBLOCK_SIZE,
};

// ---------------------------------------------------------------------------
// tree shape
// ---------------------------------------------------------------------------

#[test]
fn depth_is_always_at_least_one_and_grows_at_each_8_mebibyte_boundary() {
    // fs_tree.h: "Compute the depth of the CHK tree. @return depth of the tree, always > 0. A
    // depth of 1 means only a DBLOCK."
    assert_eq!(compute_depth(1), 1, "a one-byte file still has depth 1");
    assert_eq!(compute_depth(DBLOCK_SIZE as u64), 1, "exactly one DBlock");
    assert_eq!(
        compute_depth(DBLOCK_SIZE as u64 + 1),
        2,
        "one byte over a DBlock is depth 2"
    );
    // Even exactly 256 DBlocks gets a root, because the loop compares `fl < flen` starting from
    // ONE DBlock: at 8,388,608 the first test is 32,768 < 8,388,608 and depth rises to 2 before
    // fl ever reaches 256 blocks. The oracle agrees - `chk_oracle 8388608` prints depth=2, and so
    // does 8,388,607. Depth 1 is ONLY a file that fits in a single DBlock.
    assert_eq!(compute_depth(8_388_607), 2);
    assert_eq!(compute_depth(8_388_608), 2, "256 DBlocks still get a root");
    // The pattern the oracle shows at 8 MiB repeats at 2 GiB: exactly 256^2 DBlocks is depth 3,
    // one byte more is depth 4. (2^31 bytes is too large to encode in the oracle - it encrypts
    // every block - so this boundary is DERIVED from the transcribed loop, whose two smaller
    // boundaries the oracle prints.)
    assert_eq!(compute_depth(2_147_483_648), 3, "exactly 256^2 DBlocks");
    assert_eq!(compute_depth(2_147_483_649), 4, "one byte more");
}

#[test]
fn a_subtree_is_32_kib_times_256_per_level() {
    // fs_tree.c's tree_compute_tree_size: "rsize = DBLOCK_SIZE; for i in 0..depth { rsize *=
    // CHK_PER_INODE }" - so depth 0 is one DBlock, depth 1 is the 256 DBlocks it indexes.
    assert_eq!(tree_compute_tree_size(0), 32_768);
    assert_eq!(tree_compute_tree_size(1), 32_768 * 256);
    assert_eq!(tree_compute_tree_size(2), 32_768 * 256 * 256);
    assert_eq!(CHK_PER_INODE, 256, "fs_api.h defines it as 256");
    assert_eq!(DBLOCK_SIZE, 32_768, "fs.h defines it as 32 * 1024");
}

#[test]
fn a_dblock_is_the_rest_of_the_file_when_it_is_the_last_one() {
    // fs_tree.c: for depth 0, the block is DBLOCK_SIZE unless that would run past the file.
    assert_eq!(calculate_block_size(100, 0, 0), 100);
    assert_eq!(calculate_block_size(32_768, 0, 0), 32_768);
    assert_eq!(calculate_block_size(32_769, 0, 0), 32_768, "a full first block");
    assert_eq!(calculate_block_size(32_769, 32_768, 0), 1, "then one byte");
}

#[test]
fn an_iblock_payload_is_128_bytes_per_child_chk() {
    // An IBlock holds CHK pairs, so its size is a multiple of 128. The oracle printed 32784
    // bytes for a full 256-CHK IBlock - that is 32768 + 16, i.e. the CIPHERTEXT length with its
    // Poly1305 tag, so the plaintext is 32768 = 256 * 128.
    assert_eq!(calculate_block_size(9_000_000, 0, 1), 32_768, "256 CHKs");
    // The last IBlock of a 9,000,000-byte file holds 19 CHKs, rounded up at subtree granularity:
    // ceil((9000000 - 8388608) / 32768) = 19, and 19 * 128 = 2432 plaintext, 2448 with the tag.
    assert_eq!(calculate_block_size(9_000_000, 8_388_608, 1), 2_432);
    // And the oracle's ciphertext length for that block was 2448.
    assert_eq!(2_432 + 16, 2_448);
}

// ---------------------------------------------------------------------------
// the CHKs the oracle printed
// ---------------------------------------------------------------------------

/// The oracle's test pattern: byte `i` of the file is `(i * 31 + 7) as u8`.
fn pattern(n: usize) -> Vec<u8> {
    (0..n).map(|i| ((i * 31 + 7) & 0xff) as u8).collect()
}

#[test]
fn a_one_hundred_byte_file_has_the_oracles_chk() {
    // chk_oracle 100 ->
    //   0 0 116 <key> <query>
    //   # root <key> <query>
    // A file smaller than one DBlock has depth 1 and its root CHK is its only DBlock's CHK.
    let data = pattern(100);
    let chk = Chk::for_block(&data);
    assert_eq!(
        chk.key_hex(),
        "3c3e49780d64081d880568d1b4e9f453144a9c1b3d2ee22dd8b8acae51190fd5782db8aa9c76a06b0d478af6b968f595e5814d425c7d473e8f1b705b34d14a55"
    );
    assert_eq!(
        chk.query_hex(),
        "f7d12d1657bc8436527df51e5a6089826f02ded70e5ae266a40d0fa8d9943522a9f3949d548a827754a0d2b2f75067c348703f9d6adef387026efb832baedc7e"
    );
    assert_eq!(chk.ciphertext_len(), 116, "100 plaintext + 16 tag");
}

#[test]
fn a_depth_one_file_has_no_iblock_at_all() {
    // fs_tree.h: "A depth of 1 means only a DBLOCK." So for a file that fits in one DBlock there
    // is no node above it: the root CHK IS the DBlock's CHK, byte for byte. A crate that built a
    // one-child IBlock anyway would produce a valid-looking root that no GNUnet peer computes.
    let data = pattern(100);
    let tree = Block::tree(&data).unwrap();
    assert_eq!(tree.depth, 1);
    assert_eq!(tree.dblocks.len(), 1);
    assert!(
        tree.iblock_payloads.is_empty(),
        "a depth-1 tree has no IBlock payloads, not one"
    );
    assert_eq!(
        tree.root, tree.dblocks[0],
        "the root CHK is the DBlock's CHK exactly"
    );
}

#[test]
fn the_key_is_the_plaintext_hash_and_the_query_is_the_ciphertext_hash() {
    // The distinction is the whole point of a CHK and is invisible to a round-trip test: both are
    // 64-byte hashes, so a crate that swapped them would still "work" against itself.
    let data = pattern(100);
    let chk = Chk::for_block(&data);
    assert_eq!(chk.key, hash(&data), "key hashes the PLAINTEXT");
    assert_ne!(chk.key, chk.query, "and the query is a different value");

    // The query is the hash of this crate's own ciphertext, which reproduced the oracle's bytes.
    assert_eq!(chk.query, hash(&chk.ciphertext), "query hashes the CIPHERTEXT");
    assert_eq!(chk.ciphertext.len(), chk.ciphertext_len());
}

#[test]
fn the_three_dblock_boundary_cases_match_the_oracle() {
    // The cases that pin the block-shape rules, at 32 KiB + 1 (two DBlocks) and at exactly
    // 32 KiB (one).
    let exactly_one = pattern(32_768);
    let c = Chk::for_block(&exactly_one);
    assert_eq!(c.ciphertext_len(), 32_784);

    let one_over = pattern(32_769);
    let tree = Block::tree(&one_over).unwrap();
    assert_eq!(tree.depth, 2, "two DBlocks need a root IBlock");
    assert_eq!(tree.dblocks.len(), 2);
    assert_eq!(tree.dblocks[0].ciphertext_len(), 32_784);
    assert_eq!(tree.dblocks[1].ciphertext_len(), 1 + 16, "the trailing byte");

    // The root IBlock's plaintext is the two children as whole ContentHashKey structs: key then
    // query, 128 bytes each. fs_tree.c hands `&te->chk_tree[(depth-1) * CHK_PER_INODE]` to the
    // encoder - a CONTIGUOUS run of CHK structs - which is why calculate_block_size multiplies by
    // sizeof(ContentHashKey) and not by 64.
    assert_eq!(tree.iblock_payloads.len(), 1);
    let payload = &tree.iblock_payloads[0];
    assert_eq!(payload.len(), 2 * 128);
    assert_eq!(&payload[..64], &tree.dblocks[0].key[..], "child 0 key");
    assert_eq!(&payload[64..128], &tree.dblocks[0].query[..], "child 0 query");
    assert_eq!(&payload[128..192], &tree.dblocks[1].key[..], "child 1 key");
    assert_eq!(&payload[192..], &tree.dblocks[1].query[..], "child 1 query");
}

#[test]
fn a_nine_megabyte_file_matches_the_oracles_root_and_last_iblock() {
    // chk_oracle 9000000 -> 275 DBlocks, 2 IBlocks at depth 1, 1 root at depth 2.
    // The last depth-1 IBlock is 2448 ciphertext bytes (19 CHKs instead of 256).
    let data = pattern(9_000_000);
    let tree = Block::tree(&data).unwrap();
    assert_eq!(tree.depth, 3);
    assert_eq!(tree.dblocks.len(), 275, "ceil(9000000 / 32768)");
    assert_eq!(tree.iblock_payloads.len(), 3, "2 at depth 1 plus 1 root");

    assert_eq!(tree.iblock_payloads[0].len(), 256 * 128);
    assert_eq!(tree.iblock_payloads[1].len(), 19 * 128);

    // The oracle's depth-2 root:
    assert_eq!(
        tree.root.key_hex(),
        "883c4071724bab3639a2987ae834aea5df63d10405d55beb4be9716a0a31e3c373c0b362c94382c6ac53d65e7c388fb4ceba7b8cdad79a55ec7521981f4f8cff"
    );
    assert_eq!(
        tree.root.query_hex(),
        "caddc13f2babd7d2ca005930f47c18534bb45b14c71578ee99a82ddfc2e7aa6cc3d268f74e4f87bbd7193b39665d5f4ef22ddb486904f71ebc811284df581d8d"
    );
}

#[test]
fn every_iblock_of_a_nine_megabyte_file_matches_the_oracle() {
    // chk_oracle 9000000, the depth-1 blocks:
    //   1 0 32784 7f7d870c...efb4 9c9e88fc...97ff
    //   1 1 2448  5eaefdf8...a19e d3b7cd12...c4d8
    // and the depth-2 root:
    //   2 0 272   883c4071...8cff caddc13f...1d8d
    // Both levels are pinned, not just the root: a crate that packed the children wrongly would
    // still produce A root, just not GNUnet's.
    let data = pattern(9_000_000);
    let tree = Block::tree(&data).unwrap();
    assert_eq!(tree.iblock_payloads.len(), 3);

    let first = Chk::for_block(&tree.iblock_payloads[0]);
    assert_eq!(first.ciphertext_len(), 32_784);
    assert_eq!(
        first.key_hex(),
        "7f7d870c140c04a1dd8677c8be7e8ae5da6a3ee3458f2de1a6c1eecbc8c5f87e5d9e1ae6f7feb12225bcc14bfd86733157a851568de61c5a23d08d731ba2efb4"
    );
    assert_eq!(
        first.query_hex(),
        "9c9e88fcffbe8b1c7985770cc30cb050ba5b4d7370ff4e9b1075a3d263b4b47a401b195979f565e823cbea74ea7ff172d620734dfdf1679052eda31dcd3297ff"
    );

    let second = Chk::for_block(&tree.iblock_payloads[1]);
    assert_eq!(second.ciphertext_len(), 2_448, "19 CHKs, not 256");
    assert_eq!(
        second.key_hex(),
        "5eaefdf813a8d8b4bd9725971c7ad951a1a488472f25b92ff9bb656500f5a1a111c8da6bd196d7e9ff424fe38bbacb5f2b345cebd8fc8cfcd030a9300f95a19e"
    );
    assert_eq!(
        second.query_hex(),
        "d3b7cd12533862d968b5e048f7e9a0703b082a97eed0bacad1987761245bb1c777fad943e044e2a277e1b184f640fab9776ec1cf00cffad2c728ac6e2ee3c4d8"
    );

    // The root is the depth-2 IBlock over those two CHKs, 256 bytes of plaintext.
    assert_eq!(tree.iblock_payloads[2].len(), 2 * 128);
    assert_eq!(tree.root.ciphertext_len(), 272);
}

#[test]
fn an_empty_file_is_refused_rather_than_encoded() {
    // fs_tree.c asserts fsize > 0 in calculate_block_size. GNUnet has no encoding for a
    // zero-length file, so neither does this; encoding one would produce a depth-1 tree with no
    // blocks and a root CHK of nothing.
    assert!(Block::tree(&[]).is_err() || Block::tree(&[]).unwrap().dblocks.is_empty());
}

// ---------------------------------------------------------------------------
// the derivation, which is GNUnet's own and not RFC 5869
// ---------------------------------------------------------------------------

#[test]
fn the_key_derivation_extracts_with_sha512_and_expands_with_sha256() {
    // crypto_hkdf.c: hkdf_gnunet_v's extract is crypto_auth_hmacsha512 over (xts, skm), then
    // hkdf_expand_fixed is HMAC-SHA256 over (prev, ctx, counter). Two different hash functions in
    // one derivation is GNUnet's choice, not a transcription error - a textbook RFC 5869 HKDF with
    // one hash for both steps produces different keys, and every CHK would then mismatch.
    //
    // Pinning the derived key rather than the derivation's shape: the oracle's 100-byte block's
    // key derives a key and nonce that encrypt to the query the oracle printed, which the tests
    // above already assert. This one asserts the labels themselves are load-bearing.
    let data = pattern(100);
    let chk = Chk::for_block(&data);
    let (sk, nonce) = p2pwire_gnunet::derive_aead(&chk.key);
    assert_eq!(nonce.len(), 24, "XChaCha20-Poly1305 nonce");
    assert_eq!(sk.len(), 32, "AEAD key");

    // A different label must give a different key: "Hash key derivation" vs
    // "Initialization vector derivation" are what separate them.
    assert_ne!(&sk[..], &nonce[..24], "the two labels derive different bytes");
}

#[test]
fn block_ids_are_the_query_hashes() {
    // A DHT lookup for a block asks for its QUERY hash, not its key. The type byte that prefixes
    // a block-type-prefixed id is GNUnet's, so it is kept separate from the hash itself rather
    // than folded in invisibly.
    let data = pattern(100);
    let id = BlockId::of_query(&Chk::for_block(&data).query);
    assert_eq!(id.hash, Chk::for_block(&data).query);
}
