//! What this crate claims about GNUnet's ECRS, and what proves each claim.
//!
//! The artefact is GNUnet's own source, read from <https://git.gnunet.org/gnunet.git>:
//! `src/service/fs/fs_tree.c`, `fs_tree.h`, `fs_api.h`, `fs.h`, `src/lib/util/crypto_hkdf.c`,
//! `crypto_hash.c`, `crypto_symmetric.c`. GNUnet has no published protocol document for ECRS -
//! its own manual says the encoding "is largely described in the (so far unpublished) research
//! paper" - so the source IS the specification here, and the vectors are Measured against a
//! transcription of it (`chk_oracle.c`, compiled against libsodium, in the scratch tree).
//!
//! There is no GNUnet binary on this host, so no claim is Measured against a running node.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn gnunet_ecrs_claims_are_backed_by_the_source_and_the_oracle() {
    let claims = vec![
        Claim::new(
            "gnunet.ecrs.block_sizes",
            "DBLOCK_SIZE is 32 KiB and CHK_PER_INODE is 256",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "fs.h: '#define DBLOCK_SIZE (32 * 1024)'; fs_api.h: '#define CHK_PER_INODE 256'",
        ))
        .with(Evidence::probe(
            "a_subtree_is_32_kib_times_256_per_level asserts both constants; changing either is \
             caught by several tests",
        )),
        Claim::new(
            "gnunet.ecrs.depth",
            "depth is always at least 1, and a file fitting in ONE DBlock is the only depth-1 \
             case",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "fs_tree.h: 'Compute the depth of the CHK tree. @return depth of the tree, always > 0. \
             A depth of 1 means only a DBLOCK.'",
        ))
        .with(Evidence::probe(
            "chk_oracle prints depth=1 for 32,768 bytes and depth=2 for 32,769. My FIRST version \
             of this test asserted that exactly 256 DBlocks (8,388,608) was depth 1 and the \
             oracle said 2 - the loop compares `fl < flen` starting from a single DBlock, so the \
             boundary is one DBlock, not 256. depth_is_always_at_least_one_and_grows_at_each_8_mebibyte_boundary \
             now pins 32,768=1, 8,388,607=2, 8,388,608=2, 8,388,609=3",
        )),
        Claim::new(
            "gnunet.ecrs.chk_is_two_hashes",
            "a CHK's key is SHA-512 of the plaintext and its query is SHA-512 of the ciphertext",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "fs.h's ContentHashKey comments: key is 'Hash of the original content, used for \
             encryption', query is 'Hash of the encrypted content, used for querying'; and \
             crypto_hash.c's GNUNET_CRYPTO_hash is crypto_hash_sha512",
        ))
        .with(Evidence::probe(
            "the 100-byte block's key 3c3e4978...4a55 and query f7d12d16...dc7e are both pinned \
             from chk_oracle. the_key_is_the_plaintext_hash_and_the_query_is_the_ciphertext_hash \
             checks the relationship directly. Making the query a copy of the key, hashing the \
             plaintext for the query, and hashing the empty string for the key are all caught",
        )),
        Claim::new(
            "gnunet.ecrs.ciphertext_length",
            "the ciphertext is the plaintext length plus a 16-byte Poly1305 tag",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "crypto_symmetric.c calls crypto_aead_xchacha20poly1305_ietf_encrypt_detached, whose \
             tag is 16 bytes; fs_tree.c's ct_size is pt_size + sizeof(AeadMac)",
        ))
        .with(Evidence::probe(
            "a_one_hundred_byte_file_has_the_oracles_chk pins 116 = 100 + 16; the 32 KiB case \
             pins 32,784",
        )),
        Claim::new(
            "gnunet.ecrs.iblock_payload",
            "an IBlock's plaintext is whole ContentHashKey structs - key then query - 128 bytes \
             per child",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "fs_tree.c passes `&te->chk_tree[(te->current_depth - 1) * CHK_PER_INODE]` as the \
             IBlock plaintext, a contiguous run of ContentHashKey; \
             GNUNET_FS_tree_calculate_block_size multiplies the child count by \
             sizeof(struct ContentHashKey)",
        ))
        .with(Evidence::probe(
            "the_three_dblock_boundary_cases_match_the_oracle asserts child 0's key then query then \
             child 1's. This was WRONG first: I packed 64-byte queries and GNUnet packs 128-byte \
             key||query pairs, which calculate_block_size's own 128 multiplier had already told me",
        )),
        Claim::new(
            "gnunet.ecrs.iblock_size_rounds_up",
            "an IBlock's child count is rounded up at subtree granularity, so a partial IBlock is \
             not a power of two",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "fs_tree.c: 'round up when computing #CHKs in our IBlock', chks = (epos - offset + \
             rsize - 1) / rsize",
        ))
        .with(Evidence::probe(
            "a nine-megabyte file's second depth-1 IBlock is 19 CHKs, 2,432 plaintext and 2,448 \
             ciphertext - all pinned from chk_oracle. Flooring instead of rounding up is caught",
        )),
        Claim::new(
            "gnunet.ecrs.derivation",
            "the AEAD key and nonce derive by extracting with HMAC-SHA512 and expanding with \
             HMAC-SHA256, under two distinct labels",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "crypto_hkdf.c's GNUNET_CRYPTO_hkdf_gnunet_v: prk is crypto_auth_hmacsha512 over \
             (xts, skm); hkdf_expand_fixed then uses crypto_auth_hmacsha256. \
             fs_api.c's GNUNET_FS_hash_to_symmetric_key uses the labels 'Hash key derivation' and \
             'Initialization vector derivation'",
        ))
        .with(Evidence::probe(
            "The 100-byte CHK matches the oracle's byte for byte, which only happens if the \
             derivation is exactly this. Swapping the labels, using SHA-256 for the extract, and \
             using SHA-512 for the expand are all caught",
        )),
        Claim::new(
            "gnunet.ecrs.root",
            "the root CHK's query is the file's identity, and for a depth-1 file the root IS the \
             DBlock's CHK",
            Tier::Measured,
        )
        .with(Evidence::spec(
            "fs_tree.c's encoder sets the URI's chk from te->chk_tree[(depth - 1) * CHK_PER_INODE] \
             once current_depth reaches chk_tree_depth",
        ))
        .with(Evidence::probe(
            "the 9,000,000-byte file's root 883c4071...8cff / caddc13f...1d8d is pinned from the \
             oracle. a_depth_one_file_has_no_iblock_at_all catches a crate that builds a one-child \
             IBlock for a single-DBlock file - the mutant survived until that test existed",
        )),
        Claim::new(
            "gnunet.ecrs.empty_file",
            "a zero-length file has no encoding",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "fs_tree.c's GNUNET_FS_tree_calculate_block_size has GNUNET_assert (fsize > 0)",
        ))
        .with(Evidence::probe(
            "an_empty_file_is_refused_rather_than_encoded",
        )),
        Claim::new(
            "gnunet.what_is_not_here",
            "UNVERIFIED, not implemented: the gnunet:// URI encodings, KBlocks and SBlocks \
             (keyword and namespace search), namespace advertisements, the DHT and datastore \
             layers, and the AEAD's associated data (GNUnet's encoder passes none). No claim here \
             is Measured against a RUNNING GNUnet node - there is none on this host; the vectors \
             come from a transcription of the source compiled against libsodium, and the \
             source's own two smaller depth boundaries were checked but the 2 GiB one is DERIVED \
             (the oracle encrypts every block, so 2 GiB is impractical to encode).",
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
    assert_eq!(unverified, vec!["gnunet.what_is_not_here"]);
}
