//! The workspace's evidence rule, applied to this crate.
//!
//! Every claim names either the spec section it implements or the vector that
//! pins it. A crate implementing a published spec has a different evidence
//! profile from one reverse-engineered from a binary: the *specification* is the
//! artifact, and the vectors are what turn prose into something checkable. Both
//! are named here so a reader can tell which claims rest on which.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "ed3k.h",
            "H(ctx, data) is BLAKE3 derive_key mode; a longer output is the same call's XOF",
            Tier::Measured,
        )
        .with(Evidence::probe("spec §0; vectors-v1.md § Identity"))
        .with(Evidence::probe("tests::an_xof_output_has_the_32_byte_value_as_its_prefix")),
        Claim::new(
            "ed3k.node_id",
            "NodeID = H(\"ed3k v1 node id\", public key)[0..16)",
            Tier::Measured,
        )
        .with(Evidence::probe("spec §6.1; vector cf617f44... from the RFC 8032 test-1 key")),
        Claim::new(
            "ed3k.routing_id",
            "top 21 bits from CRC32C of the masked address, low 107 bits from the node ID",
            Tier::Measured,
        )
        .with(Evidence::probe("spec §6.3 table: 4 address rows incl. IPv6, CRC and top bits"))
        .with(Evidence::probe("spec's worked RoutingID 5a3cef4479e97358c9d31741900a90ae")),
        Claim::new(
            "ed3k.obfs",
            "salt(8) ‖ mask(magic ‖ kp ‖ pad ‖ body), key = H(\"ed3k v1 obfs\", net_id ‖ obf_id ‖ dir ‖ salt)",
            Tier::Measured,
        )
        .with(Evidence::probe("spec §4.3; 5 whole-datagram vectors reproduced byte for byte")),
        Claim::new(
            "ed3k.obfs.data_partial",
            "a DATA datagram masks only header, padding and the first 64 QUIC bytes",
            Tier::Measured,
        )
        .with(Evidence::probe("vectors: 71 of 87 bytes masked; last 16 are the packet's own")),
        Claim::new(
            "ed3k.tree",
            "a block's chaining value uses its first chunk's file position as BLAKE3's counter",
            Tier::Measured,
        )
        .with(Evidence::probe("vectors: 5 Cvs at n=5; the carried-up tail at n=6 and n=7")),
        Claim::new(
            "ed3k.tree.proof",
            "per level: left sibling if a(k) odd, then right sibling if b(k) even and it exists",
            Tier::Measured,
        )
        .with(Evidence::probe("vectors: every documented proof, plus every range of n=1..7")),
        Claim::new(
            "ed3k.ed2k_alias",
            "the eD2K user hash is derived from the node ID so eD2K source records announce ed3k",
            Tier::Unverified,
        ),
        Claim::new(
            "ed3k.messages",
            "protobuf framing, Kad, NAT traversal and the transfer state machine are implemented",
            Tier::Unverified,
        ),
    ];

    for c in &claims {
        c.validate().unwrap_or_else(|e| panic!("{e}"));
    }
    // The crate must be honest about what it does not do: at least one core piece
    // is still unimplemented, and this test says so rather than letting the file
    // imply completeness.
    assert!(claims.iter().any(|c| c.tier == Tier::Unverified));
}
