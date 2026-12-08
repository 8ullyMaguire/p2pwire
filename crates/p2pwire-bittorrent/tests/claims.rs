//! The workspace's evidence rule, applied to BitTorrent.
//!
//! BitTorrent has real specifications (BEP 3, BEP 52, BEP 10, BEP 9), which puts it
//! in ed3k's category rather than Fopnu's: the *specification* is the artifact, and
//! the question is whether this code implements the words. So claims cite the BEP,
//! and where a claim is about behaviour a BEP does not spell out (what happens on a
//! duplicate key), it cites the test that pins the choice.
//!
//! The cross-check against `librqbit-bencode` is cited as evidence for exactly what
//! it proves: that the divergences are real, not that this crate is correct.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "bittorrent.bencode.canonical_integers",
            "an integer has no leading zero and no -0; i03e and i-0e are invalid",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3: 'the string must not have leading zeros'"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_leading_zero_in_an_integer_is_rejected")),
        Claim::new(
            "bittorrent.bencode.canonical_lengths",
            "a string length has no leading zero; 03:abc is invalid",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3 string grammar"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_leading_zero_in_a_length_is_rejected")),
        Claim::new(
            "bittorrent.bencode.sorted_keys",
            "dictionary keys are strictly increasing as raw bytes, compared without case folding",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3: 'keys must appear in sorted order'"))
        .with(Evidence::probe("tests/bencode_rules.rs::keys_are_compared_as_raw_bytes_not_as_text")),
        Claim::new(
            "bittorrent.bencode.duplicate_keys",
            "a duplicate key is rejected rather than resolved to one of the two values",
            Tier::Derived,
        )
        .with(Evidence::probe("implied by BEP 3's sorted-order rule; the choice to refuse is this crate's"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_duplicate_key_is_rejected")),
        Claim::new(
            "bittorrent.bencode.truncated_string",
            "a length longer than the remaining input is an error, not a short string",
            Tier::Derived,
        )
        .with(Evidence::probe("BEP 3 string grammar"))
        .with(Evidence::probe("tests/bencode_rules.rs::a_truncated_string_is_rejected_not_silently_short")),
        Claim::new(
            "bittorrent.bencode.depth_bound",
            "nesting deeper than 256 is refused, so a hostile torrent cannot overflow the stack",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/bencode_rules.rs::a_deeply_nested_value_does_not_blow_the_stack (10,000 levels)")),
        Claim::new(
            "bittorrent.strictness.divergence",
            "this crate refuses duplicate keys, unsorted dicts and leading-zero integers that librqbit-bencode accepts",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/oracle_librqbit.rs - 5 divergence tests, each asserting librqbit accepts AND we refuse"))
        .with(Evidence::probe("librqbit-bencode 9.1.0 stores dicts in a HashMap, so ordering is discarded on decode")),
        Claim::new(
            "bittorrent.bencode.encoder_is_canonical",
            "the encoder sorts keys, so a dict built in any order serialises legally",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/bencode_rules.rs::encoding_a_dict_built_backwards_still_produces_sorted_output")),
        // -- not implemented yet, stated so the module list cannot imply otherwise
        Claim::new(
            "bittorrent.metainfo",
            "UNVERIFIED, not implemented: metainfo parsing with v1 SHA-1 and v2 SHA-256 info hashes (BEP 52)",
            Tier::Unverified,
        ),
        Claim::new(
            "bittorrent.peer_wire",
            "UNVERIFIED, not implemented: the peer wire handshake and message framing",
            Tier::Unverified,
        ),
        Claim::new(
            "bittorrent.extension_protocol",
            "UNVERIFIED, not implemented: BEP 10 extension handshake and BEP 9 ut_metadata",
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
    for must in [
        "bittorrent.metainfo",
        "bittorrent.peer_wire",
        "bittorrent.extension_protocol",
    ] {
        assert!(
            unverified.contains(&must),
            "{must} must be declared Unverified while it is unimplemented"
        );
    }
}
