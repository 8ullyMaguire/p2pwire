//! Gnutella's evidence rule.
//!
//! The spec is a draft, not an RFC: "Gnutella Protocol Specification 0.6 (RFC Draft)" and
//! the 0.4 PDF both describe the same header. Fields whose meaning is only established by
//! what servents do (QueryHit's layout, the connection handshake headers) are UNVERIFIED
//! here because nothing in this crate implements them.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "gnutella.header.is_23_bytes",
            "the header is 23 bytes: a 16-byte ID, type, TTL, Hops and a 4-byte length",
            Tier::Derived,
        )
        .with(Evidence::probe("Gnutella 0.4 and 0.6 drafts give byte offsets 0, 16, 17, 18, 19 through 22; those ranges are inclusive, so 16+1+1+1+4 = 23"))
        .with(Evidence::probe("tests/descriptors.rs::the_header_is_twenty_three_bytes_by_the_drafts_own_offsets asserts the arithmetic, not a remembered number")),
        Claim::new(
            "gnutella.header.length_is_little_endian",
            "header integers are little-endian while IPv4 addresses in payloads are big-endian",
            Tier::Derived,
        )
        .with(Evidence::probe("Gnutella 0.6 draft, Note 2: 'All fields in the following structures are in little-endian byte order unless otherwise specified', and Note 3 / Pong: 'This field is in big-endian format'"))
        .with(Evidence::probe("tests/descriptors.rs::the_payload_length_is_little_endian"))
        .with(Evidence::probe("tests/descriptors.rs::a_pong_carries_a_big_endian_ip_among_little_endian_ints")),
        Claim::new(
            "gnutella.ttl_hops_invariant",
            "TTL(0) = TTL(i) + Hops(i): forwarding decrements TTL and increments Hops, so the sum is conserved",
            Tier::Derived,
        )
        .with(Evidence::probe("Gnutella 0.6 draft section 2.2.1, TTL and Hops"))
        .with(Evidence::probe("tests/descriptors.rs::ttl_plus_hops_is_invariant_across_forwarding")),
        Claim::new(
            "gnutella.query.nul_boundary",
            "a Query's search string is terminated by a NUL, which is the only boundary before any extension block",
            Tier::Derived,
        )
        .with(Evidence::probe("Gnutella 0.6 draft section 2.2.5"))
        .with(Evidence::probe("tests/descriptors.rs::a_query_without_a_terminating_nul_is_refused")),
        Claim::new(
            "gnutella.ggep.last_item_bit",
            "a GGEP block ends at the first item whose bit 7 is set, not at the end of the buffer",
            Tier::Derived,
        )
        .with(Evidence::probe("Gnutella 0.6 draft section 2.3.1, GGEP flags"))
        .with(Evidence::probe("tests/descriptors.rs::ggep_stops_at_the_last_item_bit_not_at_the_end_of_the_buffer"))
        .with(Evidence::probe("mutation: 'last-item bit ignored' is CAUGHT")),
        Claim::new(
            "gnutella.ggep.value_length_is_optional",
            "an item's value length is present only when flag bit 5 is set, and is two bytes when bit 6 is set",
            Tier::Derived,
        )
        .with(Evidence::probe("Gnutella 0.6 draft section 2.3.1"))
        .with(Evidence::probe("tests/descriptors.rs::a_ggep_value_may_be_absent_or_empty_and_the_two_differ"))
        .with(Evidence::probe("tests/descriptors.rs::a_ggep_id_may_carry_the_high_bit_which_is_masked")),
        Claim::new(
            "gnutella.unmodelled_descriptors_forward_verbatim",
            "a descriptor this crate does not model is kept as raw bytes so it can be forwarded, because a servent that drops messages it does not understand cannot relay them",
            Tier::Derived,
        )
        .with(Evidence::probe("Gnutella 0.6 draft section 2.3: servents MUST pass on GGEP blocks inside messages"))
        .with(Evidence::probe("tests/descriptors.rs::a_query_hits_payload_is_preserved_as_unknown")),
        // -- not implemented, named so the module list cannot imply otherwise
        Claim::new(
            "gnutella.query_hit",
            "UNVERIFIED, not implemented: the QueryHit result set (result count, per-file index/size/name, the servent id, and the trailing push endpoints)",
            Tier::Unverified,
        ),
        Claim::new(
            "gnutella.handshake",
            "UNVERIFIED, not implemented: the connection handshake headers (GNUTELLA CONNECT/OK, X-Try, Pong-Caching, and the rest)",
            Tier::Unverified,
        ),
        Claim::new(
            "gnutella.push_and_bye",
            "UNVERIFIED, not implemented: Push (0x40) and Bye (0x02) descriptor bodies",
            Tier::Unverified,
        ),
        Claim::new(
            "gnutella.live",
            "UNVERIFIED: nothing here has been exercised against a live servent; every check is against the draft text and this crate's own bytes",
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
        "gnutella.query_hit",
        "gnutella.handshake",
        "gnutella.push_and_bye",
        "gnutella.live",
    ] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
