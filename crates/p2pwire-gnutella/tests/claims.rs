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
        .with(Evidence::probe("tests/descriptors.rs::a_query_hit_is_parsed_rather_than_forwarded_as_raw_bytes, which also keeps the forwarding guarantee for an unmodelled type 0x55")),
        // -- the bodies, implemented from the draft's own byte-offset tables
        Claim::new(
            "gnutella.query_hit.layout",
            "a QueryHit is a 1-byte hit count, port (LE), IP (BE), speed (LE), then one result entry per hit, then a 16-byte servent id",
            Tier::Derived,
        )
        .with(Evidence::probe("rfc-gnutella.sourceforge.net/developer/testing/messageArchitecture.html section 2.4.5, the 'Bytes:' column: 0 count, 1-2 port, 3-6 IP, 7-10 speed, 11- results, last 16 servent id"))
        .with(Evidence::probe("tests/descriptor_bodies.rs::a_query_hit_header_uses_the_drafts_offsets_and_byte_orders"))
        .with(Evidence::probe("mutation: 'queryhit port big-endian' and 'queryhit ip byte-swapped' are both CAUGHT")),
        Claim::new(
            "gnutella.query_hit.mixed_byte_order",
            "port is little-endian while the IP is big-endian, in the same message header",
            Tier::Derived,
        )
        .with(Evidence::probe("section 2.4.5: 'IP Address ... Note: This field is in big-endian format', against the draft's global little-endian rule for header integers"))
        .with(Evidence::probe("tests/descriptor_bodies.rs::the_port_is_little_endian_and_the_ip_is_not pins both as a pair, so making them agree breaks it"))
        .with(Evidence::probe("mutation: 'queryhit port big-endian' CAUGHT, 'queryhit ip byte-swapped' CAUGHT")),
        Claim::new(
            "gnutella.query_hit.entry_has_two_terminators",
            "a result entry ends with the name's NUL and then the extensions block's own NUL, so a no-extensions entry ends in two zero bytes",
            Tier::Derived,
        )
        .with(Evidence::probe("section 2.4.5: 'Extensions block ... This field is terminated by a null (0x00), even if there are no extensions (resulting in a double null)'"))
        .with(Evidence::probe("tests/descriptor_bodies.rs::several_result_entries_do_not_desynchronise keeps three entries aligned"))
        .with(Evidence::probe("mutation: 'entry consumed count drops ext null' CAUGHT"))
        .with(Evidence::probe("mutation: 'entry reads one null only' CAUGHT only after adding a_result_entry_with_no_extensions_has_none_not_an_empty_block, which pins None vs Some(empty)"))
        .with(Evidence::probe("the earlier a_result_name_that_runs_off_the_end_is_a_parse_error test was VACUOUS and was rewritten: its payload was shorter than 11+16, so it failed the length check and never reached the name parser")),
        Claim::new(
            "gnutella.query_hit.hit_count_must_agree",
            "the declared Number of Hits is checked against the entries actually decodable, and a mismatch is an error rather than a silent truncation",
            Tier::Derived,
        )
        .with(Evidence::probe("section 2.4.5 defines the count as the number of elements in the result set, so a disagreement means one of the two is malformed"))
        .with(Evidence::probe("tests/descriptor_bodies.rs::the_number_of_hits_field_is_authoritative_and_a_mismatch_is_a_parse_error"))
        .with(Evidence::probe("mutation: 'hit count not checked' CAUGHT")),
        Claim::new(
            "gnutella.push.layout",
            "a Push is a 16-byte servent id, 4-byte file index, big-endian IP, little-endian port, then an optional GGEP block",
            Tier::Derived,
        )
        .with(Evidence::probe("section 2.4.6, the 'Bytes:' column: 0-15 sid, 16-19 index, 20-23 IP big-endian, 24-25 port, 26- optional GGEP"))
        .with(Evidence::probe("tests/descriptor_bodies.rs::a_push_body_uses_the_drafts_offsets and ::a_push_body_may_carry_a_trailing_ggep_block"))
        .with(Evidence::probe("mutation: 'push length 24 not 26' CAUGHT, 'push ip swapped' CAUGHT, 'push ggep ignored' CAUGHT")),
        Claim::new(
            "gnutella.bye.layout",
            "a Bye is a 2-byte status code and a NUL-terminated description, with the same code families as HTTP",
            Tier::Derived,
        )
        .with(Evidence::probe("the Bye section of the draft: '2- NULL-terminated Description String', and the 4xx/5xx families quoted there"))
        .with(Evidence::probe("tests/descriptor_bodies.rs::a_bye_body_is_a_code_and_a_null_terminated_description"))
        .with(Evidence::probe("mutation: 'bye code big-endian' CAUGHT, 'bye terminator optional' CAUGHT")),
        // -- still not implemented, named so the module list cannot imply otherwise
        // Stale until this row: the handshake was implemented and gated, and the claim still
        // said it was not. What is genuinely absent is the *meaning* of two of the headers.
        Claim::new(
            "gnutella.handshake",
            "DERIVED: the start line (GNUTELLA CONNECT/<major>.<minor> and GNUTELLA/<major>.<minor> <code> <reason>), the RFC 822 header block with its continuation lines joined by one space, repeated fields comma-joined, case-insensitive lookup, an unparseable version falling back to 0.4 rather than erroring, and the 128-line cap. The rules are read off gtk-gnutella (parse_major_minor, header_append, get_protocol_version) and pinned by tests/handshake.rs. NOT modelled: the behaviour behind X-Try and Pong-Caching -- a reconnect list and a pong cache -- which arrive here as ordinary header values",
            Tier::Derived,
        )
        .with(Evidence::probe(
            "gtk-gnutella src/lib/parse.c:375, src/lib/header.c:477, src/core/nodes.c and its format strings",
        ))
        .with(Evidence::probe(
            "tests/handshake.rs: a_connect_request_parses_its_version_and_headers, the_request_line_is_exactly_what_gtk_gnutella_emits, a_repeated_header_is_comma_joined, header_names_are_case_insensitive, a_continuation_line_joins_with_a_single_space",
        )),
        // Was UNVERIFIED until the trailer was implemented; what remains unmeasured about it
        // is the width of one field, which the two documents disagree about.
        Claim::new(
            "gnutella.query_hit.eqhd_block",
            "DERIVED: the RECOMMENDED trailer after a result set -- Vendor Code(4), Open Data Size(1), Open Data with its two flag bytes, then private data to the servent id. Bits 5, 4, 3, 2, 0 are ggep, upload speed, have uploaded, busy and push, and a flag counts only when both bytes carry it. NOT measured: the one-byte size follows the 0.6 draft over Appendix A.1.2 offset table, which reads two bytes, and the XML Data Length is not modelled because its byte order is unpublished",
            Tier::Derived,
        )
        .with(Evidence::probe(
            "0.6 draft 2.2.6 field table and Annotated v0.4 Appendix A.1.2 flag table and enabler rule",
        ))
        .with(Evidence::probe(
            "tests/eqhd.rs::the_flags_need_both_bytes_and_ignore_the_reserved_ones",
        )),
        Claim::new(
            "gnutella.live",
            "UNVERIFIED: nothing here has been exercised against a live servent; every check is against the draft text and this crate's own bytes",
            Tier::Unverified,
        ),
        Claim::new(
            "gnutella.handshake.header_rules",
            "the handshake is a start line, RFC 822 headers and a blank line: a leading space continues the previous field, a repeated field is comma-joined, and lookup is case-insensitive",
            Tier::Derived,
        )
        .with(Evidence::probe("gtk-gnutella src/lib/header.c:477 header_append — a space starts a continuation whose leading spaces are stripped; a blank line sets HEAD_F_EOH"))
        .with(Evidence::probe("gtk-gnutella src/lib/header.c:420 add_header — an existing field gets `\", \"` and the new text, \"according to RFC2616\""))
        .with(Evidence::probe("gtk-gnutella src/lib/header.c:272 `htable_create_any(ascii_strcase_hash, NULL, ascii_strcase_eq)` — lookup ignores case"))
        .with(Evidence::probe("tests/handshake.rs, 17 tests; 15 mutants 15 caught 0 survived (scratch/handshake_mutate.py)"))
        .with(Evidence::probe("scratch/handshake_parse.py, a second transcription of the same source, agrees on all 10 corpus blocks: duplicates, continuations with spaces and tabs, a space before the colon, LF-only endings, a value containing a colon, an empty value, a dotted name")),

        Claim::new(
            "gnutella.handshake.version_and_code",
            "the start line is GNUTELLA CONNECT/<major>.<minor> for a request and GNUTELLA/<major>.<minor> <code> <reason> for an answer; an unparsable version is 0.4 rather than an error",
            Tier::Derived,
        )
        .with(Evidence::probe("gtk-gnutella src/core/nodes.c:2096 get_protocol_version — `parse_major_minor` failure leaves major 0, minor 4 and only warns"))
        .with(Evidence::probe("gtk-gnutella src/core/nodes.c:10187 `\"%s%d.%d\\r\\n\"` with GNUTELLA_HELLO, and :7276 `\"GNUTELLA/0.6 200 OK\\r\\n\"`"))
        .with(Evidence::probe("gtk-gnutella src/lib/parse.c:375 parse_major_minor — a missing '.' or an empty minor is EINVAL, and text after the version is reported through endptr and never inspected"))
        .with(Evidence::probe("tests/handshake.rs::an_unparsable_version_falls_back_to_0_4, ::a_version_with_a_dot_and_no_minor_is_not_a_version and ::the_request_line_is_exactly_what_gtk_gnutella_emits"))
        .with(Evidence::probe("NOT MEASURED: no Gnutella servent has been contacted, so no handshake has been exchanged with a live peer")),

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
        "gnutella.live",
    ] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
