//! Gnutella2's evidence rule.
//!
//! The witness for framing is Shareaza 2.2.1.0's `G2Packet.cpp`, read in full: the control
//! byte's bit split (`nLenLen = (nInput & 0xC0) >> 6`, `nTypeLen = (nInput & 0x38) >> 3`,
//! `nFlags = nInput & 0x07`), the flag constants, the length-byte thresholds in
//! `WritePacket`, and `GetTo`'s hard-coded `TO` layout. The witness for the handshake is the
//! G2 project's own "TCP Stream Connection and Handshaking" page, which quotes all three
//! header blocks verbatim.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_of_this_crate_obeys_the_evidence_rule() {
    let claims = [
        Claim::new(
            "g2.control_byte_layout",
            "the control byte is Len_Len in bits 7-6, Name_Len-1 in bits 5-3, CF in bit 2, BE in bit 1, reserved in bit 0",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza 2.2.1.0 G2Packet.cpp: BYTE nLenLen = (nInput & 0xC0) >> 6; BYTE nTypeLen = (nInput & 0x38) >> 3; BYTE nFlags = (nInput & 0x07)"))
        .with(Evidence::probe("Shareaza 2.2.1.0 G2Packet.h: #define G2_FLAG_COMPOUND 0x04, #define G2_FLAG_BIG_ENDIAN 0x02"))
        .with(Evidence::probe("tests/against_shareaza.rs::the_control_byte_0x48_matches_shareazas_flag_macros"))
        .with(Evidence::probe("tests/against_shareaza.rs::shareazas_to_packet_bytes_decode_to_what_its_get_to_expects pins 0x48 0x10 'T' 'O' + GUID, which is what Shareaza's GetTo demands"))
        .with(Evidence::probe("mutation: 'name length not minus one' is CAUGHT")),
        Claim::new(
            "g2.zero_control_byte_terminates_a_stream",
            "a zero control byte ends a packet stream; a zero-length packet whose name is one byte would encode as zero, so CF must be set on it",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org Packet Structure, 'The Control Byte': a zero control byte identifies the end of a stream, and 'it is perfectly legal to set the compound packet flag (CF) on zero length packets, thus producing a non-zero control byte'"))
        .with(Evidence::probe("tests/against_shareaza.rs::a_marker_packet_gets_a_non_zero_control_byte"))
        .with(Evidence::probe("tests/against_shareaza.rs::a_zero_control_byte_is_the_end_of_a_stream_not_a_packet"))
        .with(Evidence::probe("mutation: 'CF forced-on dropped' is CAUGHT")),
        Claim::new(
            "g2.children_precede_the_payload",
            "child packets occupy the front of a packet's body, terminated by a zero control byte or by the parent's length running out; the payload follows",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org Packet Structure, 'Child Packets' and 'Payload'"))
        .with(Evidence::probe("Shareaza 2.2.1.0 G2Packet.cpp SkipCompound(): the child loop runs while m_nPosition < nEnd and breaks on a zero byte, then nLength is reduced by the children's extent"))
        .with(Evidence::probe("tests/against_shareaza.rs::children_come_before_the_payload_and_are_terminated_by_a_zero_byte"))
        .with(Evidence::probe("tests/against_shareaza.rs::children_with_no_payload_need_no_terminator"))
        .with(Evidence::probe("mutation: 'children terminator omitted' and 'payload read before children' are both CAUGHT")),
        Claim::new(
            "g2.big_endian_covers_the_packet_and_its_children",
            "BE sets the byte order of all multi-byte values in the packet and its children, including the length field; a child may set BE inside an LE parent",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org Packet Structure, 'The Control Byte': BE 'all multi-byte values encoded in the packet and its children are encoded in big-endian byte order - including the length in the packet header'"))
        .with(Evidence::probe("Shareaza 2.2.1.0 G2Packet.cpp New(): the big-endian branch shifts left and ORs, the little-endian branch copies bytes directly"))
        .with(Evidence::probe("tests/against_shareaza.rs::a_big_endian_child_inside_a_little_endian_parent_round_trips"))
        .with(Evidence::probe("mutation: 'BE ignored on read' is CAUGHT")),
        Claim::new(
            "g2.length_thresholds",
            "the length field is 1 byte up to 0xFF, 2 up to 0xFFFF and 3 beyond, and 0 bytes when the body is empty",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza 2.2.1.0 G2Packet.cpp WritePacket: nLenLen starts at 1, increments while nLength > 0xFF and then while nLength > 0xFFFF, with ASSERT(nLength <= 0xFFFFFF)"))
        .with(Evidence::probe("tests/against_shareaza.rs::shareazas_write_packet_length_chooses_one_two_or_three_bytes"))
        .with(Evidence::probe("docs comment on the one recorded divergence: Shareaza's WRITER always emits at least one length byte, while this encoder uses zero length bytes for an empty body, which the spec allows and Shareaza's READER handles (nLenLen == 0 skips the loop). Divergence is in the direction of the smaller encoding, never the larger claim."))
        .with(Evidence::probe("mutation: 'len_len threshold off by one' is CAUGHT")),
        Claim::new(
            "g2.name_is_namespaced",
            "a packet name is 1-8 bytes, case-sensitive, contains no NUL, and is meaningful only in its parent's namespace, so /X/A and /Y/A are different types",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org Packet Structure, 'Namespace Considerations'"))
        .with(Evidence::probe("tests/against_shareaza.rs::a_name_of_eight_bytes_uses_the_widest_name_field"))
        .with(Evidence::probe("tests/against_shareaza.rs::the_absolute_name_includes_the_namespace_path")),
        Claim::new(
            "g2.handshake_is_three_blocks",
            "the handshake is three HTTP-style blocks; the first two are Gnutella-0.6-compatible so a link can be negotiated without foreknowledge",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org TCP Stream Connection and Handshaking, which quotes all three blocks verbatim including 'GNUTELLA CONNECT/0.6', 'GNUTELLA/0.6 200 OK' and the third confirming block"))
        .with(Evidence::probe("tests/against_shareaza.rs::a_connect_block_parses_and_keeps_headers_case_insensitively"))
        .with(Evidence::probe("tests/against_shareaza.rs::a_block_without_a_terminating_blank_line_is_refused")),
        Claim::new(
            "g2.g2_must_be_bidirectional",
            "G2 must be negotiated in both directions or the connection is closed, even though the content-type mechanism itself permits one-way negotiation",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org TCP Stream Connection and Handshaking, 'Content Type (Protocol)': 'a receiving node must not accept Gnutella2 if the initiator did not advertise support for it, and if at the end of the handshake, bidirectional Gnutella2 was not negotiated, the connection should be terminated'"))
        .with(Evidence::probe("tests/against_shareaza.rs::bidirectionality_is_required_even_though_the_mechanism_allows_one_way"))
        .with(Evidence::probe("mutation: 'one-way g2 accepted' is CAUGHT")),
        Claim::new(
            "g2.x_hub_needed_forces_leaf",
            "X-Hub-Needed: False means the initiator must operate as a leaf; a node that cannot must refuse",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org TCP Stream Connection and Handshaking, 'Node State Negotiation', with the refusal '503 I have leaves, can't downgrade to leaf mode'"))
        .with(Evidence::probe("tests/against_shareaza.rs::a_hub_needed_false_forces_leaf_mode_or_refuses"))
        .with(Evidence::probe("mutation: 'leaf_only ignored' is CAUGHT")),
        Claim::new(
            "g2.status_text_is_not_normative",
            "only the three-digit status code carries meaning; the reason text is for display and is not standardised",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org TCP Stream Connection and Handshaking: 'only the HTTP-style error code should be interpreted by the software: any descriptive text provided is for display purposes only and is not standardised'"))
        .with(Evidence::probe("tests/against_shareaza.rs::the_specs_error_line_is_read_by_its_code_not_its_text")),
        Claim::new(
            "g2.legacy_ultrapeer_headers",
            "X-Ultrapeer and X-Ultrapeer-Needed are still sent by older nodes and must be honoured, with the modern X-Hub spelling winning when both appear",
            Tier::Derived,
        )
        .with(Evidence::probe("g2.doxu.org TCP Stream Connection and Handshaking: 'because X-Ultrapeer and X-Ultrapeer-Needed has been used on Gnutella2 for a longtime, there should be some backward compatibility code'"))
        .with(Evidence::probe("tests/against_shareaza.rs::the_legacy_ultrapeer_headers_are_read_when_the_modern_ones_are_absent"))
        .with(Evidence::probe("mutation: 'legacy ultrapeer ignored' is CAUGHT")),
        // -- not implemented, named so the module list cannot imply otherwise
        Claim::new(
            "g2.packet_bodies",
            "UNVERIFIED, not implemented: the bodies of Q2, QH2, QHT, PO, LNI, KHL, HAW, PUSH, CRAWLR/CRAWLA and DISCR/DISCA - this crate frames and names packets but parses no body",
            Tier::Unverified,
        ),
        Claim::new(
            "g2.udp_and_http_transports",
            "UNVERIFIED, not implemented: G2 over reliable UDP and over HTTP packet exchange, both of which the packet spec says the same framing covers",
            Tier::Unverified,
        ),
        Claim::new(
            "g2.deflate_channel",
            "UNVERIFIED, not implemented: the deflate channel is negotiated by this crate's handshake but no zlib stream is produced or consumed here",
            Tier::Unverified,
        ),
        Claim::new(
            "g2.live",
            "UNVERIFIED: nothing here has been exercised against a live G2 node; the witness is Shareaza's source and the G2 project's spec pages",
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
        "g2.packet_bodies",
        "g2.udp_and_http_transports",
        "g2.deflate_channel",
        "g2.live",
    ] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
