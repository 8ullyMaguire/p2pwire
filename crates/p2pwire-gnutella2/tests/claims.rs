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
        // -- bodies, implemented from Shareaza's builder and parser
        Claim::new(
            "g2.be_suffix_means_conditional_swap",
            "Shareaza's WriteShortBE/WriteLongBE swap only when the packet's big-endian flag is set, so every field of an ordinary LNI is little-endian despite the BE names",
            Tier::Derived,
        )
        .with(Evidence::probe("Packet.h: `*(WORD*)( m_pBuffer + m_nLength ) = m_bBigEndian ? swapEndianess( nValue ) : nValue;` - the swap is conditional on the flag, and ReadLongLE is unconditionally little-endian"))
        .with(Evidence::probe("G2Neighbour.cpp CreateLNIPacket writes the port with WriteShortBE and the file count with WriteLongBE, and an ordinary LNI has the BE flag clear"))
        .with(Evidence::probe("tests/packet_bodies.rs::the_node_address_child_is_little_endian_ip_and_little_endian_port asserts 6346 LE and 51736 BE, so a name-following decoder is visibly wrong"))
        .with(Evidence::probe("mutation: 'LNI port read big-endian' CAUGHT, 'push port big-endian' CAUGHT")),
        Claim::new(
            "g2.lni.layout",
            "an LNI is a compound of children: NA (4-byte IP + 2-byte port), GU (16 bytes), VE (4 bytes), LS (two 4-byte counters), FW (empty), HS (two 2-byte counts), QK (empty)",
            Tier::Derived,
        )
        .with(Evidence::probe("G2Neighbour.cpp CreateLNIPacket: `WritePacket( G2_PACKET_NODE_ADDRESS, 6 )`, `WritePacket( G2_PACKET_NODE_GUID, 16 )`, `WritePacket( G2_PACKET_VENDOR, 4 )`, `WritePacket( G2_PACKET_LIBRARY_STATUS, 8 )`, `WritePacket( G2_PACKET_FW, 0 )`, `WritePacket( G2_PACKET_HUB_STATUS, 4 )`, `WritePacket( G2_PACKET_QUERY_KEY, 0 )`"))
        .with(Evidence::probe("OnLNI reads the same widths back: `nType == G2_PACKET_NODE_ADDRESS && nLength >= 6`, `>= 16`, `>= 4`, `>= 8`"))
        .with(Evidence::probe("tests/typed_bodies.rs::every_field_of_a_hub_lni_decodes_as_shareazas_parser_reads_it"))
        .with(Evidence::probe("mutation: 'library volume before files' CAUGHT, 'hub status order swapped' CAUGHT, 'FW ignored' CAUGHT, 'QK ignored' CAUGHT")),
        Claim::new(
            "g2.lni.hub_only_children",
            "HS and QK are guarded by `if ( ! Neighbours.IsG2Leaf() )`, so a leaf's LNI omits both and a decoder must not require them",
            Tier::Derived,
        )
        .with(Evidence::probe("G2Neighbour.cpp CreateLNIPacket: the HUB_STATUS and QUERY_KEY writes are inside that one guard"))
        .with(Evidence::probe("tests/packet_bodies.rs::a_leaf_sends_neither_hub_status_nor_query_key and tests/typed_bodies.rs::a_leaf_lni_parses_without_the_hub_only_children")),
        Claim::new(
            "g2.lni.zero_address_is_skipped",
            "0.0.0.0 or port 0 means 'no address', and OnLNI explicitly does not store it",
            Tier::Derived,
        )
        .with(Evidence::probe("OnLNI: `if ( nPort && nAddress ) // skip 0.0.0.0:0`"))
        .with(Evidence::probe("tests/typed_bodies.rs::a_zero_address_is_skipped_rather_than_stored covers all three cases: 0.0.0.0:0, a real IP with port 0, and 0.0.0.0 with a real port"))
        .with(Evidence::probe("mutation: 'zero port not skipped' CAUGHT, 'zero address not skipped' CAUGHT only after the third case was added - the first version of that test had no control for the address half of the guard")),
        Claim::new(
            "g2.unknown_children_are_skipped",
            "a child this implementation does not model must be skipped, not treated as an error, because Shareaza seeks to `m_nPosition + nLength` for any unrecognised type",
            Tier::Derived,
        )
        .with(Evidence::probe("OnLNI and OnPing both end their child loops with `pPacket->m_nPosition = nNext;` regardless of the type"))
        .with(Evidence::probe("tests/typed_bodies.rs::an_unknown_child_does_not_stop_the_known_ones"))
        .with(Evidence::probe("tests/packet_bodies.rs::an_unknown_child_name_inside_a_known_parent_is_preserved proves it also survives a re-encode, which a relay needs"))
        .with(Evidence::probe("mutation: 'unknown child aborts' CAUGHT")),
        Claim::new(
            "g2.push.body_is_six_bytes",
            "a PUSH body is a 4-byte address and a 2-byte little-endian port, and Shareaza refuses anything shorter before reading",
            Tier::Derived,
        )
        .with(Evidence::probe("G2Neighbour.cpp OnPush: `if ( !pPacket->SkipCompound( nLength, 6 ) )` returns early, then `ReadLongLE()` and `ReadShortBE()`"))
        .with(Evidence::probe("tests/typed_bodies.rs::a_push_shorter_than_six_bytes_is_refused_by_name covers 0..6 and 6 exactly"))
        .with(Evidence::probe("mutation: 'push length 5' CAUGHT")),
        Claim::new(
            "g2.push.unusable_targets_are_refused",
            "a PUSH naming port 0, a firewalled address or a reserved address is dropped rather than acted on",
            Tier::Derived,
        )
        .with(Evidence::probe("G2Neighbour.cpp OnPush: `if ( !nPort || Network.IsFirewalledAddress(...) || Network.IsReserved(...) )` drops the packet"))
        .with(Evidence::probe("tests/typed_bodies.rs::a_push_to_port_zero_is_refused and ::a_push_to_an_address_that_cannot_be_reached_is_refused, which covers 0.0.0.0, 127/8, 10/8, 172.16/12, 192.168/16, 169.254/16 and the broadcast address, and confirms 8.8.4.4 is accepted so the refusal is not blanket"))
        .with(Evidence::probe("mutation: 'push zero port allowed' CAUGHT, 'push private allowed' CAUGHT")),
        // -- still not implemented, named so the module list cannot imply otherwise
        Claim::new(
            // Stale until this row: every body it listed but one had been implemented since
            // the claim was written. QHT is the only one still absent, and it is absent from
            // the artefact rather than from this crate.
            "g2.packet_bodies",
            "DERIVED: the bodies of Q2 (query.rs::Query), QH2 (hit.rs::QueryHit), PO (ping.rs::Pong with its RELAY child), KHL (khl.rs::Khl), HAW (haw.rs::Haw), CRAWLR/CRAWLA (crawl.rs), DISCR/DISCA (discovery.rs::Discovery) and LNI/PUSH (bodies.rs), each gated by its own mutant spec. NOT modelled: QHT alone -- its handler OnCommonQueryHash is called at G2Neighbour.cpp:411 and defined in no file the public trunk carries, so its body is unimplementable without guessing",
            Tier::Derived,
        )
        .with(Evidence::probe(
            "Shareaza trunk: G2Packet.cpp and G2Packet.h for the layouts, G2Neighbour.cpp:411 for QHT being called and never defined",
        ))
        .with(Evidence::probe(
            "tests/qh2.rs and tests/against_shareaza.rs, plus the specs gnutella2-q2-encode, gnutella2-bodies, gnutella2-khl, gnutella2-haw, gnutella2-crawl, gnutella2-discovery",
        )),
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
        Claim::new(
            "g2.qh2_hit_descriptor",
            "a QH2 hit is an H descriptor whose children are URN digests, DN name and size, SZ for sizes at or above 4 GiB, URL, G, ID, CSC, PART, COLLECT, BOGUS and PVU",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza QueryHit.cpp:1297 CQueryHit::ReadG2Packet — the switch over child types, the per-name minimum digest lengths, and the trailing `if ( ! HasHash() ) AfxThrowUserException()`"))
        .with(Evidence::probe("Shareaza LocalSearch.cpp:436 CLocalSearch::AddHitG2 — the write order, the `sizeof(prefix)` NUL-terminated URN names, and the 4 GiB split that moves the size into SZ"))
        .with(Evidence::probe("tests/qh2.rs::shareazas_own_bytes_decode_to_the_same_hit — 113 bytes from scratch/qh2_writer.py, an independent transcription sharing no code with this crate"))
        .with(Evidence::probe("tests/qh2.rs, 14 mutants, 14 caught 0 survived (scratch/qh2_mutate.py)")),

        Claim::new(
            "g2.qh2_sz_is_endian_dependent",
            "an eight-byte SZ honours the packet's big-endian flag, so an unflagged hit carries a little-endian size while the four-byte DN prefix is unconditionally big-endian",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza Packet.h:265 ReadInt64 and Packet.h:420 WriteInt64 both branch on m_bBigEndian; ReadLongBE, used for the four-byte DN prefix, does not"))
        .with(Evidence::probe("tests/qh2.rs::a_file_over_four_gigabytes_moves_its_size_into_sz_and_leaves_dn_nameless and ::a_big_endian_hit_carries_a_big_endian_size"))
        .with(Evidence::probe("NOT MEASURED: no Shareaza peer has been observed sending a file at or above 4 GiB")),

        Claim::new(
            "g2.q2_query_body",
            "a Q2 carries UDP or QKY, then URN digests, DN keywords only when no digest is present, MD, SZR, I, NAT, and finally the 16-byte GUID as payload",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza QuerySearch.cpp:303 CQuerySearch::ToG2Packet — every WritePacket call in order, including the `else if` that makes UDP and QKY exclusive"))
        .with(Evidence::probe("tests/q2.rs::every_child_precedes_the_zero_separator and ::a_query_round_trips_through_its_own_wire_form"))
        .with(Evidence::probe("scratch/q2_writer.py, an independent transcription of the same function, produces bytes identical to the crate's for a query with UDP, bitprint, a size range and two interest flags"))
        .with(Evidence::probe("tests/q2.rs, 14 mutants, 14 caught 0 survived (scratch/q2_mutate.py)")),

        Claim::new(
            "g2.q2_udp_address_is_little_endian",
            "the UDP child's IPv4 address is written little-endian while its port is big-endian, because the source calls WriteLongLE(sin_addr) then WriteShortBE(htons(sin_port))",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza QuerySearch.cpp:313-316 — WriteLongLE for the address, WriteShortBE for the pre-swapped port"))
        .with(Evidence::probe("tests/q2.rs::a_udp_endpoint_is_a_little_endian_address_then_a_big_endian_port pins the exact six bytes c0 00 02 07 18 ca"))
        .with(Evidence::probe("NOT MEASURED: no Shareaza query has been captured on a wire")),

        Claim::new(
            "g2.q2_size_restriction_rounds_outward",
            "SZR rounds the minimum down and the maximum up to a 1 MiB boundary, so a peer is never asked for a narrower range than the searcher meant",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza QuerySearch.cpp:397-420 — `m_nMinSize & 0xfffffffffff00000` and `m_nMaxSize | 0x00000000000fffff`"))
        .with(Evidence::probe("tests/q2.rs::a_size_restriction_is_eight_bytes_and_rounds_outward_to_one_megabyte")),

        Claim::new(
            "g2.khl_two_address_forms",
            "a KHL hub carries its address either as an explicit NA child or as the last six bytes of a NH body (ten for a CH, the extra four a timestamp)",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:749 CreateKHLPacket writes WriteLongLE(addr), WriteShortBE(port), and WriteLongBE(seen) only for a cached hub"))
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:847 ParseKHLPacket accepts both, computing `nLength = nNext - position` and reading six or ten trailing bytes"))
        .with(Evidence::probe("tests/khl.rs::both_hub_forms_decode_with_the_address_taken_from_the_end_of_the_body and ::a_hub_at_zero_zero_zero_zero_is_dropped"))
        .with(Evidence::probe("tests/khl.rs, 15 mutants, 15 caught 0 survived (scratch/khl_mutate.py)"))
        .with(Evidence::probe("scratch/khl_writer.py, an independent transcription, produces 68 bytes identical to the crate's")),

        Claim::new(
            "g2.khl_vendor_is_fixed_four_bytes",
            "a V child is four characters wide; Shareaza's own writer declares four and writes five because WriteString appends a NUL, so a reader must not trust the child length",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:774 WritePacket( G2_PACKET_VENDOR, 4 ) followed by WriteString, whose default bNull is TRUE, and the enclosing 16+6 length which accounts for the extra byte"))
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:889 strVendor = pPacket->ReadString( 4 )"))
        .with(Evidence::probe("tests/khl.rs::a_vendor_child_whose_declared_length_is_one_byte_short_still_yields_the_right_address"))
        .with(Evidence::probe("NOT MEASURED: no KHL packet has been captured on a wire, so whether other implementations send four or five bytes is unverified")),

        Claim::new(
            "g2.haw_walker_layout",
            "a HAW carries an NA address child, an HS leaf count, a V vendor, then eighteen payload bytes: ttl, hops and the origin GUID",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:1006 SendHAW — WritePacket(NA,6), WritePacket(HS,2), WritePacket(V,4), then WriteByte(100), WriteByte(0), Write(guid)"))
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:1085 `if ( pPacket->GetRemaining() < 2 + 16 ) return TRUE;`"))
        .with(Evidence::probe("tests/haw.rs, 15 tests, 14 mutants 14 caught 0 survived (scratch/haw_mutate.py)"))
        .with(Evidence::probe("scratch/haw_writer.py, an independent transcription, produces 47 bytes identical to the crate's"))
        .with(Evidence::probe("NOT MEASURED: no advertisement has been captured on a wire")),

        Claim::new(
            "g2.haw_relay_bounds",
            "an advertisement is relayed only while ttl > 0 and hops < 255, with the ttl decremented and the hop count incremented in place",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:1105 `if ( nTTL > 0 && nHops < 255 ) { pPtr[0] = nTTL - 1; pPtr[1] = nHops + 1; }` — the two counters are rewritten in the received buffer"))
        .with(Evidence::probe("tests/haw.rs::relaying_decrements_the_ttl_and_increments_the_hops, ::an_advertisement_that_has_run_out_of_ttl_is_not_relayed and ::an_advertisement_at_the_hop_limit_is_not_relayed")),

        Claim::new(
            "g2.haw_vendor_nul_is_the_terminator",
            "SendHAW writes no explicit child-stream terminator; the NUL that WriteString appends after the vendor code is the only one, so the vendor must be present",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:1028-1038 — WritePacket(V,4) then WriteString then WriteByte(100) with no intervening zero"))
        .with(Evidence::probe("tests/haw.rs::the_single_zero_before_the_ttl_is_the_child_stream_terminator"))
        .with(Evidence::probe("NOT MEASURED: whether other peers rely on that NUL rather than writing their own terminator is unverified")),

        Claim::new(
            "g2.crawl_request_markers",
            "a CRAWLR asks for what it wants by including an empty child per thing: /RLEAF, /RNAME, /RGPS, /REXT",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza CrawlSession.cpp:94 SendCrawl — WritePacket(CRAWL_RLEAF,0), (CRAWL_RNAME,0), (CRAWL_RGPS,0) and no terminator"))
        .with(Evidence::probe("Shareaza G2Packet.cpp:1120 `bWantLeaves = TRUE` set on the child type alone, whatever its length"))
        .with(Evidence::probe("tests/crawl.rs, 11 tests, 15 mutants 15 caught 0 survived (scratch/crawl_mutate.py)"))
        .with(Evidence::probe("scratch/crawl_writer.py produces 28 bytes identical to the crate's CRAWLR")),

        Claim::new(
            "g2.crawl_answer_shape",
            "a CRAWLA is the answerer as /SELF, then one /NH per hub neighbour and one /NL per leaf, each holding /NA, optional /HS, /NAME and /GPS",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Packet.cpp:1102 OnCrawlRequest — SELF declared as `16 + extras`, then G2_PACKET_NEIGHBOUR_HUB at `16 + nExtraLen` and G2_PACKET_NEIGHBOUR_LEAF at `10 + nExtraLen`"))
        .with(Evidence::probe("Shareaza CrawlSession.cpp:259 OnNode — NA at least 6 bytes, HS at least 2, GPS at least 4, and `if ( pHost.sin_family != PF_INET ) return;` drops an addressless node"))
        .with(Evidence::probe("the crate's content-derived /SELF length for NA+HS+NAME('me')+HUB is 29, which is exactly Shareaza's hand-computed 16 + (2 + 6) + 5"))
        .with(Evidence::probe("scratch/crawl_writer.py produces the same 35-byte /SELF child, whose declared body is 29"))
        .with(Evidence::probe("NOT MEASURED: no crawl exchange has been captured on a wire")),

        Claim::new(
            "g2.gps_packing",
            "a packed GPS position is latitude in the high half and longitude in the low half, each scaled over its range by 65535",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza CrawlSession.cpp:285 `nLatitude = (float)HIWORD( nGPS ) / 65535.0f * 180.0f - 90.0f;` and `nLongitude = (float)LOWORD( nGPS ) / 65535.0f * 360.0f - 180.0f;`"))
        .with(Evidence::probe("tests/crawl.rs::a_packed_gps_position_decodes_to_degrees asserts the pole is exactly 90 and the western edge exactly -180, which a /65536 scaling cannot produce"))
        .with(Evidence::probe("NOT MEASURED: Shareaza's own packer, GetPackedGPS, was not read; the crate's from_degrees is the inverse of the decode, not a copy of the encode")),

        Claim::new(
            "g2.length_field_is_never_zero_bytes",
            "every packet carries a length field, one byte minimum even for length zero, so a bare PO is four bytes: 48 00 50 4f",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Packet.cpp:168 WritePacket — `BYTE nLenLen = 1;` then `if ( nLength > 0xFF ) { nLenLen++; ... }`, so zero length never removes the field"))
        .with(Evidence::probe("tests/pong.rs::a_bare_pong_is_four_bytes_because_the_length_field_is_always_present and tests/against_shareaza.rs::shareazas_write_packet_length_chooses_one_two_or_three_bytes"))
        .with(Evidence::probe("this crate wrote Len_Len 0 for an empty body until 2026-12-08, making every empty packet one byte short; four of its own tests asserted the defect, one of them with a comment that described the divergence and then blessed it"))
        .with(Evidence::probe("Len_Len 0 remains READ: tests/against_shareaza.rs::a_shorter_zero_length_packet_from_another_peer_parses")),

        Claim::new(
            "g2.ping_pong",
            "a PI may carry /UDP (six bytes: address then port) and /RELAY; a direct ping is answered with a bare PO and a relayed one with a PO holding /RELAY",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:428 OnPing — `/UDP` read only when `nLength >= 6`, `bRelay` set by a `/RELAY` child, and a direct TCP ping answered with `CG2Packet::New( G2_PACKET_PONG )`"))
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:506 `pPong->WritePacket( G2_PACKET_RELAY, 0 )` for the relayed case"))
        .with(Evidence::probe("Shareaza G2Neighbour.cpp:566 OnPong reads only `/RELAY` and calls Datagrams.SetStable() when the pong is not from a connected peer"))
        .with(Evidence::probe("tests/pong.rs, 7 tests"))
        .with(Evidence::probe("NOT MEASURED: no ping exchange has been captured on a wire")),

        Claim::new(
            "g2.discovery_request_and_its_answer",
            "a DIS is a bare five-byte datagram, and the answer is a KHL holding the responder as /CH and the asker's address as /YOURIP",
            Tier::Derived,
        )
        .with(Evidence::probe("Shareaza DiscoveryServices.cpp:985 `Datagrams.Send( &addr, CG2Packet::New( G2_PACKET_DISCOVERY ), TRUE, 0, FALSE )` — no body"))
        .with(Evidence::probe("Shareaza G2Packet.cpp:1280 OnDiscovery — builds CreateKHLPacket(), appends a /CH declaring 18 bytes, then /YOURIP with `WriteLongLE( pHost->sin_addr )`"))
        .with(Evidence::probe("scratch/discovery_writer.py, a transcription of that block, produces the same 22-byte /CH (body exactly 18) and the same 12-byte /YOURIP"))
        .with(Evidence::probe("tests/discovery.rs, 4 tests; 6 mutants 6 caught 0 survived (scratch/discovery_mutate.py)"))
        .with(Evidence::probe("NOT IMPLEMENTED, and not guessed: DISCA, DISCH, DISCL and DISCR are declared in G2Packet.h:87-90 and constructed nowhere in the trunk — `grep -rn G2_PACKET_DISCOVERY_ANS` over Shareaza's sources finds the declaration and no use"))
        .with(Evidence::probe("NOT MEASURED: no discovery datagram has been captured on a wire")),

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
        "g2.udp_and_http_transports",
        "g2.deflate_channel",
        "g2.live",
    ] {
        assert!(unverified.contains(&must), "{must} must be declared Unverified");
    }
}
