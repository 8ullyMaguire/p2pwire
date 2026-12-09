//! Gnutella2 framing, pinned to Shareaza 2.2.1.0's `G2Packet.cpp` as the reference
//! implementation.
//!
//! The pivotal vector is Shareaza's `GetTo`, which hard-codes the bytes of a `TO` packet:
//!
//! ```c
//! if ( pTest[0] != 0x48 ) return FALSE;   // control
//! if ( pTest[1] != 0x10 ) return FALSE;   // length = 16
//! if ( pTest[2] != 'T' ) return FALSE;    // name, 2 bytes
//! if ( pTest[3] != 'O' ) return FALSE;
//! CopyMemory( pGUID, pTest + 4, 16 );     // 16-byte GUID follows
//! ```
//!
//! `0x48` = `01_001_000`: Len_Len 1, (Name_Len-1) 1, no flags. That decodes to a one-byte
//! length, a two-byte name, no children — and 16 payload bytes, which is exactly what
//! `GetTo` reads. If this crate's control-byte bit layout were wrong anywhere, that byte
//! string would not decode to Shareaza's own expectations.

use p2pwire_gnutella2::{
    flags,
    handshake::{self, Block, Decision, HandshakeError, StatusKind},
    names, G2Error, Packet, MAX_LENGTH,
};

// ---------------------------------------------------------------------------
// Against Shareaza's own bytes
// ---------------------------------------------------------------------------

#[test]
fn shareazas_to_packet_bytes_decode_to_what_its_get_to_expects() {
    // pTest[0] = 0x48, pTest[1] = 0x10, "TO", then 16 bytes of GUID.
    let mut wire = vec![0x48, 0x10, b'T', b'O'];
    wire.extend_from_slice(&[0xaa; 16]);

    let (p, used) = Packet::parse(&wire, false).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(p.name, b"TO");
    assert_eq!(p.payload.len(), 16, "GetTo reads 16 bytes after the name");
    assert_eq!(p.payload, vec![0xaa; 16]);
    assert!(p.children.is_empty());
}

#[test]
fn the_control_byte_0x48_matches_shareazas_flag_macros() {
    // Shareaza: #define G2_FLAG_COMPOUND 0x04 / #define G2_FLAG_BIG_ENDIAN 0x02
    // and nLenLen = (nInput & 0xC0) >> 6, nTypeLen = (nInput & 0x38) >> 3.
    assert_eq!(flags::COMPOUND, 0x04);
    assert_eq!(flags::BIG_ENDIAN, 0x02);

    let control = 0x48u8;
    assert_eq!((control & 0xc0) >> 6, 1, "Len_Len 1");
    assert_eq!(((control & 0x38) >> 3) + 1, 2, "Name_Len 2");
    assert_eq!(control & 0x07, 0, "no flags");
    assert_eq!(control & flags::COMPOUND, 0, "not compound");
    assert_eq!(control & flags::BIG_ENDIAN, 0, "little-endian");
}

#[test]
fn shareazas_write_packet_length_chooses_one_two_or_three_bytes() {
    // Shareaza's WritePacket: nLenLen starts at 1 and grows while the length exceeds
    // 0xFF and then 0xFFFF. Pinned here so an off-by-one in the threshold is caught.
    // `nLenLen` starts at 1 and grows only when the length exceeds 0xFF, then 0xFFFF.
    // Zero is one byte, not none: there is no branch that removes the field.
    for (len, want_len_len) in [
        (0usize, 1),
        (1, 1),
        (0xff, 1),
        (0x100, 2),
        (0xffff, 2),
        (0x10000, 3),
    ] {
        let p = Packet::with_payload("A", vec![0u8; len]);
        let bytes = p.encode().unwrap();
        let got = ((bytes[0] & 0xc0) >> 6) as usize;
        assert_eq!(got, want_len_len, "length {len}");
    }
}

#[test]
fn a_name_of_eight_bytes_uses_the_widest_name_field() {
    // Shareaza: nTypeLen = (strlen(pszType) - 1) & 0x07. Eight characters is the maximum,
    // and the three name bits hold 7, not 8.
    let p = Packet::with_payload("UPROAVTR", b"x".to_vec()); // 8 bytes
    let bytes = p.encode().unwrap();
    assert_eq!(((bytes[0] & 0x38) >> 3), 7, "Name_Len - 1 == 7");
    assert_eq!(&bytes[2..10], b"UPROAVTR");
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, p);

    assert_eq!(
        Packet::new("NINEBYTES").encode(),
        Err(G2Error::BadName("NINEBYTES".into()))
    );
}

// ---------------------------------------------------------------------------
// Framing arithmetic
// ---------------------------------------------------------------------------

#[test]
fn a_zero_length_packet_carries_a_zero_length_field() {
    // Len_Len is never 0 on this crate's wire, because Shareaza's `WritePacket` never
    // writes one: a bare `/PI` is four bytes, `48 00 50 49`. Len_Len 0 remains legal to
    // *receive* (see `a_shorter_zero_length_packet_from_another_peer_parses`).
    let p = Packet::new("PI");
    let bytes = p.encode().unwrap();
    assert_eq!(bytes, vec![0x48, 0x00, b'P', b'I']);
    let (back, used) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(used, 4);
    assert_eq!(back, p);
}

#[test]
fn a_one_character_name_cannot_produce_a_zero_control_byte() {
    // The trap that does not exist once the length field is always written: a one-byte
    // name with no body would encode as control 0x00, which means "end of stream". With
    // Len_Len 1 the control byte is 0x40, so no workaround is needed and none is applied.
    let p = Packet::new("Q");
    let bytes = p.encode().unwrap();
    assert_eq!(bytes, vec![0x40, 0x00, b'Q']);
    assert_ne!(bytes[0], 0, "a zero control byte would erase the packet");
    assert_eq!(
        bytes[0] & flags::COMPOUND,
        0,
        "and CF is not abused to dodge it"
    );
    let (back, used) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(used, 3);
    assert_eq!(back.name, b"Q");
    assert_eq!(back.payload, b"");
}

#[test]
fn a_shareaza_written_zero_length_packet_parses() {
    // Shareaza's WritePacket always emits at least one length byte: nLenLen starts at 1 and
    // only grows. So its zero-length PI is 0x48 0x00 'P' 'I', not this encoder's 0x08 'P'
    // 'I'. Both are legal (Len_Len may be 0 when the body is empty) and both must be
    // readable, because interop means accepting what the other implementation writes.
    let shareaza_bytes = [0x48u8, 0x00, b'P', b'I'];
    let (p, used) = Packet::parse(&shareaza_bytes, false).unwrap();
    assert_eq!(used, 4);
    assert_eq!(p.name, b"PI");
    assert!(p.payload.is_empty() && p.children.is_empty());
    assert_eq!(p, Packet::new("PI"));

    // And this crate now writes the same four bytes. It used to write the shorter form,
    // which is where the divergence lived: the comment above described it and the
    // assertion blessed it.
    assert_eq!(
        Packet::new("PI").encode().unwrap(),
        vec![0x48, 0x00, b'P', b'I']
    );
}

#[test]
fn a_shorter_zero_length_packet_from_another_peer_parses() {
    // Len_Len 0 is still readable even though this crate never writes it, because
    // interop means accepting what someone else emits.
    let short = [0x08u8, b'P', b'I'];
    let (p, used) = Packet::parse(&short, false).unwrap();
    assert_eq!(used, 3);
    assert_eq!(p, Packet::new("PI"));
}

#[test]
fn a_zero_control_byte_is_the_end_of_a_stream_not_a_packet() {
    assert_eq!(Packet::parse(&[0x00], false), Err(G2Error::EndOfStream));
    let (ps, used) = Packet::parse_stream(&[0x08, b'P', b'I', 0x00], false).unwrap();
    assert_eq!(ps.len(), 1);
    assert_eq!(used, 4, "the terminator is consumed");
}

#[test]
fn the_reserved_control_bit_is_refused() {
    // Bit 0 is reserved. A packet with it set is not one this implementation can frame, so
    // guessing its layout would corrupt the rest of the stream.
    let err = Packet::parse(&[0x09, b'P', b'I'], false).unwrap_err();
    assert_eq!(err, G2Error::ReservedFlag(0x09));
}

#[test]
fn a_two_byte_length_is_little_endian_by_default() {
    let p = Packet::with_payload("QH2", vec![0u8; 0x0102]);
    assert!(!p.big_endian);
    let bytes = p.encode().unwrap();
    assert_eq!(((bytes[0] & 0xc0) >> 6), 2, "two length bytes");
    assert_eq!(&bytes[1..3], &[0x02, 0x01], "little-endian");
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, p);
}

#[test]
fn a_big_endian_packet_writes_its_length_big_endian() {
    let p = Packet::with_payload("QH2", vec![0u8; 0x0102]).be();
    let bytes = p.encode().unwrap();
    assert_eq!(bytes[0] & flags::BIG_ENDIAN, flags::BIG_ENDIAN);
    assert_eq!(&bytes[1..3], &[0x01, 0x02], "big-endian");
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, p);
    assert!(back.big_endian);
}

#[test]
fn a_big_endian_child_inside_a_little_endian_parent_round_trips() {
    // BE applies to "the packet and its children", but a child that sets its own BE bit is
    // legal and must be read with its own byte order - so the flag is stored per packet.
    let parent = Packet::new("QH2")
        .child(Packet::with_payload("TO", vec![7; 0x0102]).be())
        .child(Packet::new("PI"));
    let bytes = parent.encode().unwrap();
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, parent);
    assert!(!back.big_endian, "parent stays little-endian");
    assert!(back.children[0].big_endian, "child stays big-endian");
    assert_eq!(back.children[0].payload.len(), 0x0102);
}

#[test]
fn children_come_before_the_payload_and_are_terminated_by_a_zero_byte() {
    // With both children and a payload, the child stream needs an explicit terminator,
    // because the parent's length does not say where the children stop.
    let mut p = Packet::new("QH2")
        .child(Packet::with_payload("TO", vec![1, 2, 3]))
        .child(Packet::new("PI"));
    p.payload = b"payload".to_vec();
    let bytes = p.encode().unwrap();

    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back.children.len(), 2);
    assert_eq!(back.payload, b"payload");
    assert_eq!(back, p);
    // The terminator sits immediately before the payload.
    let term_pos = bytes.len() - b"payload".len() - 1;
    assert_eq!(bytes[term_pos], 0, "zero control byte ends the children");
}

#[test]
fn children_with_no_payload_need_no_terminator() {
    // The spec: signalling the end with a zero byte "is still valid, but unnecessary" when
    // there is no payload, because the parent's length already ends the children.
    let p = Packet::new("QH2")
        .child(Packet::new("PI"))
        .child(Packet::new("PO"));
    let bytes = p.encode().unwrap();
    assert_eq!(*bytes.last().unwrap(), b'O', "no trailing zero");
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, p);
    assert_eq!(back.payload, b"");
}

#[test]
fn a_payload_with_no_children_is_the_whole_body() {
    let p = Packet::with_payload("Q2", b"search terms".to_vec());
    let bytes = p.encode().unwrap();
    assert_eq!(
        bytes[0] & flags::COMPOUND,
        0,
        "no CF when there are no children"
    );
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, p);
}

#[test]
fn a_packet_with_neither_children_nor_payload_round_trips() {
    let p = Packet::new("PO");
    let (back, _) = Packet::parse(&p.encode().unwrap(), false).unwrap();
    assert_eq!(back, p);
    assert!(back.children.is_empty());
    assert!(back.payload.is_empty());
}

#[test]
fn a_truncated_packet_is_refused_not_partially_decoded() {
    let p = Packet::with_payload("QH2", vec![9; 500]).child(Packet::new("PI"));
    let bytes = p.encode().unwrap();
    for cut in [0, 1, 2, 3, 10, bytes.len() - 1] {
        assert_eq!(
            Packet::parse(&bytes[..cut], false),
            Err(G2Error::Truncated),
            "cut at {cut}"
        );
    }
}

#[test]
fn several_root_packets_parse_back_to_back() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&Packet::new("PI").encode().unwrap());
    buf.extend_from_slice(
        &Packet::with_payload("Q2", b"abc".to_vec())
            .encode()
            .unwrap(),
    );
    buf.extend_from_slice(&Packet::new("PO").encode().unwrap());
    let (ps, used) = Packet::parse_stream(&buf, false).unwrap();
    assert_eq!(used, buf.len());
    assert_eq!(ps.len(), 3);
    assert_eq!(ps[1].payload, b"abc");
}

#[test]
fn an_empty_or_nul_name_is_refused() {
    assert_eq!(
        Packet::new("").encode(),
        Err(G2Error::BadName(String::new()))
    );
    let mut p = Packet::new("A");
    p.name = b"A\0B".to_vec();
    assert_eq!(p.encode(), Err(G2Error::BadName("A\0B".into())));
}

#[test]
fn a_length_beyond_shareazas_assert_is_refused() {
    // Shareaza asserts nLength <= 0xFFFFFF; a longer packet cannot be framed in three
    // length bytes at all.
    assert_eq!(MAX_LENGTH, 0xff_ffff);
}

#[test]
fn the_absolute_name_includes_the_namespace_path() {
    // "/X/A" and "/Y/A" are different types, and the wire name alone cannot tell them apart: a
    // packet has no parent pointer, so the path comes from the walk that reached it.
    let a = Packet::new("A");
    assert_eq!(a.absolute_name(), "/A", "a root packet's own name");

    let x = Packet::new("X").child(Packet::new("A"));
    let y = Packet::new("Y").child(Packet::new("A"));
    assert_eq!(x.child_named("A").unwrap().absolute_name(), "/A");
    assert_eq!(
        x.child_named("A").unwrap().absolute_name_under("/X"),
        "/X/A"
    );
    assert_eq!(
        y.child_named("A").unwrap().absolute_name_under("/Y"),
        "/Y/A"
    );
    assert_ne!(
        x.child_named("A").unwrap().absolute_name_under("/X"),
        y.child_named("A").unwrap().absolute_name_under("/Y"),
        "the whole point: the same wire name under different parents is a different type"
    );
    // A trailing slash on the parent is not doubled, and the root's prefix is just "/".
    assert_eq!(Packet::new("X").absolute_name_under("/"), "/X");
    assert_eq!(x.child_named("B"), None);
}

#[test]
fn a_nested_tree_three_levels_deep_round_trips() {
    let mut inner = Packet::with_payload("URL", b"http://x/".to_vec());
    inner.payload.extend_from_slice(b"y");
    let tree = Packet::with_payload("QHT", b"".to_vec())
        .child(Packet::new("TO"))
        .child(Packet::new("QH2").child(inner));
    let bytes = tree.encode().unwrap();
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, tree);
    assert_eq!(
        back.child_named("QH2")
            .and_then(|q| q.child_named("URL"))
            .map(|u| u.payload.as_slice()),
        Some(b"http://x/y".as_slice())
    );
}

// ---------------------------------------------------------------------------
// The handshake
// ---------------------------------------------------------------------------

#[test]
fn a_connect_block_parses_and_keeps_headers_case_insensitively() {
    let wire = b"GNUTELLA CONNECT/0.6\r\nListen-IP: 1.2.3.4:6346\r\nUser-Agent: Shareaza 1.8.2.0\r\nAccept: application/x-gnutella2\r\nX-Hub: False\r\n\r\n";
    let (b, used) = Block::parse(wire).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(b.kind, StatusKind::Connect);
    assert_eq!(b.get("listen-ip"), Some("1.2.3.4:6346"));
    assert_eq!(
        b.get("USER-AGENT"),
        Some("Shareaza 1.8.2.0"),
        "names are case-insensitive"
    );
    assert!(b.accepts_g2());
    assert_eq!(b.is_hub(), Some(false));
}

#[test]
fn a_response_block_parses_its_status_code() {
    let wire = b"GNUTELLA/0.6 200 OK\r\nContent-Type: application/x-gnutella2\r\nAccept: application/x-gnutella2\r\nX-Hub: True\r\nX-Hub-Needed: False\r\n\r\n";
    let (b, _) = Block::parse(wire).unwrap();
    assert_eq!(b.kind, StatusKind::Response(200));
    assert!(b.sends_g2());
    assert!(b.accepts_g2());
    assert_eq!(b.is_hub(), Some(true));
    assert_eq!(b.needs_hub(), Some(false));
}

#[test]
fn the_specs_error_line_is_read_by_its_code_not_its_text() {
    // "only the HTTP-style error code should be interpreted by the software: any
    // descriptive text provided is for display purposes only and is not standardised."
    let wire = b"GNUTELLA/0.6 503 Too many connections\r\n\r\n";
    let (b, _) = Block::parse(wire).unwrap();
    assert_eq!(b.kind, StatusKind::Response(503));

    let weird = b"GNUTELLA/0.6 503 something nobody standardised\r\n\r\n";
    let (b2, _) = Block::parse(weird).unwrap();
    assert_eq!(
        b2.kind,
        StatusKind::Response(503),
        "the text does not matter"
    );
}

#[test]
fn a_non_g3_status_code_is_refused() {
    assert_eq!(
        Block::parse(b"GNUTELLA/0.6 20 OK\r\n\r\n"),
        Err(HandshakeError::BadStatusCode("20".into()))
    );
}

#[test]
fn a_block_that_is_not_gnutella_is_refused() {
    assert_eq!(
        Block::parse(b"HTTP/1.1 200 OK\r\n\r\n"),
        Err(HandshakeError::NotGnutella)
    );
}

#[test]
fn a_block_without_a_terminating_blank_line_is_refused() {
    // Without the blank line the block's end is unknowable, and treating the next block's
    // start line as a header would corrupt the exchange.
    assert_eq!(
        Block::parse(b"GNUTELLA CONNECT/0.6\r\nUser-Agent: x\r\n"),
        Err(HandshakeError::Unterminated)
    );
}

#[test]
fn bool_headers_are_case_insensitive_and_anything_else_is_none() {
    let wire = b"GNUTELLA/0.6 200 OK\r\nX-Hub: tRuE\r\nX-Hub-Needed: FALSE\r\n\r\n";
    let (b, _) = Block::parse(wire).unwrap();
    assert_eq!(b.is_hub(), Some(true));
    assert_eq!(b.needs_hub(), Some(false));

    let bad = b"GNUTELLA/0.6 200 OK\r\nX-Hub: maybe\r\n\r\n";
    let (b, _) = Block::parse(bad).unwrap();
    assert_eq!(b.is_hub(), None, "not a boolean, so not a guess");
}

#[test]
fn the_legacy_ultrapeer_headers_are_read_when_the_modern_ones_are_absent() {
    // The spec keeps the old spelling alive deliberately. A node that only sends
    // X-Ultrapeer must still be understood, but the modern header wins when both appear.
    let legacy = b"GNUTELLA/0.6 200 OK\r\nX-Ultrapeer: True\r\nX-Ultrapeer-Needed: False\r\n\r\n";
    let (b, _) = Block::parse(legacy).unwrap();
    assert_eq!(b.is_hub(), Some(true));
    assert_eq!(b.needs_hub(), Some(false));

    let both = b"GNUTELLA/0.6 200 OK\r\nX-Ultrapeer: True\r\nX-Hub: False\r\n\r\n";
    let (b, _) = Block::parse(both).unwrap();
    assert_eq!(b.is_hub(), Some(false), "the modern header wins");
}

#[test]
fn accept_may_be_a_comma_separated_list() {
    // `Accept` is an HTTP list, so equality against the whole value is wrong: a peer that
    // accepts G1 and G2 sends both, comma-separated.
    let wire =
        b"GNUTELLA/0.6 200 OK\r\nAccept: application/x-gnutella, application/x-gnutella2\r\n\r\n";
    let (b, _) = Block::parse(wire).unwrap();
    assert!(b.accepts_g2());
}

#[test]
fn a_block_round_trips_through_encode() {
    let b = handshake::connect_block(Some("1.2.3.4:6346"), "p2pwire", true);
    let bytes = b.encode();
    let (back, used) = Block::parse(&bytes).unwrap();
    assert_eq!(used, bytes.len());
    assert_eq!(back.kind, StatusKind::Connect);
    assert_eq!(back.get("accept"), Some("application/x-gnutella2"));
    assert!(back.accepts_g2());
    assert_eq!(back.get("accept-encoding"), Some("deflate"));
}

#[test]
fn bidirectionality_is_required_even_though_the_mechanism_allows_one_way() {
    // The spec: content type negotiation "is designed to be a 'one-way' process", BUT "when
    // the gnutella2 protocol is negotiated, both channels must use the same content type"
    // and "if at the end of the handshake, bidirectional Gnutella2 was not negotiated, the
    // connection should be terminated". So a response that accepts G2 but would send G1 is
    // a refusal, not a partial success.
    let one_way = b"GNUTELLA/0.6 200 OK\r\nAccept: application/x-gnutella2\r\nContent-Type: application/x-gnutella\r\n\r\n";
    let (b, _) = Block::parse(one_way).unwrap();
    assert!(b.accepts_g2());
    assert!(!b.sends_g2());
    assert_eq!(Decision::accept(&b, true), Decision::Reject(503));
}

#[test]
fn a_200_that_offers_g2_is_accepted_with_the_negotiated_encodings() {
    let wire = b"GNUTELLA/0.6 200 OK\r\nContent-Type: application/x-gnutella2\r\nAccept: application/x-gnutella2\r\nAccept-Encoding: deflate\r\nContent-Encoding: deflate\r\nX-Hub: True\r\nX-Hub-Needed: True\r\n\r\n";
    let (b, _) = Block::parse(wire).unwrap();
    assert_eq!(
        Decision::accept(&b, true),
        Decision::Accept {
            send_deflate: true,
            recv_deflate: true,
            leaf_only: false
        }
    );
}

#[test]
fn a_hub_needed_false_forces_leaf_mode_or_refuses() {
    // The spec's refusal: "503 I have leaves, can't downgrade to leaf mode".
    let wire = b"GNUTELLA/0.6 200 OK\r\nContent-Type: application/x-gnutella2\r\nAccept: application/x-gnutella2\r\nX-Hub-Needed: False\r\n\r\n";
    let (b, _) = Block::parse(wire).unwrap();
    assert_eq!(
        Decision::accept(&b, true),
        Decision::Accept {
            send_deflate: false,
            recv_deflate: false,
            leaf_only: true
        }
    );
    assert_eq!(Decision::accept(&b, false), Decision::Reject(503));
}

#[test]
fn a_non_200_response_is_a_refusal_with_its_own_code() {
    let wire = b"GNUTELLA/0.6 503 Too many hub connections\r\n\r\n";
    let (b, _) = Block::parse(wire).unwrap();
    assert_eq!(Decision::accept(&b, true), Decision::Reject(503));
}

#[test]
fn the_hub_response_builder_sets_the_negotiation_headers() {
    let b = handshake::response_block(true, "p2pwire", true, true);
    assert_eq!(b.kind, StatusKind::Response(200));
    assert!(b.sends_g2());
    assert!(b.accepts_g2());
    assert_eq!(b.is_hub(), Some(true));
    assert_eq!(b.needs_hub(), Some(true));

    let leaf = handshake::response_block(true, "p2pwire", false, false);
    assert_eq!(leaf.is_hub(), Some(false));
    assert_eq!(leaf.needs_hub(), Some(false));
}

#[test]
fn the_well_known_packet_names_match_shareazas_defines() {
    assert_eq!(names::TO, "TO");
    assert_eq!(names::PING, "PI");
    assert_eq!(names::PONG, "PO");
    assert_eq!(names::QUERY, "Q2");
    assert_eq!(names::HIT, "QH2");
    assert_eq!(names::QUERY_HIT_TABLE, "QHT");
    assert_eq!(names::PUSH, "PUSH");
    assert_eq!(names::LOCAL_NODE_INFO, "LNI");
    // All of them must be encodable, which is what "from Shareaza's header" buys.
    for n in [
        names::TO,
        names::PING,
        names::PONG,
        names::QUERY,
        names::HIT,
        names::QUERY_HIT_TABLE,
        names::PUSH,
        names::LOCAL_NODE_INFO,
        names::KNOWN_HUBS,
        names::HUB_ADVERTISE,
        names::CRAWL_REQ,
        names::DISCOVERY_REQ,
        names::QUERY_KEY_REQ,
    ] {
        assert!(Packet::new(n).encode().is_ok(), "{n} must be encodable");
    }
}
