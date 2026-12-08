//! Overnet's wire format against MLDonkey's `donkeyProtoOvernet.ml`.
//!
//! The reference is `src/networks/donkey/donkeyProtoOvernet.ml` in
//! `ygrek/mldonkey`. The three lines that fix the framing:
//!
//! ```text
//! let udp_send sock ip port ping msg =
//!   buf_int8 udp_buf 227;
//!   write udp_buf msg;
//! ```
//! ```text
//! if len < 2 || int_of_char pbuf.[0] <> 227 then  (* unknown packet *)
//! else let t = parse ip port (int_of_char pbuf.[1]) (String.sub pbuf 2 (len-2))
//! ```
//!
//! So a datagram is `<0xE3><opcode><body>`, the body starts at offset 0 *within
//! itself*, and every integer below comes from `utils/net/littleEndian.ml`.

use p2pwire_overnet::{
    decode_body, decode_datagram, encode_body, encode_datagram, envelope, frame, opcode_of, Message,
    OvernetError, Peer, ENVELOPE_MAGIC, PEER_LEN,
};

fn enc(m: &Message) -> Vec<u8> {
    encode_body(m).expect("this message is encodable")
}

fn peer(kind: u8) -> Peer {
    Peer { md4: [0x11; 16], ip: [10, 0, 0, 7], port: 40000, kind }
}

// ---------------------------------------------------------------------------
// The envelope
// ---------------------------------------------------------------------------

#[test]
fn the_envelope_is_magic_227_then_the_opcode() {
    // connect carries a 23-byte body, so the datagram is 1 + 1 + 23.
    let d = encode_datagram(&Message::Connect(peer(3)));
    assert_eq!(d.len(), 25);
    assert_eq!(d[0], 0xE3);
    assert_eq!(d[1], 10);
    let (opcode, body) = envelope(&d).unwrap();
    assert_eq!(opcode, 10);
    assert_eq!(body.len(), PEER_LEN);
}

#[test]
fn a_datagram_shorter_than_two_bytes_is_refused() {
    // MLDonkey tests `len < 2` before it looks at pbuf.[1].
    for short in [&[][..], &[0xE3][..]] {
        assert_eq!(
            envelope(short),
            Err(OvernetError::Truncated { need: 2, got: short.len() })
        );
    }
    // 0xE3 alone is two bytes short of a message, not a zero-length body.
    assert_eq!(decode_datagram(&[0xE3, 13]), Ok(Message::Publicized));
}

#[test]
fn a_datagram_whose_first_byte_is_not_227_is_refused() {
    // The same byte 227 opens MLDonkey's ed2k TCP file-transfer request
    // (`donkeyMftp.read_request` asserts c = 227 then a u32 LE length), so the
    // magic is transport-scoped: on UDP it means Overnet, on TCP it does not.
    assert_eq!(
        envelope(&[0xE4, 10]),
        Err(OvernetError::BadMagic { got: 0xE4 })
    );
    assert_eq!(envelope(b"K\x00"), Err(OvernetError::BadMagic { got: b'K' }));
}

#[test]
fn framing_prepends_the_magic_to_an_already_encoded_message() {
    let body = enc(&Message::Published([0xAB; 16]));
    assert_eq!(body, [0xAB; 16]);
    let datagram = frame(&[20u8][..].iter().copied().chain(body).collect::<Vec<_>>());
    assert_eq!(datagram[0], ENVELOPE_MAGIC);
    assert_eq!(decode_datagram(&datagram), Ok(Message::Published([0xAB; 16])));
}

// ---------------------------------------------------------------------------
// The peer record
// ---------------------------------------------------------------------------

#[test]
fn a_peer_is_23_bytes_and_the_kind_byte_is_last() {
    // `buf_peer` writes md4, ip, int16 port, int8 kind. `get_peer` reads only
    // the first 22 and hardcodes kind = 3 — the read is commented out — so the
    // decoder must still consume 23 and the encoder must still write the kind.
    let mut out = Vec::new();
    peer(9).write(&mut out);
    assert_eq!(out.len(), PEER_LEN);
    assert_eq!(&out[0..16], &[0x11; 16]);
    assert_eq!(&out[16..20], &[10, 0, 0, 7]);
    assert_eq!(out[22], 9);
    assert_eq!(Peer::read(&out, 0).unwrap().kind, 9);
}

#[test]
fn the_port_is_unsigned_little_endian_so_40000_is_not_negative() {
    // `get_int16` is `c1 lor (c2 lsl 8)`: unsigned despite the name.
    assert_eq!(40000u16.to_le_bytes(), [0x40, 0x9C]);
    let mut out = Vec::new();
    peer(3).write(&mut out);
    assert_eq!(&out[20..22], &[0x40, 0x9C]);
    assert_eq!(Peer::read(&out, 0).unwrap().port, 40000);
}

#[test]
fn a_truncated_peer_is_refused() {
    let mut out = Vec::new();
    peer(3).write(&mut out);
    for cut in 0..PEER_LEN {
        assert_eq!(
            decode_body(10, &out[..cut]),
            Err(OvernetError::Truncated { need: PEER_LEN, got: cut })
        );
    }
}

// ---------------------------------------------------------------------------
// The count-width asymmetry
// ---------------------------------------------------------------------------

#[test]
fn connect_reply_counts_its_peers_with_a_little_endian_u16() {
    let two = vec![peer(3), peer(4)];
    let body = enc(&Message::ConnectReply(two.clone()));
    // 2-byte count + 2 * 23
    assert_eq!(body.len(), 2 + 2 * PEER_LEN);
    assert_eq!(&body[0..2], &[2, 0], "count is u16 LE, so 2 is 02 00");
    assert_eq!(decode_body(11, &body), Ok(Message::ConnectReply(two)));

    // 300 peers fits a u16 and must survive the round trip.
    let many: Vec<Peer> = (0..300).map(|i| peer((i % 256) as u8)).collect();
    let body = enc(&Message::ConnectReply(many.clone()));
    assert_eq!(&body[0..2], &[0x2C, 0x01], "300 is 2C 01 little-endian");
    assert_eq!(decode_body(11, &body), Ok(Message::ConnectReply(many)));
}

#[test]
fn search_reply_counts_its_peers_with_a_single_byte() {
    // opcode 15 uses `buf_list8`, not `buf_list16`. Same elements, one byte of
    // count — the asymmetry is in the reference, not an accident here.
    let two = vec![peer(3), peer(4)];
    let body = enc(&Message::SearchReply { md4: [0x22; 16], peers: two.clone() });
    assert_eq!(body.len(), 16 + 1 + 2 * PEER_LEN);
    assert_eq!(body[16], 2);
    assert_eq!(decode_body(15, &body), Ok(Message::SearchReply { md4: [0x22; 16], peers: two }));
}

#[test]
fn a_search_reply_of_256_peers_cannot_be_encoded_and_is_not_silently_wrapped() {
    let many: Vec<Peer> = (0..256).map(|i| peer(i as u8)).collect();
    assert_eq!(
        encode_body(&Message::SearchReply { md4: [0; 16], peers: many }),
        Err(OvernetError::PeerCountOverflow { max: 255, got: 256 }),
        "a u8 count cannot express 256; an empty frame would be the silent wrap"
    );
}

#[test]
fn a_connect_reply_whose_count_overruns_the_body_is_refused() {
    // Declare 3 peers, supply 2.
    let mut body = vec![3, 0];
    body.extend_from_slice(&enc(&Message::ConnectReply(vec![peer(3), peer(4)]))[2..]);
    assert_eq!(
        decode_body(11, &body),
        Err(OvernetError::Truncated { need: 2 + 3 * PEER_LEN, got: body.len() })
    );
}

// ---------------------------------------------------------------------------
// The fixed bodies
// ---------------------------------------------------------------------------

#[test]
fn search_is_a_kind_byte_then_the_md4() {
    let body = enc(&Message::Search { kind: 7, md4: [0x33; 16] });
    assert_eq!(body[0], 7);
    assert_eq!(&body[1..], &[0x33; 16]);
    assert_eq!(decode_body(14, &body), Ok(Message::Search { kind: 7, md4: [0x33; 16] }));
}

#[test]
fn get_search_results_is_md4_kind_min_max_with_little_endian_limits() {
    let m = Message::GetSearchResults { md4: [0x44; 16], kind: 0, min: 1, max: 300 };
    let body = encode_body(&m).unwrap();
    assert_eq!(body.len(), 21);
    assert_eq!(&body[17..19], &[0x01, 0x00]);
    assert_eq!(&body[19..21], &[0x2C, 0x01]);
    assert_eq!(decode_body(16, &body), Ok(m));
}

#[test]
fn firewall_connection_is_the_md4_then_a_little_endian_port() {
    let m = Message::FirewallConnection { md4: [0x55; 16], port: 4662 };
    let body = encode_body(&m).unwrap();
    assert_eq!(body.len(), 18);
    assert_eq!(&body[16..18], &4662u16.to_le_bytes());
    assert_eq!(decode_body(24, &body), Ok(m));
}

#[test]
fn getmyip_is_a_port_and_getmyipresult_is_four_bytes_of_ip() {
    let b = enc(&Message::GetMyIp { port: 65535 });
    assert_eq!(b, vec![0xFF, 0xFF]);
    assert_eq!(decode_body(27, &b), Ok(Message::GetMyIp { port: 65535 }));

    let b = enc(&Message::GetMyIpResult { ip: [192, 168, 1, 20] });
    assert_eq!(b, vec![192, 168, 1, 20]);
    assert_eq!(decode_body(28, &b), Ok(Message::GetMyIpResult { ip: [192, 168, 1, 20] }));
}

#[test]
fn publicized_and_getmyipdone_carry_no_body_at_all() {
    for (opcode, msg) in [(13u8, Message::Publicized), (29, Message::GetMyIpDone)] {
        assert_eq!(enc(&msg), Vec::<u8>::new());
        assert_eq!(decode_body(opcode, &[]), Ok(msg));
        // A body on a bodyless message is a different message, not a superset.
        assert_eq!(
            decode_body(opcode, &[0]),
            Err(OvernetError::TrailingBytes { extra: 1 })
        );
    }
}

#[test]
fn a_bodyless_opcode_reached_through_the_datagram_still_has_its_magic() {
    let d = encode_datagram(&Message::GetMyIpDone);
    assert_eq!(d, vec![0xE3, 29]);
    assert_eq!(decode_datagram(&d), Ok(Message::GetMyIpDone));
}

#[test]
fn trailing_bytes_after_a_fixed_body_are_refused() {
    // MLDonkey reads fixed offsets and ignores whatever follows. We refuse:
    // extra bytes after a modelled body mean a version we do not know, and
    // dropping them would present a packet we only half understood.
    let mut body = enc(&Message::NoResult([0x66; 16]));
    assert_eq!(decode_body(18, &body), Ok(Message::NoResult([0x66; 16])));
    body.push(0x00);
    assert_eq!(
        decode_body(18, &body),
        Err(OvernetError::TrailingBytes { extra: 1 })
    );
}

#[test]
fn an_unknown_opcode_is_refused_rather_than_guessed() {
    for opcode in [0u8, 1, 34, 99, 255] {
        assert_eq!(
            decode_body(opcode, &[0; 32]),
            Err(OvernetError::UnknownOpcode(opcode))
        );
    }
}

#[test]
fn tag_bearing_bodies_are_preserved_rather_than_half_parsed() {
    // Opcodes 17 and 19 put an emule tag list after the md4s and hand it to
    // `buf_tags` in `donkeyMftp.ml`. No tag codec exists in this workspace yet.
    for opcode in [17u8, 19] {
        let body: Vec<u8> = [0x77u8; 16].iter().copied().chain([0xAA, 0xBB]).collect();
        let decoded = decode_body(opcode, &body).unwrap();
        assert_eq!(decoded, Message::TagBodiesUnsupported { opcode, body: body.clone() });
        // and the untouched bytes survive a re-encode
        assert_eq!(encode_datagram(&decoded)[2..], body[..]);
    }
}

// ---------------------------------------------------------------------------
// Every modelled message, through the wire
// ---------------------------------------------------------------------------

#[test]
fn every_message_round_trips_through_its_datagram() {
    let all = vec![
        Message::Connect(peer(3)),
        Message::ConnectReply(vec![]),
        Message::ConnectReply(vec![peer(3), peer(200)]),
        Message::Publicize(peer(0)),
        Message::Publicized,
        Message::Search { kind: 0, md4: [1; 16] },
        Message::Search { kind: 255, md4: [2; 16] },
        Message::SearchReply { md4: [3; 16], peers: vec![] },
        Message::SearchReply { md4: [4; 16], peers: vec![peer(5), peer(6), peer(7)] },
        Message::GetSearchResults { md4: [8; 16], kind: 0, min: 0, max: 65535 },
        Message::NoResult([9; 16]),
        Message::Published([10; 16]),
        Message::Unknown21(peer(1)),
        Message::FirewallConnection { md4: [11; 16], port: 1 },
        Message::FirewallConnectionAck([12; 16]),
        Message::FirewallConnectionNack([13; 16]),
        Message::GetMyIp { port: 0 },
        Message::GetMyIpResult { ip: [255, 255, 255, 255] },
        Message::GetMyIpDone,
        Message::PeerNotFound(peer(2)),
    ];
    for m in all {
        let d = encode_datagram(&m);
        assert_eq!(d[0], ENVELOPE_MAGIC);
        assert_eq!(d[1], opcode_of(&m), "opcode byte for {m:?}");
        assert_eq!(decode_datagram(&d), Ok(m.clone()), "round trip of {m:?}");
        // and the body alone decodes the same way
        assert_eq!(decode_body(d[1], &d[2..]), Ok(m));
    }
}