//! Every body this crate models must survive its own encoder and decoder.
//!
//! `donkeyMftp.ml` writes each case with its own field order; a body that round-trips against a
//! swapped field still round-trips against itself, so the table below fixes the bytes for the
//! cases where the order is the claim — a port, a range, a count.

use p2pwire_overnet::{decode_body, encode_body, opcode_of, Message, Peer, PEER_LEN};

fn peer(kind: u8) -> Peer {
    Peer {
        md4: [kind; 16],
        ip: [10, 0, 0, kind],
        port: 0x1234,
        kind,
    }
}

fn round_trip(m: Message) {
    let opcode = opcode_of(&m);
    let body = encode_body(&m).expect("encode");
    let back = decode_body(opcode, &body).expect("decode");
    assert_eq!(back, m, "opcode {opcode} did not round-trip");
}

#[test]
fn every_body_round_trips() {
    round_trip(Message::Connect(peer(1)));
    round_trip(Message::ConnectReply(vec![peer(1), peer(2)]));
    round_trip(Message::ConnectReply(vec![]));
    round_trip(Message::Publicize(peer(3)));
    round_trip(Message::Publicized);
    round_trip(Message::Search {
        kind: 7,
        md4: [9u8; 16],
    });
    round_trip(Message::SearchReply {
        md4: [4u8; 16],
        peers: vec![peer(5)],
    });
    round_trip(Message::GetSearchResults {
        md4: [6u8; 16],
        kind: 3,
        min: 0x1234,
        max: 0x5678,
    });
    round_trip(Message::NoResult([7u8; 16]));
    round_trip(Message::Published([8u8; 16]));
    round_trip(Message::Unknown21(peer(9)));
    round_trip(Message::FirewallConnection {
        md4: [1u8; 16],
        port: 0x1234,
    });
    round_trip(Message::FirewallConnectionAck([2u8; 16]));
    round_trip(Message::FirewallConnectionNack([3u8; 16]));
    round_trip(Message::GetMyIp { port: 0x1234 });
    round_trip(Message::GetMyIpResult { ip: [1, 2, 3, 4] });
    round_trip(Message::GetMyIpDone);
    round_trip(Message::PeerNotFound(peer(11)));
}

#[test]
fn the_ports_are_little_endian_on_the_wire() {
    assert_eq!(
        encode_body(&Message::GetMyIp { port: 0x1234 }).unwrap(),
        vec![0x34, 0x12],
        "GetMyIp is one int16, little endian"
    );
    assert_eq!(
        encode_body(&Message::FirewallConnection {
            md4: [0u8; 16],
            port: 0x1234
        })
        .unwrap()[16..],
        [0x34, 0x12]
    );
}

#[test]
fn the_range_is_min_then_max_as_two_little_endian_words() {
    let body = encode_body(&Message::GetSearchResults {
        md4: [0u8; 16],
        kind: 0,
        min: 0x0001,
        max: 0x0002,
    })
    .unwrap();
    assert_eq!(body.len(), 21);
    assert_eq!(
        &body[16..],
        &[0, 1, 0, 2, 0],
        "kind, then min LE, then max LE"
    );
}

#[test]
fn a_list_count_precedes_its_peers() {
    let body = encode_body(&Message::ConnectReply(vec![peer(1), peer(2)])).unwrap();
    assert_eq!(body.len(), 2 + 2 * PEER_LEN);
    assert_eq!(&body[..2], &[2, 0], "a list16 length, little endian");
    let body = encode_body(&Message::SearchReply {
        md4: [0u8; 16],
        peers: vec![peer(1)],
    })
    .unwrap();
    assert_eq!(body.len(), 17 + PEER_LEN);
    assert_eq!(body[16], 1, "a list8 count");
}
