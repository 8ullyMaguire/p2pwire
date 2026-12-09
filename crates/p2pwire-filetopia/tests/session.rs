//! A session: one RC4 stream per direction, carried across packets, with the type deciding
//! whether the body is deflated.
//!
//! The client initialises its `Cipher` once and then calls `update` per packet, so a session
//! must hold the stream, not the key. This is the layer where "one key, one packet" stops being
//! true, and the tests below are written so a per-packet implementation cannot pass them.

use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::rc4::Rc4;
use p2pwire_filetopia::session::Session;

const K: &[u8] = b"0123456789abcdef";

#[test]
fn a_multi_packet_round_trip_carries_every_body() {
    let mut writer = Session::new(K).expect("session");
    let mut reader = Session::new(K).expect("session");
    let packets = [
        (HeaderType::ReqSmall, b"first, raw".to_vec()),
        (HeaderType::Group, b"second, deflated".to_vec()),
        (HeaderType::ReqSmall, Vec::new()),
        (HeaderType::Text, vec![b'x'; 400]),
    ];
    let wire: Vec<Vec<u8>> = packets
        .iter()
        .map(|(k, b)| writer.write(*k, b).expect("write"))
        .collect();
    let mut offset = 0usize;
    for ((kind, body), w) in packets.iter().zip(&wire) {
        let (msg, used) = reader.read(&w[..]).expect("read").expect("complete");
        assert_eq!(used, w.len());
        assert_eq!(msg.kind, *kind);
        assert_eq!(&msg.body, body);
        offset += used;
    }
    assert_eq!(offset, wire.iter().map(|w| w.len()).sum::<usize>());
}

#[test]
fn the_second_packet_does_not_restart_the_keystream() {
    // A per-packet implementation gives the same ciphertext for the same plaintext every time.
    let mut a = Session::new(K).expect("a");
    let mut b = Session::new(K).expect("b");
    let first = a.write(HeaderType::ReqSmall, b"same").expect("1");
    let second = a.write(HeaderType::ReqSmall, b"same").expect("2");
    let fresh_first = b.write(HeaderType::ReqSmall, b"same").expect("3");
    assert_eq!(first, fresh_first, "the first packet starts at the same place");
    assert_ne!(first, second, "the second packet must not repeat the first");
}

#[test]
fn a_short_buffer_consumes_no_keystream() {
    // The reader frames before it decrypts, so an incomplete packet must leave the stream
    // where it was — otherwise the next complete packet decrypts to noise.
    let mut writer = Session::new(K).expect("w");
    let mut reader = Session::new(K).expect("r");
    let w = writer.write(HeaderType::ReqSmall, b"a body long enough to cut").expect("w");
    for have in 0..w.len() {
        assert!(reader.read(&w[..have]).expect("short").is_none(), "{have}");
    }
    let (msg, _) = reader.read(&w).expect("read").expect("complete");
    assert_eq!(msg.body, b"a body long enough to cut");
}

#[test]
fn the_type_decides_whether_the_body_is_deflated() {
    let mut s = Session::new(K).expect("s");
    let body = vec![b'z'; 1000];
    let raw = s.write(HeaderType::ReqSmall, &body).expect("raw");
    let comp = s.write(HeaderType::Group, &body).expect("comp");
    assert!(raw.len() > body.len(), "ReqSmall carries the body uncompressed");
    assert!(comp.len() < body.len() / 4, "Group deflates a repetitive body");
}

#[test]
fn two_directions_can_use_different_keys() {
    // A's send key is B's receive key and vice versa — one stream per direction.
    let mut a = Session::new_with(b"aaaaaaaaaa", b"bbbbbbbbbb").expect("a");
    let mut b = Session::new_with(b"bbbbbbbbbb", b"aaaaaaaaaa").expect("b");
    let from_b = b.write(HeaderType::ReqSmall, b"hello").expect("b writes");
    let (msg, _) = a.read(&from_b).expect("a reads").expect("complete");
    assert_eq!(msg.body, b"hello");
    // The reverse direction works with the mirrored keys and must not be the same bytes.
    let from_a = a.write(HeaderType::ReqSmall, b"hello").expect("a writes");
    let (msg2, _) = b.read(&from_a).expect("b reads").expect("complete");
    assert_eq!(msg2.body, b"hello");
    assert_ne!(from_a, from_b, "opposite directions use opposite streams");
}

#[test]
fn a_key_under_five_bytes_is_refused_at_the_session_too() {
    assert!(Session::new(b"1234").is_err());
    assert!(Session::new(b"12345").is_ok());
}

#[test]
fn the_first_key_is_the_send_stream_and_the_second_the_receive_one() {
    // Swapping the two is invisible to a symmetric peer, so pin the argument order against a
    // separately constructed stream rather than against another Session.
    let mut s = Session::new_with(b"rrrrrrrrrr", b"ssssssssss").expect("s");
    let w = s.write(HeaderType::ReqSmall, b"payload").expect("write");
    let mut send = Rc4::new(b"rrrrrrrrrr").expect("send");
    assert_eq!(&w[4..], &send.apply(b"payload")[..], "body must be the send stream");

}
