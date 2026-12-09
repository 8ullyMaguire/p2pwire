//! The connect-time exchange: a bare nickname, and nothing else.
//!
//! `P2PConnection.connectionOpened` writes `getNick() + ConnSufix` as UTF-8 straight to the
//! socket — no `Header`, no cipher, no length. `ConnSufix` is initialised to the empty string, so
//! the greeting is the nickname alone.
//!
//! `P2PListener$Peer.packetReceived` recognises it by state, not by content: if `peerID == null`
//! it does `new String(data, UTF-8).trim()` and hands that to `setPeerId`, returning without
//! touching the packet layer. Every later chunk goes through `ConnectionManager.isStringData`
//! and then the framed reader.

use p2pwire_filetopia::handshake::{greeting, parse_greeting, HandshakeError};
use p2pwire_filetopia::header::HeaderType;
use p2pwire_filetopia::session::Session;

#[test]
fn the_greeting_is_the_nickname_and_nothing_else() {
    assert_eq!(greeting("alice").expect("greeting"), b"alice");
    // No header, no four-byte prefix, no trailing length byte.
    assert_eq!(greeting("alice").expect("g").len(), 5);
}

#[test]
fn the_receiver_trims_so_whitespace_never_reaches_the_peer_id() {
    // `new String(data, UTF-8).trim()`, so a padded greeting names the same peer.
    assert_eq!(parse_greeting(b"  bob  ").expect("parse"), "bob");
    assert_eq!(parse_greeting(b"\tcarol\r\n").expect("parse"), "carol");
    // And the P2PPacketReader's own reader must not be what parses it.
    assert_eq!(greeting("dave").expect("g"), b"dave");
}

#[test]
fn a_nickname_is_utf8_so_a_multibyte_one_survives_the_round_trip() {
    for nick in ["alice", "ünicode", "日本語", "a b c"] {
        let wire = greeting(nick).expect("greeting");
        assert_eq!(parse_greeting(&wire).expect("parse"), nick, "{nick}");
    }
}

#[test]
fn an_empty_or_whitespace_only_greeting_is_refused_both_ways() {
    // After `trim()` it would call `setPeerId("")`, and an empty peer id is not an identity.
    for bad in ["", " ", "   ", "\t\n"] {
        assert!(matches!(greeting(bad), Err(HandshakeError::Empty)), "{bad:?}");
    }
    for bad in [&b""[..], &b"   "[..], &b"\r\n\t "[..]] {
        assert!(matches!(parse_greeting(bad), Err(HandshakeError::Empty)), "{bad:?}");
    }
}

#[test]
fn a_greeting_that_is_not_utf8_is_refused_rather_than_lossily_decoded() {
    assert!(matches!(parse_greeting(&[0xff, 0xfe, 0x41]), Err(HandshakeError::NotUtf8)));
}

#[test]
fn the_greeting_is_not_a_framed_packet() {
    // A session writing into the same stream must be distinguishable from the greeting: the
    // greeting does not carry a header, so the framing layer either refuses it or would read a
    // length that cannot match. Sixteen characters is a header-sized input and still is not one.
    let mut s = Session::new(b"0123456789abcdef").expect("s");
    let wire = greeting("a-nickname-16chr").expect("greeting");
    assert_eq!(wire.len(), 16);
    match s.read(&wire) {
        Ok(None) => {}
        Err(_) => {}
        Ok(Some((msg, _))) => panic!("a greeting parsed as a packet: {:?}", msg.kind),
    }
    // And a real packet never looks like a greeting: it starts with the protocol revision 4.
    let pkt = s.write(HeaderType::ReqSmall, b"x").expect("write");
    assert_eq!(pkt[0], 4);
    assert_eq!(wire[0], b'a');
}

#[test]
fn the_greeting_bytes_match_what_the_client_would_send() {
    // `nick + ConnSufix` with `ConnSufix == ""`, encoded UTF-8 — the exact expression in
    // `P2PConnection.connectionOpened`. Vectors from `java NickVec`.
    let fixture = include_str!("fixtures/nick_bytes.tsv");
    let mut n = 0;
    for line in fixture.lines() {
        if line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let got: String = greeting(f[0]).expect("greeting").iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(got, f[1], "{}", f[0]);
        n += 1;
    }
    assert_eq!(n, 3);
}
