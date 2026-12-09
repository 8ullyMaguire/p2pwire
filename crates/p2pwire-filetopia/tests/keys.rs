//! How a Filetopia connection derives its two RC4 keys — from the two IP address strings.
//!
//! `P2PListener$Peer.<init>` builds `ownIP + "..ft.."` and `peerIP + "..ft.."`, cuts each to
//! `substring(0, 8)`, and hands the first to `Cipher.init(ENCRYPT_MODE)` and the second to
//! `Cipher.init(DECRYPT_MODE)`. Both go through `getBytes(UTF-8)` into a `SecretKeySpec`.
//!
//! The consequence is worth stating plainly: **the "key" is the first eight characters of an IP
//! address**. For a peer whose address starts `192.168.` both directions get the same eight
//! bytes — `192.168.` — so the two streams are identical, and for a `10.x` peer the key is the
//! entire address.

use p2pwire_filetopia::keys::{stream_keys, KeyError};
use p2pwire_filetopia::session::Session;

#[test]
fn each_direction_is_the_first_eight_characters_of_an_address() {
    let (send, recv) = stream_keys("192.168.1.9", "203.0.113.42").expect("keys");
    assert_eq!(send, b"192.168.");
    assert_eq!(recv, b"203.0.11");
}

#[test]
fn a_ten_address_keys_on_the_whole_address() {
    let (send, recv) = stream_keys("10.0.0.5", "10.0.0.9").expect("keys");
    assert_eq!(send, b"10.0.0.5");
    assert_eq!(recv, b"10.0.0.9");
}

#[test]
fn two_peers_behind_the_same_private_prefix_share_both_keys() {
    // `java ReadSession` accepted a packet under a key this derivation does not produce, but for
    // two 192.168 addresses it makes no difference which direction is which — the keys coincide.
    let (send, recv) = stream_keys("192.168.1.9", "192.168.1.5").expect("keys");
    assert_eq!(send, recv);
}

#[test]
fn two_short_addresses_still_differ_and_still_exceed_the_key_floor() {
    let (send, recv) = stream_keys("172.16.5.7", "198.51.100.1").expect("keys");
    assert_eq!(send, b"172.16.5");
    assert_eq!(recv, b"198.51.1");
    assert_ne!(send, recv);
    assert!(send.len() >= 5 && recv.len() >= 5, "the JDK needs 40 bits");
}

#[test]
fn an_address_too_short_to_cut_throws_and_is_refused() {
    // `String.substring(0, 8)` throws `StringIndexOutOfBoundsException` for a short string, so a
    // hostname or a bare label cannot key a connection and must not silently produce one.
    for bad in ["1.1.1", "host", ""] {
        assert!(matches!(stream_keys(bad, "192.168.1.5"), Err(KeyError::TooShort { .. })), "{bad}");
        assert!(matches!(stream_keys("192.168.1.5", bad), Err(KeyError::TooShort { .. })), "{bad}");
    }
}

#[test]
fn a_session_built_from_two_addresses_round_trips_and_the_keys_are_those_of_the_derivation() {
    use p2pwire_filetopia::header::HeaderType;
    use p2pwire_filetopia::session::Session;
    // A at 10.0.0.5, B at 10.0.0.9. A's send key is its own address; B's send key is its own.
    let mut a = Session::for_peer("10.0.0.5", "10.0.0.9").expect("a");
    let mut b = Session::for_peer("10.0.0.9", "10.0.0.5").expect("b");
    let w = b.write(HeaderType::ReqSmall, b"across two addresses").expect("write");
    let (msg, _) = a.read(&w).expect("read").expect("complete");
    assert_eq!(msg.body, b"across two addresses");
    let w2 = a.write(HeaderType::ReqSmall, b"and back").expect("write");
    let (msg2, _) = b.read(&w2).expect("read").expect("complete");
    assert_eq!(msg2.body, b"and back");
}

#[test]
fn the_crate_reads_what_the_real_writer_wrote() {
    // The other direction of interop: `java WriteForCrate` wrote two packets from the client's own
    // `P2PPacketWriter` with an RC4 stream keyed on 10.0.0.9. Reading them needs the peer's key to
    // be that address — which is exactly `for_peer("10.0.0.5", "10.0.0.9")`.
    let fixture = include_str!("fixtures/client_written.tsv");
    let mut s = Session::for_peer("10.0.0.5", "10.0.0.9").expect("session");
    let mut got = Vec::new();
    for line in fixture.lines() {
        if line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let bytes: Vec<u8> = (0..f[1].len() / 2)
            .map(|i| u8::from_str_radix(&f[1][i * 2..i * 2 + 2], 16).expect("hex"))
            .collect();
        let (msg, used) = s.read(&bytes).expect("read").expect("complete");
        assert_eq!(used, bytes.len());
        got.push(String::from_utf8(msg.body).expect("utf8"));
    }
    assert_eq!(got, ["written by the client", "and a second packet"]);
}

#[test]
fn the_two_ends_agree_because_each_writes_with_its_own_address() {
    // The listener (`P2PListener$Peer.<init>`) and the connector (`P2PConnection.setDefaultCiphers`)
    // derive the same way: encrypt with own, decrypt with the peer. So a session's send stream is
    // the peer's receive stream in both directions, without either end negotiating anything.
    let a = Session::for_peer("10.0.0.5", "10.0.0.9").expect("a");
    let b = Session::for_peer("10.0.0.9", "10.0.0.5").expect("b");
    let (a_tx, b_rx) = (a.tx_key(), b.rx_key());
    assert_eq!(a_tx, b"10.0.0.5");
    assert_eq!(b_rx, b"10.0.0.5");
    assert_eq!(a.rx_key(), b.tx_key());
}
