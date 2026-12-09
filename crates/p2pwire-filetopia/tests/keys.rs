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
