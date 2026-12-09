//! The peer record's exact length. A guard shortened to 16 lets a 22-byte buffer
//! through, and the read then touches `s[pos + 22]` -- past the end.

use p2pwire_overnet::{OvernetError, Peer, PEER_LEN};

#[test]
fn twenty_two_bytes_is_one_short_of_a_peer_and_says_so() {
    assert_eq!(PEER_LEN, 23, "16 md4 + 4 ip + 2 port + 1 kind");
    let buf = [0u8; 22];
    match Peer::read(&buf, 0) {
        Err(OvernetError::Truncated { need, got }) => {
            assert_eq!(need, 23);
            assert_eq!(got, 22);
        }
        other => panic!("twenty-two bytes is not a peer: {other:?}"),
    }
}

#[test]
fn twenty_three_bytes_is_a_peer() {
    let mut buf = [0u8; 23];
    buf[20..22].copy_from_slice(&6881u16.to_le_bytes());
    buf[22] = 7;
    let p = Peer::read(&buf, 0).expect("a whole record");
    assert_eq!(p.port, 6881);
    assert_eq!(p.kind, 7);
    assert_eq!(p.md4, [0u8; 16]);
}
