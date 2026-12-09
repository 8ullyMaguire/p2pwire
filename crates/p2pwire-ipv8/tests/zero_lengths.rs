//! The two legal zero-length cases: a packet with no payload, and an empty string.

use p2pwire_ipv8::{get_varlen_h, put_varlen_h, split_signature};

#[test]
fn a_body_that_is_only_a_signature_has_an_empty_payload() {
    // A packet may carry nothing but its signature; the split leaves the payload empty rather
    // than refusing the packet.
    let body = [7u8; 64];
    let (payload, signature) = split_signature(&body, 64).expect("an empty payload is legal");
    assert!(payload.is_empty());
    assert_eq!(signature, &body[..]);
    // One byte short is still truncated.
    assert!(split_signature(&body[..63], 64).is_err());
}

#[test]
fn an_empty_string_is_two_zero_bytes() {
    assert_eq!(put_varlen_h(b"").expect("encodes"), vec![0, 0]);
    let (s, used) = get_varlen_h(&[0, 0]).expect("a two byte buffer declares an empty string");
    assert!(s.is_empty());
    assert_eq!(used, 2);
    // The same two bytes declaring one byte are an overrun.
    assert!(get_varlen_h(&[0, 1]).is_err());
    // And a single byte cannot hold the length at all.
    assert!(get_varlen_h(&[0]).is_err());
}
