//! The prefix carries a leading zero, and both writers say so differently.
//!
//! `to_bytes` writes whatever the field holds — it is the layout, not a policy — and
//! `to_bytes_checked` is the one that refuses a prefix which would shift every community id by a
//! byte. Making `to_bytes` force a zero erases that distinction.

use p2pwire_ipv8::{
    parse_packet, split_signature, Ipv8Error, PacketPrefix, MSG_ID_OFFSET, PREFIX_LEN,
};

fn prefix(leading: u8) -> PacketPrefix {
    PacketPrefix {
        leading_zero: leading,
        version: 3,
        community_id: [0xab; 20],
    }
}

#[test]
fn to_bytes_writes_the_field_and_to_bytes_checked_refuses_it() {
    let odd = prefix(7);
    assert_eq!(odd.to_bytes()[0], 7, "the layout writes the field");
    assert_eq!(odd.to_bytes()[1], 3);
    assert_eq!(
        odd.to_bytes_checked(),
        Err(Ipv8Error::MissingLeadingZero),
        "the policy refuses it"
    );

    let good = prefix(0);
    assert_eq!(good.to_bytes_checked().expect("a zero prefix")[0], 0);
    assert_eq!(&good.to_bytes()[2..], &[0xab; 20]);
}

#[test]
fn the_prefix_is_twenty_two_bytes_and_reads_back() {
    let p = PacketPrefix::new(9, [0x11; 20]);
    let b = p.to_bytes();
    assert_eq!(b.len(), PREFIX_LEN);
    assert_eq!(b.len(), 22);
    assert_eq!(PacketPrefix::from_bytes(&b), Ok(p));
    assert_eq!(
        PacketPrefix::from_bytes(&b[..21]),
        Err(Ipv8Error::Truncated),
        "twenty one bytes is one short"
    );
}

#[test]
fn a_packet_is_prefix_id_body_and_anything_else_is_the_body() {
    let p = PacketPrefix::new(1, [0x22; 20]);
    let body = b"auth+dist+payload";
    let wire = p2pwire_ipv8::serialise_packet(&p, 42, body, None).expect("serialise");
    assert_eq!(wire.len(), PREFIX_LEN + 1 + body.len());
    assert_eq!(wire[MSG_ID_OFFSET], 42, "the message id is byte 22");
    let parsed = parse_packet(&wire).expect("parse");
    assert_eq!(parsed.prefix, p);
    assert_eq!(parsed.msg_id, 42);
    assert_eq!(parsed.body, body);

    // With a signature the parser cannot tell the halves apart without the key's length, so the
    // signature is inside the body until `split_signature` is told how long it is.
    let sig = [0u8; 64];
    let wire = p2pwire_ipv8::serialise_packet(&p, 43, body, Some(&sig)).expect("serialise");
    let parsed = parse_packet(&wire).expect("parse");
    assert_eq!(parsed.signature, None);
    assert_eq!(parsed.body.len(), body.len() + 64);
    let (b, s) = split_signature(parsed.body, 64).expect("split");
    assert_eq!(b, body);
    assert_eq!(s, &sig);
}

#[test]
fn the_split_needs_room_for_the_signature() {
    // A body that is exactly the signature is legal: an empty body with a whole signature.
    let (b, s) = split_signature(&[0u8; 64], 64).expect("exactly a signature");
    assert!(b.is_empty());
    assert_eq!(s.len(), 64);
    assert_eq!(
        split_signature(&[0u8; 63], 64),
        Err(Ipv8Error::Truncated),
        "one byte short of the signature"
    );
    let (b, s) = split_signature(&[0u8; 65], 64).expect("split");
    assert_eq!(b.len(), 1);
    assert_eq!(s.len(), 64);
}

#[test]
fn a_packet_belongs_to_the_prefix_it_carries() {
    let p = PacketPrefix::new(1, [0x33; 20]);
    let wire = p2pwire_ipv8::serialise_packet(&p, 7, b"x", None).expect("serialise");
    let parsed = parse_packet(&wire).expect("parse");
    assert!(parsed.matches(&p));
    assert!(
        !parsed.matches(&PacketPrefix::new(2, [0x33; 20])),
        "another version"
    );
    assert!(
        !parsed.matches(&PacketPrefix::new(1, [0x34; 20])),
        "another community is not a malformed packet, it is somebody else's"
    );
}
