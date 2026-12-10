//! Every `LNI` child is checked against its own minimum, not against the minimum before it.
//!
//! Shareaza skips a child it cannot read; this crate surfaces it, which only means anything if
//! each bound is exactly its field's size — a `VE` of three bytes and an `HS` of three bytes are
//! both one short, and both were accepted.

use p2pwire_gnutella2::bodies::Lni;
use p2pwire_gnutella2::{G2Error, Packet};

fn with(name: &str, payload: Vec<u8>) -> Packet {
    Packet::new("LNI").child(Packet::with_payload(name, payload))
}

fn want(what: &'static str, want: usize, got: usize) -> G2Error {
    G2Error::BodyTooShort { what, want, got }
}

#[test]
fn each_child_is_one_byte_short_of_its_minimum() {
    assert_eq!(
        Lni::parse(&with("NA", vec![1, 2, 3, 4, 5])),
        Err(want("LNI/NA", 6, 5))
    );
    assert_eq!(
        Lni::parse(&with("GU", vec![0; 15])),
        Err(want("LNI/GU", 16, 15))
    );
    assert_eq!(
        Lni::parse(&with("VE", b"SRA".to_vec())),
        Err(want("LNI/VE", 4, 3))
    );
    assert_eq!(
        Lni::parse(&with("LS", vec![0; 7])),
        Err(want("LNI/LS", 8, 7))
    );
    assert_eq!(
        Lni::parse(&with("HS", vec![0; 3])),
        Err(want("LNI/HS", 4, 3))
    );
}

#[test]
fn the_flag_children_carry_no_payload() {
    // FW and QK are presence flags: a child with an empty payload is the whole message.
    let lni = Lni::parse(
        &Packet::new("LNI")
            .child(Packet::new("FW"))
            .child(Packet::new("QK")),
    )
    .expect("flags need no payload");
    assert!(lni.firewalled);
    assert!(lni.query_key);
}

#[test]
fn at_the_minimum_the_child_is_read() {
    // Exactly the minimum length is legal — the bounds are inclusive.
    let mut hs = vec![0u8; 4];
    hs[0] = 7;
    let lni = Lni::parse(&with("HS", hs)).expect("four bytes is a hub status");
    assert_eq!(lni.hub_status, Some((7, 0)));
    let lni = Lni::parse(&with("VE", b"SRAZ".to_vec())).expect("four bytes is a vendor");
    assert_eq!(lni.vendor, Some(*b"SRAZ"));
}
