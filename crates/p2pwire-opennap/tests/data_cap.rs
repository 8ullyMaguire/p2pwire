//! The data cap in absolute terms. Every existing test derived its length from
//! `MAX_DATA`, so halving the constant moved the check and the fixture together and
//! nothing was measured.

use p2pwire_opennap::{NapError, Packet, MAX_DATA};

fn header(declared: u16) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&declared.to_le_bytes()); // declared data length
    b.extend_from_slice(&1u16.to_le_bytes()); // packet type
    b
}

#[test]
fn the_cap_is_eight_kibibytes() {
    assert_eq!(MAX_DATA, 8192, "the OpenNap cap, not a rounder number");

    let over = header(8193);
    assert_eq!(Packet::decode(&over), Err(NapError::DataTooLarge(8193)));

    let mut at = header(8192);
    at.extend(std::iter::repeat(b'x').take(8192));
    let r = Packet::decode(&at);
    assert!(
        !matches!(r, Err(NapError::DataTooLarge(_))),
        "eight kibibytes is inside the cap: {r:?}"
    );
}
