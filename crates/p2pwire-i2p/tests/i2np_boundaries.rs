//! The type table's unnamed range and the SSU header's missing message id.

use p2pwire_i2p::{parse_header, HeaderFormat, MessageType};

#[test]
fn an_unassigned_type_keeps_its_number() {
    // The spec assigns names to a list of numbers and leaves the rest unassigned. Reporting an
    // unassigned number as "Reserved" would silently relabel a message the peer sent.
    assert_eq!(MessageType::from_u8(5), MessageType::Unassigned(5));
    assert_eq!(MessageType::from_u8(200), MessageType::Unassigned(200));
    assert_eq!(MessageType::from_u8(223), MessageType::Unassigned(223));
    // But 224..=254 is the experimental range and 255 is the expansion marker.
    assert_eq!(MessageType::from_u8(224), MessageType::Experimental);
    assert_eq!(MessageType::from_u8(254), MessageType::Experimental);
    assert_eq!(MessageType::from_u8(255), MessageType::FutureExpansion);
}

#[test]
fn the_ssu_header_carries_no_message_id() {
    let mut ssu = [0u8; 5];
    ssu[0] = 18; // TunnelData
    ssu[1..5].copy_from_slice(&9u32.to_be_bytes());
    let h = parse_header(&ssu, HeaderFormat::ShortSsu).expect("parses");
    assert!(
        !h.has_message_id,
        "the SSU short header has no message id field"
    );
    assert_eq!(h.message_id, 0);
    assert_eq!(h.expiration, 9);
    assert!(h.expiration_is_seconds);

    let mut ntcp2 = [0u8; 9];
    ntcp2[0] = 18;
    ntcp2[1..5].copy_from_slice(&7u32.to_be_bytes());
    ntcp2[5..9].copy_from_slice(&9u32.to_be_bytes());
    let h = parse_header(&ntcp2, HeaderFormat::ShortNtcp2).expect("parses");
    assert!(h.has_message_id, "the NTCP2 short header does have one");
    assert_eq!(h.message_id, 7);
    assert_eq!(h.expiration, 9);
}
