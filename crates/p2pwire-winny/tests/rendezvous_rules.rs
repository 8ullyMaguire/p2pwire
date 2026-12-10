//! The rendezvous pair: two tags, one nine-byte shape, and an address that is **not** masked.
//!
//! `mf_CMainControl_0470` copies `m_ipaddr3` straight into the buffer; the eleven other sites in
//! the same file call `ny_addrcrypter` and this one does not. Masking here would be an invented
//! step, and the test says so by finding an address the mask would change.

use p2pwire_winny::masked_addr;
use p2pwire_winny::rendezvous::{
    Rendezvous, BODY_LEN, MIN_GUARD, TAG_GRANT, TAG_REQUEST, WIRE_LEN,
};
use p2pwire_winny::WinnyError;

#[test]
fn the_lengths_are_the_artefacts_numbers() {
    assert_eq!(TAG_GRANT, 22);
    assert_eq!(TAG_REQUEST, 23);
    assert_eq!(BODY_LEN, 8);
    assert_eq!(WIRE_LEN, 9);
    assert_eq!(MIN_GUARD, BODY_LEN, "local_03 includes the tag");
}

#[test]
fn both_tags_are_read_and_no_other() {
    assert_eq!(Rendezvous::tag(&[TAG_GRANT]), Some(TAG_GRANT));
    assert_eq!(
        Rendezvous::tag(&[TAG_REQUEST]),
        Some(TAG_REQUEST),
        "a request reports its own tag"
    );
    assert_eq!(Rendezvous::tag(&[24]), None);
    assert_eq!(Rendezvous::tag(&[]), None);
    assert_eq!(Rendezvous::tag(&[TAG_GRANT, 0]), Some(TAG_GRANT));
}

#[test]
fn the_wire_is_tag_address_port_with_the_address_unmasked() {
    // Find an address the mask actually changes, so an invented masking cannot pass.
    let mut addr = [0u8; 4];
    for last in 0u8..=255 {
        let a = [0x7f, 0x00, 0x00, last];
        if masked_addr(a) != a {
            addr = a;
            break;
        }
    }
    assert_ne!(masked_addr(addr), addr, "the mask is not the identity");

    let r = Rendezvous {
        addr,
        port: 0x1_2345,
    };
    for tag in [TAG_GRANT, TAG_REQUEST] {
        let bytes = r.encode(tag);
        assert_eq!(bytes.len(), WIRE_LEN);
        assert_eq!(bytes[0], tag);
        assert_eq!(&bytes[1..5], &addr, "plain, not masked");
        assert_eq!(&bytes[5..9], &[0x45, 0x23, 0x01, 0x00], "little endian");
        assert_eq!(Rendezvous::parse(&bytes), Ok(r));
    }
}

#[test]
fn nine_bytes_is_the_whole_message_and_eight_is_not() {
    let r = Rendezvous {
        addr: [1, 2, 3, 4],
        port: 5,
    };
    let bytes = r.encode(TAG_GRANT);
    assert_eq!(Rendezvous::parse(&bytes), Ok(r));
    assert_eq!(
        Rendezvous::parse(&bytes[..8]),
        Err(WinnyError::Truncated { need: 9, got: 8 })
    );
    let mut wrong = bytes;
    wrong[0] = 21;
    assert_eq!(
        Rendezvous::parse(&wrong),
        Err(WinnyError::WrongTag { want: 22, got: 21 })
    );
}
