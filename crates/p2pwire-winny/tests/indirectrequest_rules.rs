//! The indirect request: a masked address a name cannot outgrow, and a tag checked first.
//!
//! Three rules this pins that the field offsets do not: the name limit is inclusive at
//! `MAX_NAME` and exclusive one past it, the address goes on the wire **masked**, and a message
//! shorter than a tag is a wrong tag rather than a truncation only when it has a byte to read.

use p2pwire_winny::indirectrequest::{is_terminated, IndirectRequest, MAX_NAME, TAG};
use p2pwire_winny::query::masked_addr;
use p2pwire_winny::WinnyError;

fn req(name: Vec<u8>) -> IndirectRequest {
    IndirectRequest {
        address: [0x7f, 0x00, 0x00, 0x01],
        port: 0x1234,
        hash: [0xab; 16],
        name,
    }
}

#[test]
fn the_name_limit_is_inclusive() {
    // The artefact's receive buffer is 0x20000 bytes; the name field starts 25 bytes in and
    // keeps one byte for a terminator it never writes. Pinned as a number, not as the crate's
    // own constant, so moving the constant cannot move the test with it.
    assert_eq!(MAX_NAME, 131_047, "0x20000 - 1 - 24");

    let ok = req(vec![b'x'; MAX_NAME]);
    let bytes = ok.encode().expect("a name at the limit");
    assert_eq!(bytes.len(), ok.wire_len());
    assert_eq!(bytes.len(), 1 + 24 + MAX_NAME);

    let too_long = req(vec![b'x'; MAX_NAME + 1]);
    assert_eq!(
        too_long.encode(),
        Err(WinnyError::TooLong {
            limit: MAX_NAME,
            got: MAX_NAME + 1
        })
    );
}

#[test]
fn the_address_goes_on_the_wire_masked() {
    // Find an address the mask actually changes, so an unmasked write cannot pass.
    let mut found = None;
    for last in 0u8..=255 {
        let a = [0x7f, 0x00, 0x00, last];
        if masked_addr(a) != a {
            found = Some(a);
            break;
        }
    }
    let addr = found.expect("the winny mask is not the identity everywhere");
    let mut r = req(b"f".to_vec());
    r.address = addr;
    let bytes = r.encode().expect("encode");
    assert_eq!(&bytes[1..5], &masked_addr(addr), "masked, not verbatim");
    assert_ne!(&bytes[1..5], &addr, "verbatim would be a leak");
}

#[test]
fn a_tag_is_checked_before_a_length() {
    assert_eq!(
        IndirectRequest::parse(&[]),
        Err(WinnyError::Truncated { need: 1, got: 0 })
    );
    // One byte that is not the tag is a wrong tag — there is a byte to judge.
    assert_eq!(
        IndirectRequest::parse(&[TAG + 1]),
        Err(WinnyError::WrongTag {
            want: TAG,
            got: TAG + 1
        })
    );
    // The tag and nothing else is a truncation of the fixed prefix.
    assert_eq!(
        IndirectRequest::parse(&[TAG]),
        Err(WinnyError::Truncated { need: 25, got: 1 })
    );
}

#[test]
fn a_name_carries_no_terminator() {
    assert!(!is_terminated(b"fopnu"));
    assert!(is_terminated(b"fopnu\0"));
    assert!(
        !is_terminated(b"\0fopnu"),
        "a leading zero byte is not a terminator"
    );
    assert!(!is_terminated(b""));
}
