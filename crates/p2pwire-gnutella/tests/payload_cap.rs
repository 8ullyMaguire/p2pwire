//! The payload cap: declared as `MAX_PAYLOAD`, documented on `GnuError::PayloadTooLarge`,
//! and — before this file — enforced nowhere.

use p2pwire_gnutella::{GnuError, Message, HEADER_LEN, MAX_PAYLOAD};

fn header(len: usize) -> Vec<u8> {
    let mut b = vec![0u8; 16]; // a descriptor id
    b.push(0x00); // ping
    b.push(1); // ttl
    b.push(0); // hops
    b.extend_from_slice(&(len as u32).to_le_bytes());
    b
}

#[test]
fn a_header_declaring_more_than_the_cap_is_refused_not_awaited() {
    assert_eq!(MAX_PAYLOAD, 4096, "the Gnutella draft's cap");
    let buf = header(MAX_PAYLOAD + 1);
    let e = Message::parse(&buf).expect_err("a payload past the cap cannot be a frame");
    assert!(
        matches!(e, GnuError::PayloadTooLarge(n) if n == MAX_PAYLOAD + 1),
        "{e:?}"
    );
}

#[test]
fn the_cap_itself_parses() {
    let mut buf = header(MAX_PAYLOAD);
    buf.resize(HEADER_LEN + MAX_PAYLOAD, 0);
    let (m, used) = Message::parse(&buf).expect("ok").expect("complete");
    assert_eq!(used, HEADER_LEN + MAX_PAYLOAD);
    assert_eq!(m.payload.len(), MAX_PAYLOAD);
}
