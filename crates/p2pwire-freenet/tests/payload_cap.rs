//! The cap's boundary, which the existing suite only crossed from far away
//! (`999_999_999`), never at `MAX_PAYLOAD` and `MAX_PAYLOAD + 1`.

use p2pwire_freenet::{FcpError, Message, MAX_PAYLOAD};

#[test]
fn the_cap_boundary_is_exact() {
    assert_eq!(MAX_PAYLOAD, 1 << 20, "one mebibyte");

    let over = format!("ClientPut\nIdentifier=x\nDataLength={}\nData\n", MAX_PAYLOAD + 1);
    match Message::decode(over.as_bytes()) {
        Err(FcpError::PayloadTooLarge(n)) => assert_eq!(n, MAX_PAYLOAD + 1),
        other => panic!("one byte past the cap must be a cap error, got {other:?}"),
    }

    let mut at = format!("ClientPut\nIdentifier=x\nDataLength={}\nData\n", MAX_PAYLOAD).into_bytes();
    at.extend(std::iter::repeat(b'x').take(MAX_PAYLOAD));
    let (_, used) = Message::decode(&at).expect("exactly the cap is legal");
    assert_eq!(used, at.len(), "the whole message is consumed");
}
