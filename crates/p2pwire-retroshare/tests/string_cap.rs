//! A length-prefixed string of exactly `u16::MAX` bytes is legal; one more is not.

use p2pwire_retroshare::{get_string, put_string};

#[test]
fn a_string_of_exactly_the_cap_is_allowed() {
    let s = vec![b'x'; 65_535];
    let enc = put_string(&s).expect("65535 bytes fit a u16 length");
    assert_eq!(enc.len(), 2 + 65_535);
    let (back, used) = get_string(&enc).expect("reads back");
    assert_eq!(back.len(), 65_535);
    assert_eq!(used, enc.len());

    // One more byte cannot be announced at all.
    assert!(put_string(&vec![b'x'; 65_536]).is_err());
}
