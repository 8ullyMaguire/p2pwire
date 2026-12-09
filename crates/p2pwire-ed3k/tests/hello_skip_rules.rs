//! The `Hello` rules that had no case: `ep6`'s 18-byte layout and the three skip paths.
//!
//! §0 requires a reader to accept any valid encoding; a proto3 decoder must skip unknown fields
//! by wire type. Skipping is the one code path a "happy path plus reject" suite never exercises.

use p2pwire_ed3k::messages::{Hello, HelloError, EP6_LEN};

#[test]
fn ep6_is_eighteen_bytes_and_a_short_one_is_malformed() {
    // §5.4: an IPv6 endpoint is ip(16) ‖ port(2).
    assert_eq!(EP6_LEN, 18);
    assert_eq!(
        Hello::decode(&[0x2a, 0x06, 1, 2, 3, 4, 5, 6]),
        Err(HelloError::BadEndpoint { len: 6, want: 18 })
    );

    let mut ok = vec![0x2a, 18];
    ok.extend_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x1a, 0xe1]);
    assert_eq!(Hello::decode(&ok).unwrap().ep6.unwrap().len(), 18);
}

#[test]
fn a_fixed32_unknown_field_is_skipped_by_four_bytes() {
    // Field 8 (free), wire type 5: key = (8<<3)|5 = 0x45, then four bytes.
    let body = [0x45, 0xde, 0xad, 0xbe, 0xef, 0x08, 0x07];
    assert_eq!(Hello::decode(&body).unwrap().caps, 7, "skipping four bytes lands on caps");
}

#[test]
fn a_fixed64_unknown_field_is_skipped_by_eight_bytes() {
    // Field 8, wire type 1: key = (8<<3)|1 = 0x41, then eight bytes.
    let body = [0x41, 1, 2, 3, 4, 5, 6, 7, 8, 0x08, 0x09];
    assert_eq!(Hello::decode(&body).unwrap().caps, 9);
}

#[test]
fn an_unknown_varint_field_is_skipped() {
    // Field 9 (extension), wire type 0: key = (9<<3)|0 = 0x48, value 300 = 0xac 0x02.
    let body = [0x48, 0xac, 0x02, 0x08, 0x01];
    assert_eq!(Hello::decode(&body).unwrap().caps, 1);
}

#[test]
fn the_two_deprecated_wire_types_are_malformed() {
    // Wire types 3 and 4 (groups) were removed in proto3; 6 and 7 do not exist.
    for wire in [3u8, 4, 6, 7] {
        let body = [(8 << 3) | wire];
        assert_eq!(
            Hello::decode(&body),
            Err(HelloError::Malformed),
            "wire type {wire} must not parse"
        );
    }
}
