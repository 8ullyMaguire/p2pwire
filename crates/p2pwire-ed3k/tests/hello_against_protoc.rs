//! §5.5 `Hello` and §5.6 `Error` against `protoc` — the reference implementation.
//!
//! Oracle: `protoc --encode=ed3k.v1.Hello hello.proto` on
//! `caps: 5 / agent: "eMuleQt 0.7.0" / nat: 1 / dict: 1` printed
//!
//! ```text
//! 0805120d654d756c65517420302e372e3030015001
//! ```
//!
//! (libprotoc 36.1). Field tags are visible in it: `08` = field 1 varint, `12` = field 2
//! bytes, `30` = field 6 varint, `50` = field 10 varint.

use p2pwire_ed3k::messages::{ErrorCode, Hello, HelloError, Nat, WireError, MAX_RETRY_AFTER};

const PROTOC_HELLO: &[u8] = &[
    0x08, 0x05, 0x12, 0x0d, b'e', b'M', b'u', b'l', b'e', b'Q', b't', b' ', b'0', b'.', b'7',
    b'.', b'0', 0x30, 0x01, 0x50, 0x01,
];

fn protoc_hello() -> Hello {
    Hello {
        caps: 5,
        agent: "eMuleQt 0.7.0".to_owned(),
        nat: Nat::Open,
        dict: 1,
        ..Hello::default()
    }
}

#[test]
fn our_encoding_is_protocs_bytes() {
    assert_eq!(
        hex::encode(protoc_hello().encode()),
        "0805120d654d756c65517420302e372e3030015001",
        "\\`protoc --encode=ed3k.v1.Hello\\` output"
    );
}

#[test]
fn we_decode_protocs_bytes() {
    assert_eq!(Hello::decode(PROTOC_HELLO), Ok(protoc_hello()));
}

#[test]
fn a_nat_above_three_reads_as_unknown() {
    // §5.5: "A `nat` above 3 reads as 0." Field 6, value 4: 0x30 0x04.
    let body = [0x30, 0x04];
    assert_eq!(Hello::decode(&body).unwrap().nat, Nat::Unknown);

    // And every value down to 0.
    assert_eq!(Hello::decode(&[0x30, 0x00]).unwrap().nat, Nat::Unknown);
    assert_eq!(Hello::decode(&[0x30, 0x02]).unwrap().nat, Nat::Cone);
    assert_eq!(Hello::decode(&[0x30, 0x03]).unwrap().nat, Nat::Symmetric);
}

#[test]
fn an_agent_of_sixty_five_bytes_is_malformed() {
    // §5.5: "`agent` and `nick` at most 64 bytes each; longer makes the `Hello` malformed."
    let mut body = vec![0x12, 65];
    body.extend(std::iter::repeat(b'a').take(65));
    assert_eq!(Hello::decode(&body), Err(HelloError::TextTooLong(65)));

    let mut ok = vec![0x12, 64];
    ok.extend(std::iter::repeat(b'a').take(64));
    assert_eq!(Hello::decode(&ok).unwrap().agent.len(), 64, "64 is allowed");
}

#[test]
fn an_ep4_of_the_wrong_length_is_malformed() {
    // §5.4: an endpoint is 6 bytes for IPv4.
    assert_eq!(
        Hello::decode(&[0x22, 0x05, 1, 2, 3, 4, 5]),
        Err(HelloError::BadEndpoint { len: 5, want: 6 })
    );
    let mut ok = vec![0x22, 0x06];
    ok.extend_from_slice(&[127, 0, 0, 1, 0x1a, 0xe1]);
    assert_eq!(Hello::decode(&ok).unwrap().ep4.unwrap(), vec![127, 0, 0, 1, 0x1a, 0xe1]);
}

#[test]
fn reserved_and_unknown_fields_are_skipped() {
    // Field 8 (free) as a varint, field 9 (extension) as bytes, field 11 reserved as bytes,
    // all around a real caps: 0x08 0x05.
    let body = [0x40, 0x63, 0x4a, 0x02, 0xaa, 0xbb, 0x5a, 0x01, 0x07, 0x08, 0x05];
    assert_eq!(Hello::decode(&body).unwrap().caps, 5);
}

#[test]
fn an_error_retry_after_is_clamped_to_a_day() {
    // §5.6: "A receiver reads a value above 24 h as 24 h."
    let mut body = vec![0x08, 0x01];
    body.push(0x10);
    // 86401 as a varint: 0x81 0xa3 0x05.
    body.extend_from_slice(&[0x81, 0xa3, 0x05]);
    let e = WireError::decode(&body).unwrap();
    assert_eq!(e.code, ErrorCode::Unsupported);
    assert_eq!(e.retry_after, MAX_RETRY_AFTER);
    assert_eq!(MAX_RETRY_AFTER, 86_400);
}

#[test]
fn unknown_error_codes_read_as_unknown() {
    // §5.6: "Unknown codes read as `UNKNOWN`." Code 6 is reserved, 7 undefined.
    assert_eq!(WireError::decode(&[0x08, 0x06]).unwrap().code, ErrorCode::Unknown);
    assert_eq!(WireError::decode(&[0x08, 0x07]).unwrap().code, ErrorCode::Unknown);
    assert_eq!(WireError::decode(&[0x08, 0x05]).unwrap().code, ErrorCode::Denied);
}
