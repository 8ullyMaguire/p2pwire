//! The two boundaries nobody asks about: an empty keyword, and a 200 that is ok and not informative.

use p2pwire_nntp::{command, parse_response, NntpError, Shape};

#[test]
fn an_empty_keyword_is_not_a_command() {
    // Every octet of an empty keyword satisfies "is an argument octet", so a check that only
    // validates octets accepts the empty command and sends a bare CRLF down the wire.
    assert!(matches!(command(b"", &[]), Err(NntpError::InvalidArgument)));
    assert!(command(b"LIST", &[]).is_ok());
}

fn response(raw: &[u8]) -> p2pwire_nntp::Response {
    parse_response(raw, Shape::SingleLine).expect("parses")
}

#[test]
fn the_boundaries_of_each_status_range() {
    assert!(response(b"100 here\r\n").is_informative());
    let two_hundred = response(b"200 ok\r\n");
    assert!(
        !two_hundred.is_informative(),
        "200 is ok, not informative: the ranges are 1xx, 2xx, 3xx, 4xx/5xx"
    );
    assert!(two_hundred.is_ok());
    assert!(!response(b"300 more\r\n").is_ok());
    assert!(response(b"300 more\r\n").needs_more());
    assert!(response(b"400 no\r\n").is_failure());
    assert!(response(b"500 no\r\n").is_failure());
    assert!(!response(b"399 more\r\n").is_failure());
}
