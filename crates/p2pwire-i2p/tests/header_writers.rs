//! The three header formats round-trip, and the two unit traps the writers guard.
//!
//! A short header stores seconds; a standard one stores milliseconds. Comparing the two without
//! `expiration_millis` is a factor-of-1000 error, and writing a header in a format whose fields
//! do not fit it is a wire error the function refuses rather than emits.

use p2pwire_i2p::{
    parse_header, write_header, write_header_as, Header, HeaderFormat, I2npError, MessageType,
};

fn standard() -> Header {
    Header {
        msg_type: MessageType::Data,
        message_id: 0x0102_0304,
        has_message_id: true,
        expiration: 1_700_000_000_000,
        expiration_is_seconds: false,
        size: Some(512),
        checksum: Some(0xab),
    }
}

fn ntcp2() -> Header {
    Header {
        msg_type: MessageType::Data,
        message_id: 0x1122_3344,
        has_message_id: true,
        expiration: 1_700_000_000,
        expiration_is_seconds: true,
        size: None,
        checksum: None,
    }
}

fn ssu() -> Header {
    Header {
        msg_type: MessageType::Data,
        message_id: 0,
        has_message_id: false,
        expiration: 1_700_000_001,
        expiration_is_seconds: true,
        size: None,
        checksum: None,
    }
}

#[test]
fn every_format_round_trips() {
    for (h, f, len) in [
        (standard(), HeaderFormat::Standard, 16),
        (ntcp2(), HeaderFormat::ShortNtcp2, 9),
        (ssu(), HeaderFormat::ShortSsu, 5),
    ] {
        let bytes = write_header_as(&h, f).expect("write");
        assert_eq!(bytes.len(), len, "{f:?}");
        assert_eq!(parse_header(&bytes, f).expect("parse"), h, "{f:?}");
    }
}

#[test]
fn a_size_alone_derives_a_format_that_then_refuses_it() {
    // Either half of the standard pair sends `write_header` to Standard, and Standard then
    // demands both — so a half-filled header is an error, never a short header that silently
    // drops the size it was carrying.
    let mut h = standard();
    h.checksum = None;
    assert_eq!(write_header(&h), Err(I2npError::FormatMismatch));

    let mut h = standard();
    h.size = None;
    assert_eq!(write_header(&h), Err(I2npError::FormatMismatch));

    // And the fully filled one is 16 bytes, the short ones 9 and 5.
    assert_eq!(write_header(&standard()).expect("write").len(), 16);
    assert_eq!(write_header(&ntcp2()).expect("write").len(), 9);
    assert_eq!(write_header(&ssu()).expect("write").len(), 5);
}

#[test]
fn a_half_filled_standard_header_is_refused() {
    let mut h = standard();
    h.checksum = None;
    assert_eq!(
        write_header_as(&h, HeaderFormat::Standard),
        Err(I2npError::FormatMismatch)
    );
    let mut h = standard();
    h.size = None;
    assert_eq!(
        write_header_as(&h, HeaderFormat::Standard),
        Err(I2npError::FormatMismatch)
    );
}

#[test]
fn a_unit_that_does_not_match_the_format_is_refused() {
    let mut h = ntcp2();
    h.expiration_is_seconds = false;
    assert_eq!(
        write_header_as(&h, HeaderFormat::ShortNtcp2),
        Err(I2npError::ExpirationUnitMismatch)
    );
    assert_eq!(
        write_header_as(&standard(), HeaderFormat::ShortNtcp2),
        Err(I2npError::ExpirationUnitMismatch)
    );
}

#[test]
fn the_conversion_is_seconds_to_millis_only() {
    assert_eq!(
        ntcp2().expiration_millis(),
        1_700_000_000_000,
        "seconds x1000"
    );
    assert_eq!(
        ssu().expiration_millis(),
        1_700_000_001_000,
        "the SSU format stores seconds too"
    );
    assert_eq!(
        standard().expiration_millis(),
        1_700_000_000_000,
        "millis are already millis"
    );
}
