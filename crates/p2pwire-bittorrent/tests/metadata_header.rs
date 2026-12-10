//! A metadata reply header is not length prefixed, so a missing field is a truncation.
//!
//! `Data` carries `total_size`; without it the header is incomplete and the piece bytes that
//! follow cannot be validated against anything, so the message is refused rather than read as
//! a zero-sized blob.

use p2pwire_bittorrent::extension::{MetadataError, MetadataMsg};

#[test]
fn a_data_header_without_a_total_size_is_truncated() {
    // d8:msg_typei1e5:piecei0ee — msg_type 1 and a piece, but no total_size.
    let payload = b"d8:msg_typei1e5:piecei0ee";
    assert_eq!(
        MetadataMsg::parse(payload),
        Err(MetadataError::HeaderTruncated),
        "a zero default would claim the blob is empty"
    );

    // The same header with the size is accepted, and reports the boundary.
    let ok = b"d8:msg_typei1e5:piecei0e10:total_sizei5ee";
    let (msg, used) = MetadataMsg::parse(ok).expect("a complete header");
    assert_eq!(used, ok.len());
    assert_eq!(
        msg,
        MetadataMsg::Data {
            piece: 0,
            total_size: 5
        },
        "the fields are read from their own keys"
    );
}

#[test]
fn a_request_has_no_size_field_and_parses() {
    let payload = b"d8:msg_typei0e5:piecei3ee";
    let (msg, used) = MetadataMsg::parse(payload).expect("parse");
    assert_eq!(used, payload.len());
    assert_eq!(msg, MetadataMsg::Request { piece: 3 });
}
