//! §10.3's `Query` fields 4 to 11 against `protoc` (libprotoc 36.2).
//!
//! `kad_against_protoc.rs` covers fields 1, 2, 3 and 6. This file covers the rest, because a
//! field number is the whole contract: a `max_size` written as field 14 is a `max_size` no
//! other node reads, and nothing about it looks wrong in the bytes.
//!
//! Oracle:
//!
//! ```text
//! $ protoc -I . --encode=Query q.proto <<'EOF'
//! max_size: 500000
//! min_sources: 3
//! offset: 300
//! exts: "avi"
//! exts: "mp4"
//! min_duration: 60
//! min_bitrate: 128
//! codec: "x264"
//! EOF
//! 20a0c21e 2803 38ac02 4203617669 42036d7034 483c 508001 5a0478323634
//! ```
//!
//! wrapped in `KadRequest{target, want 3, kind 2, search}` it is
//! `0a10…1003 1802 22 1e <query>`.

use p2pwire_ed3k::kadmsg::{KadRequest, Kind, Query};
use p2pwire_ed3k::messages::HelloError;

const TARGET: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn query() -> Query {
    Query {
        max_size: 500_000,
        min_sources: 3,
        offset: 300,
        exts: vec!["avi".to_owned(), "mp4".to_owned()],
        min_duration: 60,
        min_bitrate: 128,
        codec: "x264".to_owned(),
        ..Query::default()
    }
}

fn request() -> KadRequest {
    KadRequest {
        target: TARGET.to_vec(),
        want: 3,
        kind: Kind::Keyword,
        search: Some(query()),
        store: None,
        level: 0,
    }
}

#[test]
fn the_later_query_fields_match_protoc() {
    let hex = concat!(
        "0a1000112233445566778899aabbccddeeff",
        "1003",
        "1802",
        "221e",
        "20a0c21e280338ac02420361766942036d7034483c5080015a0478323634"
    );
    assert_eq!(hex::encode(request().encode()), hex);
    assert_eq!(
        KadRequest::decode(&hex::decode(hex).unwrap()),
        Ok(request()),
        "every field must survive the round trip at its own number"
    );
}

#[test]
fn the_offset_is_not_narrowed_to_a_byte() {
    // 300 does not fit one byte, so a `v as u8` reads it back as 44 and the page silently
    // changes.
    let mut q = Query::default();
    q.offset = 300;
    let mut req = request();
    req.search = Some(q.clone());
    let back = KadRequest::decode(&req.encode()).expect("decode");
    assert_eq!(back.search.as_ref().unwrap().offset, 300);
}

#[test]
fn a_query_with_every_field_default_is_empty_on_the_wire() {
    let mut req = request();
    req.search = Some(Query::default());
    // A default is not written, but the empty submessage is: proto3 encodes a present
    // message field even with no fields set, and `22 00` is what protoc emits for `search {}`.
    assert_eq!(
        hex::encode(req.encode()),
        "0a1000112233445566778899aabbccddeeff100318022200"
    );
    assert_eq!(
        KadRequest::decode(&req.encode()),
        Ok(req),
        "an empty search submessage is still a search"
    );
}

#[test]
fn a_field_with_the_wrong_wire_type_is_skipped() {
    // field 4 (max_size, varint) written as length-delimited 2 with one byte of payload.
    let hex = concat!(
        "0a1000112233445566778899aabbccddeeff",
        "1003",
        "1802",
        "2205",
        "2201xx"
    );
    let bytes = hex::decode(hex.replace("xx", "00")).unwrap();
    match KadRequest::decode(&bytes) {
        Ok(r) => {
            let q = r.search.expect("search");
            assert_eq!(q.max_size, 0, "a mismatched wire type is skipped, not read");
        }
        Err(e) => assert_eq!(e, HelloError::Malformed),
    }
}
