//! §16's additive rule, tested against the decoder rather than asserted in prose:
//!
//! > Additive changes use new fields (unknown fields MUST be ignored), new message types
//! > (answered with `UNSUPPORTED`) and new capability bits.
//!
//! The message types are `caps::dispatch`'s business. This file is the first clause: a field
//! version 1 does not know must be **skipped**, whatever its wire type and wherever it sits in
//! the message — and skipping it must not become a way to smuggle bytes past the decoder, so a
//! field whose wire type has no length (a group) or whose length runs past the buffer is still
//! `Malformed`.
//!
//! The vector is the `protoc` one from `kad_against_protoc.rs`, so the base message is known
//! good by an independent encoder before anything is appended to it.

use p2pwire_ed3k::kadmsg::KadRequest;
use p2pwire_ed3k::messages::HelloError;

/// `protoc`'s `KadRequest{target, want 3, kind 2, search{all:"big", all:"sleep", min_size:1000,
/// ext:"mkv"}}`.
const PROTOC: &[u8] = &[
    0x0a, 0x10, 0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
    0xee, 0xff, 0x10, 0x03, 0x18, 0x02, 0x22, 0x14, 0x0a, 0x03, b'b', b'i', b'g', 0x0a, 0x05, b's',
    b'l', b'e', b'e', b'p', 0x18, 0xe8, 0x07, 0x32, 0x03, b'm', b'k', b'v',
];

fn decoded(buf: &[u8]) -> KadRequest {
    KadRequest::decode(buf).expect("the base vector decodes")
}

/// Append raw bytes to the protoc vector.
fn with_tail(tail: &[u8]) -> Vec<u8> {
    let mut v = PROTOC.to_vec();
    v.extend_from_slice(tail);
    v
}

#[test]
fn the_base_vector_is_the_one_protoc_produced() {
    let q = decoded(PROTOC);
    assert_eq!(
        q.encode(),
        PROTOC,
        "our encoder reproduces it byte for byte"
    );
}

#[test]
fn a_field_we_do_not_know_is_ignored_whatever_its_wire_type() {
    // Field 99 in each of the four wire types that carry a length: varint, fixed64, length-
    // delimited, fixed32.
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "varint",
            vec![0xc8, 0x06, 0x2a], // field 99, wire 0, value 42
        ),
        (
            "fixed64",
            vec![0xc9, 0x06, 1, 2, 3, 4, 5, 6, 7, 8], // field 99, wire 1
        ),
        (
            "length-delimited",
            vec![0xca, 0x06, 3, b'x', b'y', b'z'], // field 99, wire 2
        ),
        (
            "fixed32",
            vec![0xcd, 0x06, 1, 2, 3, 4], // field 99, wire 5
        ),
    ];
    for (name, tail) in cases {
        let with = decoded(&with_tail(&tail));
        let without = decoded(PROTOC);
        assert_eq!(with, without, "an unknown {name} field changed the message");
        assert_eq!(
            with.encode(),
            PROTOC,
            "an unknown {name} field must not survive re-encoding"
        );
    }
}

#[test]
fn unknown_fields_are_ignored_in_the_middle_and_at_the_front_too() {
    // Not just appended: a version-2 peer may put its new field anywhere, and protobuf does not
    // promise field order.
    let mut middle = Vec::new();
    // The first field is 0a 10 <16 bytes>: cut after it and insert an unknown varint field.
    middle.extend_from_slice(&PROTOC[..18]);
    middle.extend_from_slice(&[0xc8, 0x06, 0x2a]);
    middle.extend_from_slice(&PROTOC[18..]);

    let mut front = Vec::new();
    front.extend_from_slice(&[0xca, 0x06, 2, 0xde, 0xad]);
    front.extend_from_slice(PROTOC);

    assert_eq!(decoded(&middle), decoded(PROTOC));
    assert_eq!(decoded(&front), decoded(PROTOC));
}

#[test]
fn a_known_field_number_with_an_unknown_wire_type_is_skipped_not_parsed() {
    // Field 3 is `min_size`, a varint. A version-2 peer that reuses the number with another
    // wire type is not version 1's problem: the spec says ignore what you do not know, and a
    // fixed64 at field 3 is not a `min_size` version 1 knows.
    let mut v = Vec::new();
    v.extend_from_slice(&[0x19, 1, 2, 3, 4, 5, 6, 7, 8]); // field 3, wire 1
    v.extend_from_slice(PROTOC);
    let q = decoded(&v);
    let q = q.search.expect("the search submessage is present");
    assert_eq!(q.min_size, 1000, "the real field 3 still lands");
}

#[test]
fn a_group_wire_type_is_malformed_rather_than_skipped_forever() {
    // Wire types 3 and 4 are groups: they have no length, so a length-prefix skip would run to
    // the end of the buffer and swallow the rest of the message.
    for wire in [3u8, 4u8] {
        let tail = [(99 << 3) | wire, 0x01];
        assert_eq!(
            KadRequest::decode(&with_tail(&tail)),
            Err(HelloError::Malformed),
            "wire {wire}"
        );
    }
    // 6 and 7 do not exist.
    for wire in [6u8, 7u8] {
        let tail = [(99 << 3) | wire];
        assert_eq!(
            KadRequest::decode(&with_tail(&tail)),
            Err(HelloError::Malformed),
            "wire {wire}"
        );
    }
}

#[test]
fn an_unknown_length_that_runs_past_the_buffer_is_malformed() {
    // field 99, wire 2, length 5, then only 2 bytes: a skip that trusted the length would read
    // past the message (and, in a stream, into the next one).
    let tail = [0xca, 0x06, 5, b'a', b'b'];
    assert_eq!(
        KadRequest::decode(&with_tail(&tail)),
        Err(HelloError::Malformed)
    );
    // And a length that overflows usize is caught before it is used.
    let tail = [
        0xca, 0x06, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01,
    ];
    assert_eq!(
        KadRequest::decode(&with_tail(&tail)),
        Err(HelloError::Malformed)
    );
}

#[test]
fn an_unknown_varint_that_is_not_terminated_is_malformed() {
    // A varint that never ends must not be skipped as if it had.
    let tail = [0xc8, 0x06, 0x80, 0x80, 0x80];
    assert_eq!(
        KadRequest::decode(&with_tail(&tail)),
        Err(HelloError::Malformed)
    );
}

#[test]
fn a_field_number_above_the_highest_version_one_defines_is_ignored() {
    // §16's clause has to hold at the boundary as well: field 15 is the highest in Query's
    // table, so 16 upwards is "a field we do not know".
    // field 16 needs a two-byte key: (16 << 3) = 128 = 0x80 0x01.
    let tail = [0x80, 0x01, 0x01];
    assert_eq!(decoded(&with_tail(&tail)), decoded(PROTOC));
    // The largest field number protobuf allows, wire 0.
    let tail = [0xf8, 0xff, 0xff, 0xff, 0x0f, 0x01];
    assert_eq!(decoded(&with_tail(&tail)), decoded(PROTOC));
}

#[test]
fn an_unknown_field_inside_the_search_submessage_is_ignored_too() {
    // The submessage has its OWN decoder (`Query::decode`), so a test that only appends to the
    // outer message never exercises it. Layout: index 22 is the `22` key, 23 the length `0x14`,
    // 24..44 the twenty-byte body — insert an unknown field at the body's end and fix the length.
    assert_eq!(PROTOC.len(), 44);
    assert_eq!(PROTOC[22], 0x22, "the search field's key");
    assert_eq!(PROTOC[23], 0x14, "the submessage's length byte");
    let mut v = Vec::new();
    v.extend_from_slice(&PROTOC[..23]);
    v.push(0x14 + 3); // new submessage length
    v.extend_from_slice(&PROTOC[24..44]);
    v.extend_from_slice(&[0xc8, 0x06, 0x2a]); // field 99, wire 0
    let q = decoded(&v);
    assert_eq!(
        q.encode(),
        PROTOC,
        "the submessage's unknown field is dropped"
    );
    assert_eq!(
        q.search.as_ref().map(|s| s.all.len()),
        Some(2),
        "and the known fields still land"
    );
}

#[test]
fn a_fixed64_field_that_runs_past_the_buffer_is_malformed() {
    // Wire type 1 is eight bytes with no length prefix, so the only guard is a bounds check.
    let tail = [0xc9, 0x06, 1, 2, 3, 4]; // field 99, wire 1, four bytes only
    assert_eq!(
        KadRequest::decode(&with_tail(&tail)),
        Err(HelloError::Malformed)
    );
    // Eight bytes is fine.
    let ok = [0xc9, 0x06, 1, 2, 3, 4, 5, 6, 7, 8];
    assert_eq!(decoded(&with_tail(&ok)), decoded(PROTOC));
    // And a fixed32 needs four.
    let short = [0xcd, 0x06, 1, 2];
    assert_eq!(
        KadRequest::decode(&with_tail(&short)),
        Err(HelloError::Malformed)
    );
}
