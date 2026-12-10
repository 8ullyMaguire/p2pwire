//! The BEP header's exact bytes, and the device ID's printed form.
//!
//! A Header is a two-field protobuf: `type` at field 1 and `compression` at field 2, both varints,
//! with the proto3 default (`compression = 0`) omitted. Every one of those clauses is invisible to
//! a round trip through this crate's own decoder — a compression written at field 3 still decodes
//! as "none" — so the bytes themselves are the only witness.

use p2pwire_syncthing::{
    device_id_string, parse_device_id, varint_encode, BepError, Compression, Message, MessageType,
    WIRE_VARINT,
};

fn message(kind: MessageType, compression: Compression, body: &[u8]) -> Message {
    Message {
        kind,
        compression,
        body: body.to_vec(),
    }
}

#[test]
fn a_ping_header_is_exactly_two_bytes() {
    let wire = message(MessageType::Ping, Compression::None, b"").encode();
    assert_eq!(
        wire,
        vec![2, 0, (1 << 3) | 0, 6],
        "length 2 little endian, then field 1 varint with value 6, and no compression field"
    );
    assert_eq!(
        Message::decode(&wire).expect("decode"),
        (message(MessageType::Ping, Compression::None, b""), 4)
    );
}

#[test]
fn a_compressed_message_carries_field_two() {
    let wire = message(MessageType::Index, Compression::Lz4, b"\x01\x02").encode();
    let mut want = vec![4, 0, (1 << 3) | WIRE_VARINT, 1, (2 << 3) | WIRE_VARINT, 1];
    want.extend_from_slice(b"\x01\x02");
    assert_eq!(
        wire, want,
        "type at tag 0x08, compression at tag 0x10 — field two, not three"
    );
    let (back, used) = Message::decode(&wire).expect("decode");
    assert_eq!(back.kind, MessageType::Index);
    assert_eq!(back.compression, Compression::Lz4);
    assert_eq!(used, wire.len());
}

#[test]
fn a_wrong_wire_type_names_the_type_it_saw() {
    // Tag 0x0d is field 1 with wire type 5 (fixed32). The mask must report 5, not 1.
    let wire = vec![2, 0, 0x0d, 0];
    assert_eq!(
        Message::decode(&wire),
        Err(BepError::WrongWireType {
            field: 1,
            got: 5,
            want: WIRE_VARINT,
        })
    );
}

#[test]
fn an_unknown_field_does_not_change_the_kind() {
    // Field 1 = Index (1) — deliberately not the kind the mutant would substitute — then field 3
    // with a value. A decoder that knows this schema must skip it, not treat it as anything.
    let mut header = vec![(1 << 3) | WIRE_VARINT];
    header.extend_from_slice(&varint_encode(1));
    header.push((3 << 3) | WIRE_VARINT);
    header.extend_from_slice(&varint_encode(0));
    let mut wire = vec![header.len() as u8, 0];
    wire.extend_from_slice(&header);
    let (back, _) = Message::decode(&wire).expect("decode");
    assert_eq!(back.kind, MessageType::Index, "still an index");
    assert_eq!(back.compression, Compression::None);
}

#[test]
fn the_published_device_id_is_reproduced_not_just_accepted() {
    // Syncthing's documented example. Parsing it exercises the decoders; *producing* it from the
    // same bytes is what pins base32, the check characters and the grouping together.
    const ID: &str = "QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU";
    let cert = parse_device_id(ID).expect("the published id parses");
    assert_eq!(
        device_id_string(&cert),
        ID,
        "the crate must generate the published id from its own bytes"
    );
}
