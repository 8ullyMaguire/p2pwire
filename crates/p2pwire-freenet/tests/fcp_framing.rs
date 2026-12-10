//! FCP 2.0 framing: where the length field comes from, what a leading blank line costs, and
//! what a mixture of line endings is.
//!
//! The encoder owns the length field — a caller that sets one by hand is overridden, because a
//! disagreement between the declared length and the payload desynchronises the peer.

use p2pwire_freenet::{client_hello, FcpError, Message, MAX_PAYLOAD};

#[test]
fn the_encoder_names_the_length_field_itself() {
    let m = Message::new("ClientGet").with_payload(vec![1, 2, 3]);
    let wire = m.encode();
    let text = std::str::from_utf8(&wire).expect("text");
    assert!(
        text.contains("DataLength=3\nData\n"),
        "the default length field is DataLength: {text:?}"
    );
    let (back, used) = Message::decode(&wire).expect("decode");
    assert_eq!(used, wire.len());
    assert_eq!(back.payload, vec![1, 2, 3]);
    assert_eq!(back.length_field.as_deref(), Some("DataLength"));
}

#[test]
fn a_hand_written_length_field_is_overridden() {
    let m = Message::new("ClientGet")
        .field("DataLength", "999")
        .field("Get.DataLength", "999")
        .with_payload(vec![7; 3]);
    let text = String::from_utf8(m.encode()).expect("text");
    assert!(
        !text.contains("999"),
        "no caller-supplied length reaches the wire: {text:?}"
    );
    assert!(text.contains("DataLength=3\n"));
}

#[test]
fn a_leading_blank_line_belongs_to_no_message() {
    let mut buf = b"\r\n".to_vec();
    buf.extend_from_slice(&client_hello("my-client", "2.0").encode());
    let (m, used) = Message::decode(&buf).expect("decode");
    assert_eq!(m.name, "ClientHello");
    assert_eq!(
        used,
        buf.len(),
        "the CRLF is consumed with the message, at two bytes"
    );
}

#[test]
fn two_messages_back_to_back_are_split_on_the_count() {
    let a = client_hello("a", "2.0").encode();
    let b = Message::new("ClientPut").with_payload(vec![9; 5]).encode();
    let mut buf = a.clone();
    buf.extend_from_slice(&b);

    let (first, used) = Message::decode(&buf).expect("first");
    assert_eq!(first.name, "ClientHello");
    assert_eq!(used, a.len());
    let (second, used2) = Message::decode(&buf[used..]).expect("second");
    assert_eq!(second.name, "ClientPut");
    assert_eq!(second.payload, vec![9; 5]);
    assert_eq!(used + used2, buf.len());
}

#[test]
fn a_mixed_message_is_refused_and_a_consistent_one_is_not() {
    assert_eq!(
        Message::decode(b"ClientHello\r\nFoo=bar\nEndMessage\r\n").map(|_| ()),
        Err(FcpError::MixedLineEndings)
    );
    let (m, _) = Message::decode(b"ClientHello\r\nFoo=bar\r\nEndMessage\r\n").expect("CRLF");
    assert_eq!(m.get("Foo"), Some("bar"));
    let (m, _) = Message::decode(b"ClientHello\nFoo=bar\nEndMessage\n").expect("LF");
    assert_eq!(m.get("Foo"), Some("bar"));
}

#[test]
fn a_declared_length_past_the_cap_is_refused_before_the_bytes_arrive() {
    let head = format!("ClientPut\nDataLength={}\nData\n", MAX_PAYLOAD + 1);
    assert_eq!(
        Message::decode(head.as_bytes()).map(|_| ()),
        Err(FcpError::PayloadTooLarge(MAX_PAYLOAD + 1)),
        "the cap is checked before the payload, so a peer cannot make us buffer it"
    );
    let head = format!("ClientPut\nDataLength={}\nData\n", MAX_PAYLOAD);
    assert!(
        matches!(
            Message::decode(head.as_bytes()),
            Err(FcpError::ShortPayload { .. })
        ),
        "at the cap the length is legal and only the bytes are missing"
    );
}

#[test]
fn a_payload_with_no_length_field_still_names_one() {
    // The fields are public, so a caller can build this state directly and bypass
    // `with_payload`. The encoder still has to write a length the peer's parser looks for.
    let m = Message {
        name: "ClientPut".to_string(),
        fields: vec![("URI".to_string(), "KSK@x".to_string())],
        payload: vec![4, 5],
        length_field: None,
    };
    let text = String::from_utf8(m.encode()).expect("text");
    assert!(
        text.contains("DataLength=2\nData\n"),
        "the default name, not a misspelling: {text:?}"
    );
}
