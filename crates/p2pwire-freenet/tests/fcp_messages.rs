//! Freenet's FCPv2: the message syntax, the field parser and the payload handshake.
//!
//! The spec is <https://github.com/hyphanet/wiki/wiki/FCPv2>; the message names below were
//! taken from `fred`'s own `FCPMessage.create()` (hyphanet/fred,
//! `src/freenet/clients/fcp/FCPMessage.java`), which is the authority on what a node will accept.
//!
//! # The syntax, and the three details that break implementations
//!
//! A message is a name line, then zero or more `Key=Value` lines, then either `EndMessage` or -
//! when a binary payload follows - a `DataLength` field and a `Data` line, with the payload
//! after it:
//!
//! ```text
//! ClientGet
//! Identifier=abc
//! URI=CHK@...
//! ReturnType=disk
//! EndMessage
//! ```
//!
//! 1. **Keys are case-sensitive.** "identity" is not "Identity". A parser that lowercases them
//!    silently accepts messages a node would reject.
//! 2. **A message ends at `EndMessage` or `Data`, never at a blank line.** Blank lines between
//!    messages are ignored, so treating one as a terminator desynchronises the stream.
//! 3. **A payload is not a line.** After `Data` comes exactly `DataLength` raw bytes, which may
//!    contain LF, CR, `EndMessage` and anything else. Reading the payload line-at-a-time is the
//!    classic way to corrupt a binary insert.

use p2pwire_freenet::*;

// ---------------------------------------------------------------------------
// the message syntax
// ---------------------------------------------------------------------------

#[test]
fn a_message_without_a_payload_ends_at_endmessage() {
    let msg = Message::new("ClientHello")
        .field("Name", "p2pwire")
        .field("ExpectedVersion", "2.0");
    assert_eq!(
        msg.encode(),
        b"ClientHello\nName=p2pwire\nExpectedVersion=2.0\nEndMessage\n".to_vec()
    );
}

#[test]
fn a_message_with_a_payload_ends_at_a_data_line_and_then_raw_bytes() {
    let msg = Message::new("ClientPut")
        .field("Identifier", "x")
        .with_payload(b"hello".to_vec());
    let wire = msg.encode();
    assert_eq!(
        &wire[..],
        b"ClientPut\nIdentifier=x\nDataLength=5\nData\nhello".as_slice(),
        "the payload follows the Data line with no trailing newline"
    );
}

#[test]
fn the_data_length_field_is_written_by_the_encoder_not_by_the_caller() {
    // A caller cannot set DataLength by hand: if it could, it would eventually disagree with the
    // payload and the peer would read the wrong number of bytes.
    let msg = Message::new("ClientPut").with_payload(vec![0xff; 300]);
    let wire = msg.encode();
    let text = String::from_utf8_lossy(&wire[..wire.len() - 300]).to_string();
    assert!(text.contains("DataLength=300"), "got: {text}");
}

#[test]
fn a_payload_containing_endmessage_and_newlines_survives_round_trip() {
    // The trap: a binary payload can contain the terminator and line endings. It must be
    // read by length, not by scanning for a line.
    let payload = b"EndMessage\nData\n\r\n\x00\xffEndMessage".to_vec();
    let msg = Message::new("ClientPut").with_payload(payload.clone());
    let wire = msg.encode();
    let (back, used) = Message::decode(&wire).expect("decodes");
    assert_eq!(back.payload, payload, "the payload must come back verbatim");
    assert_eq!(used, wire.len());
}

#[test]
fn a_field_value_may_contain_an_equals_sign() {
    // URIs and base64 keys routinely contain '='. Splitting on the FIRST '=' is the only correct
    // reading; splitting on the last one, or all of them, truncates the value.
    let wire = b"ClientGet\nURI=CHK@abc==\nEndMessage\n".to_vec();
    let (msg, _) = Message::decode(&wire).unwrap();
    assert_eq!(msg.get("URI"), Some("CHK@abc=="));
}

#[test]
fn a_field_key_is_case_sensitive() {
    // "identity" is not "Identity": the spec says the keys are case-sensitive, so a lookup is
    // exact and a lowercase key must not match.
    let wire = b"Message\nIdentity=up\nEndMessage\n".to_vec();
    let (msg, _) = Message::decode(&wire).unwrap();
    assert_eq!(msg.get("Identity"), Some("up"));
    assert_eq!(msg.get("identity"), None, "keys are case-sensitive");
}

#[test]
fn blank_lines_between_messages_are_ignored() {
    // "Blank lines between messages are ignored." A parser that stopped at the blank line would
    // desynchronise; one that treated it as a message terminator would return a bogus message.
    let wire = b"\n\nClientHello\nName=x\nEndMessage\n\n".to_vec();
    let (msg, used) = Message::decode(&wire).unwrap();
    assert_eq!(msg.name, "ClientHello");
    // The leading blanks are skipped; the message ends at EndMessage's newline. The trailing
    // blank line is left unconsumed for the next decode, which skips it - so `used` is the
    // buffer length minus that trailing newline, not the whole buffer.
    assert_eq!(used, wire.len() - 1, "one trailing blank line remains");
    assert_eq!(&wire[used..], b"\n");
    // And a decode of only blank lines is an error, not an empty message: there is nothing there.
    assert_eq!(
        Message::decode(&wire[used..]),
        Err(FcpError::MissingTerminator)
    );
}

#[test]
fn a_crlf_message_is_accepted() {
    // "Lines can be terminated with LF or CRLF, but not a mixture of both." A CRLF stream must
    // parse; the field values must not carry the CR.
    let wire = b"ClientHello\r\nName=x\r\nEndMessage\r\n".to_vec();
    let (msg, _) = Message::decode(&wire).unwrap();
    assert_eq!(msg.name, "ClientHello");
    assert_eq!(
        msg.get("Name"),
        Some("x"),
        "the CR must be stripped from the value"
    );
}

#[test]
fn a_mixed_lf_and_crlf_stream_is_refused() {
    // The spec forbids mixing, and a mixture is a symptom of two writers on one socket - which
    // means the stream is not what the parser thinks it is.
    let wire = b"ClientHello\r\nName=x\nEndMessage\n".to_vec();
    assert!(Message::decode(&wire).is_err());
}

#[test]
fn a_message_with_neither_endmessage_nor_data_is_an_error() {
    // An unterminated message must not be silently accepted, or a truncated stream would look
    // like a complete message with missing fields.
    let wire = b"ClientHello\nName=x\n".to_vec();
    assert!(Message::decode(&wire).is_err());
}

#[test]
fn decoding_returns_the_consumed_length_for_pipelined_messages() {
    // "Multiple messages can be sent in either direction in pipelined fashion."
    let a = Message::new("Ping").field("Identifier", "1");
    let b = Message::new("Ping").field("Identifier", "2");
    let mut stream = a.encode();
    let a_len = stream.len();
    stream.extend_from_slice(&b.encode());
    let (first, used) = Message::decode(&stream).unwrap();
    assert_eq!(used, a_len);
    assert_eq!(first.get("Identifier"), Some("1"));
    let (second, _) = Message::decode(&stream[used..]).unwrap();
    assert_eq!(second.get("Identifier"), Some("2"));
}

// ---------------------------------------------------------------------------
// the messages a client actually sends
// ---------------------------------------------------------------------------

#[test]
fn the_message_names_are_the_ones_fred_dispatches_on() {
    // Taken from FCPMessage.create() in hyphanet/fred. A typo here is a message a node drops
    // without explanation, so the names are asserted rather than trusted.
    for name in [
        "ClientHello",
        "ClientGet",
        "ClientPut",
        "ClientPutComplexDir",
        "ClientPutDiskDir",
        "GenerateSSK",
        "GetNode",
        "GetConfig",
        "GetRequestStatus",
        "ListPersistentRequests",
        "ModifyPersistentRequest",
        "RemovePersistentRequest",
        "SubscribeUSK",
        "UnsubscribeUSK",
        "TestDDARequest",
        "Shutdown",
    ] {
        assert!(
            KNOWN_CLIENT_MESSAGES.contains(&name),
            "{name} must be a known client message"
        );
    }
    for name in ["NodeHello", "ProtocolError", "PersistentGet", "PersistentPut", "ConfigData"] {
        assert!(
            KNOWN_NODE_MESSAGES.contains(&name),
            "{name} must be a known node message"
        );
    }
}

#[test]
fn a_client_hello_names_the_client_and_the_protocol_version() {
    // The first message on every connection. The node replies NodeHello or ProtocolError, so
    // getting the name or the version field wrong means the connection never starts.
    let hello = client_hello("p2pwire", "0.1.0");
    assert_eq!(hello.name, "ClientHello");
    assert_eq!(hello.get("Name"), Some("p2pwire"));
    assert_eq!(
        hello.get("ExpectedVersion"),
        Some("2.0"),
        "the FCP protocol version, not this crate's version"
    );
}

#[test]
fn a_client_get_carries_its_identifier_uri_and_return_type() {
    let get = client_get("req-1", "CHK@abc", ReturnType::Disk);
    assert_eq!(get.name, "ClientGet");
    assert_eq!(get.get("Identifier"), Some("req-1"));
    assert_eq!(get.get("URI"), Some("CHK@abc"));
    assert_eq!(get.get("ReturnType"), Some("disk"));
    // The spec's priority table: no explicit ReturnType defaults to 5, disk to 4, direct to 2.
    assert_eq!(get.get("PriorityClass"), Some("4"));
}

#[test]
fn the_return_types_are_the_three_the_spec_names_and_their_priorities() {
    for (rt, wire, prio) in [
        (ReturnType::None, "none", "5"),
        (ReturnType::Disk, "disk", "4"),
        (ReturnType::Direct, "direct", "2"),
    ] {
        assert_eq!(rt.as_str(), wire);
        assert_eq!(rt.default_priority(), prio, "{wire} default priority");
    }
}

// ---------------------------------------------------------------------------
// the payload handshake
// ---------------------------------------------------------------------------

#[test]
fn a_node_can_stream_a_file_in_chunks_with_file_n_data_length() {
    // A large get arrives as PersistentGet with File.N.DataLength fields, then a Data line and
    // the block, repeatedly. The length field name is per-chunk, which is why a client that
    // looks only for "DataLength" never sees the payload.
    let msg = Message::new("PersistentGet")
        .field("Identifier", "req-1")
        .field("File.0.DataLength", "4")
        .with_payload(b"abcd".to_vec());
    let wire = msg.encode();
    // The encoder must not also write a bare DataLength when File.N.DataLength is present, or
    // the node sees two conflicting lengths.
    let text = String::from_utf8_lossy(&wire[..]);
    assert_eq!(
        text.matches("DataLength").count(),
        1,
        "exactly one length field: {text}"
    );
    let (back, _) = Message::decode(&wire).unwrap();
    assert_eq!(back.payload, b"abcd".to_vec());
    assert_eq!(back.get("File.0.DataLength"), Some("4"));
}

#[test]
fn a_declared_payload_longer_than_the_buffer_is_refused() {
    // A truncated payload must be an error, not a short read silently accepted as complete.
    let wire = b"ClientPut\nDataLength=10\nData\nabc".to_vec();
    assert!(Message::decode(&wire).is_err());
}

#[test]
fn a_declared_payload_above_the_cap_is_refused_before_allocating() {
    let wire = b"ClientPut\nDataLength=999999999\nData\n".to_vec();
    assert!(Message::decode(&wire).is_err());
}

// ---------------------------------------------------------------------------
// the node's replies
// ---------------------------------------------------------------------------

#[test]
fn a_node_hello_reports_the_protocol_version_and_the_node_build() {
    // The reply to ClientHello. Its presence is the connection's success signal.
    let wire = b"NodeHello\nFCPVersion=2.0\nVersion=0.7.5\nRevision=1497\nEndMessage\n".to_vec();
    let (msg, _) = Message::decode(&wire).unwrap();
    assert_eq!(msg.name, "NodeHello");
    assert_eq!(msg.get("FCPVersion"), Some("2.0"));
    assert_eq!(msg.get("Version"), Some("0.7.5"));
}

#[test]
fn a_protocol_error_carries_a_code_and_a_description() {
    let wire = b"ProtocolError\nCode=25\nCodeDescription=UnknownMessageName\nEndMessage\n".to_vec();
    let (msg, _) = Message::decode(&wire).unwrap();
    assert_eq!(msg.name, "ProtocolError");
    assert_eq!(msg.get("Code"), Some("25"));
    assert_eq!(msg.get("CodeDescription"), Some("UnknownMessageName"));
}

#[test]
fn an_oversize_payload_is_refused_by_the_cap_not_by_the_length_check() {
    // Both refusals are errors, so `is_err()` cannot tell them apart - and with the cap removed
    // the length check catches the same input. The VARIANT is the observable difference, because
    // "too large to ever accept" and "not all here yet" mean different things to a caller: one is
    // fatal, the other means read more.
    let wire = b"ClientPut\nDataLength=999999999\nData\n".to_vec();
    assert_eq!(
        Message::decode(&wire),
        Err(FcpError::PayloadTooLarge(999_999_999)),
        "the cap must fire before the availability check"
    );
}

#[test]
fn a_payload_is_exactly_its_declared_length_even_when_more_bytes_follow() {
    // In a pipelined stream the next message's bytes follow immediately. A decoder that took
    // `buf[pos..]` would swallow them into the payload and lose the rest of the stream.
    let msg = Message::new("ClientPut").with_payload(b"abcd".to_vec());
    let mut stream = msg.encode();
    stream.extend_from_slice(b"Ping\nIdentifier=2\nEndMessage\n");

    let (first, used) = Message::decode(&stream).unwrap();
    assert_eq!(first.payload, b"abcd".to_vec(), "exactly four bytes");
    assert_eq!(&stream[used..], b"Ping\nIdentifier=2\nEndMessage\n");

    let (second, _) = Message::decode(&stream[used..]).unwrap();
    assert_eq!(second.name, "Ping");
    assert_eq!(second.get("Identifier"), Some("2"));
}

#[test]
fn an_explicitly_empty_payload_still_ends_at_a_data_line() {
    // A message whose payload is empty but which announced a length must write `DataLength=0`
    // and `Data`, not `EndMessage`: the receiving parser is reading for a payload because the
    // length field was promised, and EndMessage there is a different message type.
    let mut msg = Message::new("ClientPut").with_payload(Vec::new());
    msg.length_field = Some("DataLength".to_string());
    let wire = msg.encode();
    assert_eq!(wire, b"ClientPut\nDataLength=0\nData\n".to_vec());
    let (back, used) = Message::decode(&wire).unwrap();
    assert!(back.payload.is_empty());
    assert_eq!(used, wire.len());
}
