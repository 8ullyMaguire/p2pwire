//! Two rules `encode` and `get` can break without breaking any round trip.
//!
//! `get("NI")` must not answer for a parameter called `NIF`: ADC names are matched whole, and a
//! prefix match turns every similarly-named field into the one you asked for. And every header
//! value is escaped on the wire — an sid is a base32 string in practice, but the encoder's job is
//! to write a parameter, and a parameter may not contain a space or a newline raw.

use p2pwire_dc::adc::{Kind, Message};

fn msg(named: Vec<(&str, &str)>) -> Message {
    Message {
        kind: Kind::Broadcast,
        command: "INF".into(),
        sid: None,
        target: None,
        cid: None,
        features: Vec::new(),
        fields: Vec::new(),
        positional: Vec::new(),
        named: named
            .into_iter()
            .map(|(n, v)| (n.to_string(), v.to_string()))
            .collect(),
    }
}

#[test]
fn a_name_is_matched_whole() {
    let m = msg(vec![("NIF", "1"), ("NID", "2")]);
    assert_eq!(m.get("NIF"), Some("1"));
    assert_eq!(m.get("NID"), Some("2"));
    assert_eq!(m.get("NI"), None, "NIF is not NI");
    assert!(!m.has("NI"), "nor is it present");
    assert!(!m.has("N"));
}

#[test]
fn a_bare_name_is_present_with_an_empty_value() {
    let m = msg(vec![("NI", "")]);
    assert!(m.has("NI"));
    assert_eq!(m.get("NI"), Some(""), "present, and empty");
    assert!(!m.has("NIF"));
}

#[test]
fn a_header_value_is_escaped_on_the_wire() {
    let mut m = msg(Vec::new());
    m.sid = Some("a b\nc".into());
    let wire = m.encode();
    assert_eq!(
        wire,
        b"BINF a\\sb\\nc\n".to_vec(),
        "section 3.1: a space is backslash s, a newline is backslash n, and neither can end the line"
    );
    // And it comes back as it went in, so the escape is lossless.
    let (back, _) = Message::parse(&wire).expect("parse");
    assert_eq!(back.sid.as_deref(), Some("a b\nc"));
}

#[test]
fn the_target_and_the_source_are_separate_parameters() {
    // A target_sid belongs to D and E only; a broadcast has an sid and nothing else, so the pair
    // is exercised on the kind that carries both.
    let mut m = msg(Vec::new());
    m.kind = Kind::Echo;
    m.command = "MSG".into();
    m.sid = Some("AAAA".into());
    m.target = Some("BBBB".into());
    assert_eq!(m.encode(), b"EMSG AAAA BBBB\n".to_vec());
    let (back, _) = Message::parse(&m.encode()).expect("parse");
    assert_eq!(back.sid.as_deref(), Some("AAAA"), "the source is first");
    assert_eq!(back.target.as_deref(), Some("BBBB"), "the target is second");
}

#[test]
fn an_empty_named_value_is_written_bare() {
    let m = msg(vec![("NI", "")]);
    assert_eq!(m.encode(), b"BINF NI\n".to_vec(), "not NI:");
    let m = msg(vec![("NIF", "1")]);
    assert_eq!(m.encode(), b"BINF NIF:1\n".to_vec());
    let m = msg(vec![("NIF", "a b")]);
    assert_eq!(
        m.encode(),
        b"BINF NIF:a\\sb\n".to_vec(),
        "values are escaped too"
    );
}
