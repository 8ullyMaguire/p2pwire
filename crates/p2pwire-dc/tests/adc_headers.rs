//! Which header fields a kind carries, and how a parameter becomes a name.
//!
//! §3.2 gives `my_sid` to B, D, E, F and H, `target_sid` to D and E only, and a feature
//! list to F only. A parameter is a name (2 to 4 uppercase alphanumerics) and an optional
//! value introduced by `:`.

use p2pwire_dc::adc::{AdcError, Kind, Message};

fn one(wire: &[u8]) -> Message {
    Message::parse(wire).expect("parse").0
}

#[test]
fn a_broadcast_treats_a_signed_word_as_a_parameter() {
    // `+NI` on a broadcast is not a feature (commands are uppercase on the wire): only F carries a feature list, so the signed
    // word falls through to the parameters and stays positional.
    let m = one(b"BHAI abc +NI\n");
    assert_eq!(m.kind, Kind::Broadcast);
    assert_eq!(m.sid.as_deref(), Some("abc"));
    assert!(m.features.is_empty(), "a broadcast has no feature list");
    assert_eq!(m.positional, vec!["+NI".to_string()]);
}

#[test]
fn the_fifth_byte_must_be_a_space() {
    // Five bytes and no separator: the command word is complete but nothing may follow it.
    assert!(matches!(
        Message::parse(b"BHAIL\n"),
        Err(AdcError::BadCommand)
    ));
}

#[test]
fn a_bare_sign_is_not_a_feature() {
    // A feature is a sign and a name; a sign alone is a positional parameter.
    let m = one(b"FHAI abc +\n");
    assert_eq!(m.kind, Kind::Feature);
    assert!(m.features.is_empty());
    assert_eq!(m.positional, vec!["+".to_string()]);
}

#[test]
fn a_five_character_run_is_positional() {
    // `parameter_name` is 2 to 4 characters, so a five-letter word is a value, not a name.
    let m = one(b"CHAI ABCDE\n");
    assert!(m.named.is_empty());
    assert_eq!(m.positional, vec!["ABCDE".to_string()]);
}

#[test]
fn an_empty_value_is_written_bare() {
    // `NI` alone means "no information"; `NI:` would be a parameter whose value is the empty
    // string, which is a different thing.
    let m = one(b"IINF NI\n");
    assert!(m.has("NI"));
    assert_eq!(m.get("NI"), Some(""));
    assert_eq!(m.encode(), b"IINF NI\n");
}

#[test]
fn a_parameter_is_found_by_its_whole_name() {
    let m = one(b"IINF NICK:bob\n");
    assert_eq!(m.get("NICK"), Some("bob"));
    assert!(!m.has("NI"), "NI is not a prefix of NICK for lookup");
    assert!(!m.has("N"));
}

#[test]
fn the_kind_table_is_a_bijection() {
    for (letter, kind) in [
        (b'B', Kind::Broadcast),
        (b'C', Kind::Client),
        (b'D', Kind::Direct),
        (b'E', Kind::Echo),
        (b'F', Kind::Feature),
        (b'H', Kind::Hub),
        (b'I', Kind::Info),
        (b'U', Kind::Udp),
    ] {
        assert_eq!(Kind::from_letter(letter), Some(kind));
        assert_eq!(kind.letter(), letter);
    }
    for letter in [b'A', b'G', b'J', b'Z', b'0', b' '] {
        assert_eq!(Kind::from_letter(letter), None, "{}", letter as char);
    }
}
