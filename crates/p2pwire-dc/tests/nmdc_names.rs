//! What a command name and an argument may not contain, on the encode side.

use p2pwire_dc::nmdc::Command;

#[test]
fn a_name_may_not_carry_a_dollar_a_bar_or_a_newline() {
    // `|` would end the command early and `$` would be read back as an escaped space, so a name
    // carrying either cannot round-trip: it is refused rather than sent.
    assert!(Command::new("$Foo", vec![]).encode().is_none());
    assert!(Command::new("Fo|o", vec![]).encode().is_none());
    assert!(Command::new("Fo\no", vec![]).encode().is_none());
    assert!(Command::new("", vec![]).encode().is_none());
    assert!(Command::new("Foo", vec![]).encode().is_some());
}

#[test]
fn an_argument_may_not_carry_a_dollar_a_bar_or_a_newline() {
    assert!(Command::new("Foo", vec!["a$b".into()]).encode().is_none());
    assert!(Command::new("Foo", vec!["a|b".into()]).encode().is_none());
    assert!(Command::new("Foo", vec!["a\nb".into()]).encode().is_none());
    // A space is escaped instead, and parses back to one argument.
    let encoded = Command::new("Foo", vec!["a b".into()])
        .encode()
        .expect("an argument with a space is legal");
    assert_eq!(encoded, "$Foo a$b|");
    let parsed = Command::parse(encoded.as_bytes()).unwrap().unwrap().0;
    assert_eq!(parsed.args, vec!["a b".to_string()]);
}
