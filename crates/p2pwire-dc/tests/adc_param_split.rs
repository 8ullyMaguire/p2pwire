//! The name/positional split, from three mutants that survived `adc_codec`.
//!
//! ADC's rule (as the module documents it): the name is the leading run of uppercase
//! letters and digits, a value may follow it after `:`, and a bare word that does not
//! look like a name is positional.

use p2pwire_dc::adc;

fn parse(line: &str) -> adc::Message {
    let mut b = line.as_bytes().to_vec();
    b.push(b'\n');
    adc::Message::parse(&b).expect("parses").0
}

#[test]
fn a_lowercase_letter_ends_the_name_rather_than_extending_it() {
    // With `is_ascii_alphanumeric` this would be one name `NIx` with no value, and any
    // peer reading it would look for a field that does not exist.
    let m = parse("BINF ABCDEF 0123 NIx");
    assert_eq!(
        m.named,
        vec![("0123".to_string(), String::new()), ("NI".to_string(), "x".to_string())]
    );
}

#[test]
fn the_leading_run_of_capitals_and_digits_is_the_whole_name() {
    let m = parse("BINF ABCDEF 0123 NI");
    assert_eq!(
        m.named,
        vec![("0123".to_string(), String::new()), ("NI".to_string(), String::new())],
        "a name with no colon is legal and means no information"
    );
    assert!(m.positional.is_empty(), "nothing here is positional");
}

#[test]
fn a_bare_word_after_a_named_field_is_an_error_not_a_silent_positional() {
    // This is what `seen_named` is for: once the named region has begun, a word that
    // cannot be a name cannot become an anonymous parameter either.
    let mut b = b"BINF ABCDEF 0123 NI x".to_vec();
    b.push(b'\n');
    assert!(
        matches!(adc::Message::parse(&b), Err(adc::AdcError::EmptyName)),
        "a lowercase word in the named region has no name"
    );
}

#[test]
fn before_any_name_a_bare_word_is_positional() {
    let m = parse("BMSG ABCDEF Nil value");
    assert_eq!(m.positional, vec!["Nil".to_string(), "value".to_string()]);
    assert!(m.named.is_empty());
}
