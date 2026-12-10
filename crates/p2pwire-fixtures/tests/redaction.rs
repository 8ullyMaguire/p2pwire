//! The redaction policy, tested as policy: every assertion below is a way the crate
//! could publish something that belongs to a real peer, or destroy something that
//! does not belong to one.
//!
//! `MIN_NAME`, the text test and the crypto-record rules are all measured decisions
//! recorded in the source comments; a mutant that moves any of them is a bug that
//! reaches a public repository rather than a test failure, so each gets a case here.

use p2pwire_fixtures::{redact_line, MIN_NAME};

#[test]
fn an_address_becomes_documentation_space_and_keeps_its_port() {
    let line = r#"{"ev":"in","len":5,"src":"91.219.237.221:54321","buf":"0000000000"}"#;
    let (out, report) = redact_line(line);
    assert!(out.contains("192.0.2.1:54321"), "got {out}");
    assert!(!out.contains("91.219"), "the live address is gone");
    assert_eq!(report.addresses, 1);
}

#[test]
fn two_peers_never_collapse_into_one() {
    let line = r#"{"a":"10.0.0.1","b":"10.0.0.2","c":"10.0.0.3"}"#;
    let (out, report) = redact_line(line);
    assert_eq!(report.addresses, 3);
    for (n, want) in [(1, "192.0.2.1"), (2, "192.0.2.2"), (3, "192.0.2.3")] {
        assert!(out.contains(want), "peer {n} must be {want}: {out}");
    }
}

#[test]
fn the_documentation_range_holds_two_hundred_and_fifty_four_peers() {
    // 192.0.2.0/24 minus .0 and .255 is 254 usable hosts; the 255th peer wraps.
    let mut line = String::from("{");
    for n in 1..=255 {
        line.push_str(&format!(r#""p{n}":"10.0.{}.{}","#, n / 256, n % 256));
    }
    line.pop();
    line.push('}');
    let (out, report) = redact_line(&line);
    assert_eq!(report.addresses, 255);
    assert!(
        out.contains(r#""p254":"192.0.2.254""#),
        "the 254th host is the last"
    );
    assert!(
        out.contains(r#""p255":"192.0.2.1""#),
        "and the next wraps: {out}"
    );
}

#[test]
fn a_six_byte_name_is_a_name() {
    // "abcdef" is exactly MIN_NAME bytes and has lowercase letters.
    let body = "00".to_string() + &"616263646566".to_string() + "00";
    let line = format!(r#"{{"ev":"in","buf":"{body}"}}"#);
    let (out, report) = redact_line(&line);
    assert_eq!(report.names, 1, "MIN_NAME is {MIN_NAME}");
    assert!(out.contains("585858585858"), "got {out}");
    assert!(!out.contains("616263"), "the name is replaced, not kept");
}

#[test]
fn a_key_that_looks_printable_is_not_a_name() {
    // Six uppercase-or-digit bytes: printable, but no lowercase and no space, which is
    // what a KDF output looks like and what a typed name almost never does.
    let body = "414243444546";
    let line = format!(r#"{{"ev":"in","buf":"{body}"}}"#);
    let (out, report) = redact_line(&line);
    assert_eq!(report.names, 0, "a key is left alone");
    assert_eq!(out, line, "and the body is not even re-encoded");
}

#[test]
fn an_unmasked_body_keeps_its_own_spelling() {
    // Uppercase hex with nothing to mask must come back byte for byte; re-encoding it
    // would silently rewrite fixtures that reproduce captured calls.
    let line = r#"{"ev":"in","buf":"AABBCC"}"#;
    let (out, report) = redact_line(line);
    assert_eq!(out, line);
    assert!(report.is_empty());
}

#[test]
fn a_crypto_record_masks_in_but_never_out() {
    // `input` marks a crypto record. `in` is plaintext, `out` is the ciphertext or key
    // material the record exists to reproduce.
    let line = r#"{"ev":"call","input":"00","in":"616263646566","out":"616263646566"}"#;
    let (out, _) = redact_line(line);
    assert!(
        out.contains(r#""in":"585858585858""#),
        "plaintext is masked: {out}"
    );
    assert!(
        out.contains(r#""out":"616263646566""#),
        "ciphertext is untouched: {out}"
    );
}

#[test]
fn a_keyed_record_is_a_crypto_record_too() {
    // `key` is the other marker; without it this line's `buf` would be masked and the
    // captured call would stop reproducing.
    let line = r#"{"ev":"init","key":"00","buf":"616263646566"}"#;
    let (out, report) = redact_line(line);
    assert_eq!(out, line, "nothing to mask in a keyed record");
    assert!(report.is_empty());
}

#[test]
fn a_dotted_tail_is_not_an_address() {
    // Five components is not a dotted quad, and a leading dot means the digits belong to
    // something else -- neither may be rewritten into documentation space.
    let five = r#"{"x":"1.2.3.4.5"}"#;
    assert_eq!(redact_line(five).0, five);
    let leading = r#"{"x":".1.2.3.4"}"#;
    assert_eq!(redact_line(leading).0, leading);
}
