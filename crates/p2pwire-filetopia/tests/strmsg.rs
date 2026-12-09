//! The non-packet string channel: a chunk whose first three bytes are `STR`.
//!
//! `ConnectionManager.isStringData(byte[])` copies the first three bytes into a new array,
//! decodes them as UTF-8 and returns `s.equals("STR")`. So after the greeting a chunk is either
//! a framed packet or a string message, and the discriminator is a three-byte **prefix**, not a
//! type field:
//!
//! ```text
//! byte[] b = new byte[3];
//! System.arraycopy(data, 0, b, 0, 3);
//! return new String(b, UTF-8).equals("STR");
//! ```
//!
//! Two consequences are load-bearing. `arraycopy` with length 3 throws
//! `ArrayIndexOutOfBoundsException` for a chunk shorter than three bytes, so short data is an
//! error in the client, not a `false`. And the check looks at three bytes only: a **framed
//! packet** whose first three bytes happen to be `53 54 52` would be taken for a string message
//! and never reach the reader.

use p2pwire_filetopia::strmsg::{build, is_string_data, parse, StrMsgError, TAG};

#[test]
fn the_tag_is_the_three_ascii_bytes_of_str() {
    assert_eq!(TAG, b"STR");
    assert_eq!(TAG, &[0x53, 0x54, 0x52]);
}

#[test]
fn a_chunk_is_a_string_message_only_when_it_starts_with_the_tag() {
    assert!(is_string_data(b"STR").expect("3 bytes"));
    assert!(is_string_data(b"STRhello there").expect("long"));
    assert!(!is_string_data(b"str").expect("lowercase is not the tag"));
    assert!(is_string_data(b"STRX").expect("tag"), "the tag plus anything, including one more byte");
    assert!(!is_string_data(b"TESThello").expect("an offset zero match only"));
    assert!(!is_string_data(b"  STRhello").expect("not at the start"));
}

#[test]
fn a_chunk_shorter_than_three_bytes_throws_in_the_client_and_is_an_error_here() {
    // `System.arraycopy(data, 0, b, 0, 3)` throws when `data` has fewer than three bytes.
    for short in [&b""[..], &b"S"[..], &b"ST"[..]] {
        assert!(matches!(is_string_data(short), Err(StrMsgError::TooShort { .. })), "{short:?}");
    }
    assert!(is_string_data(b"STR").is_ok(), "exactly three is enough");
}

#[test]
fn a_message_round_trips_through_build_and_parse() {
    for text in ["", "hello", "a longer message with spaces", "ünïcode"] {
        let wire = build(text);
        assert!(is_string_data(&wire).expect("built"));
        assert_eq!(parse(&wire).expect("parse").expect("is a message"), text, "{text}");
    }
}

#[test]
fn a_packet_is_not_a_string_message() {
    use p2pwire_filetopia::header::HeaderType;
    use p2pwire_filetopia::session::Session;
    let mut s = Session::new(b"0123456789abcdef").expect("s");
    let pkt = s.write(HeaderType::ReqSmall, b"x").expect("write");
    // A Filetopia packet starts with the protocol revision, 4, so it cannot be mistaken here.
    assert_eq!(pkt[0], 4);
    assert!(!is_string_data(&pkt).expect("long enough"));
    assert_eq!(parse(&pkt).expect("not a message"), None);
}

#[test]
fn a_non_message_chunk_parses_to_none_rather_than_an_error() {
    assert_eq!(parse(b"not a message").expect("ok"), None);
}
