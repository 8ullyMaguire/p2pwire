//! Two handshake rules that had no test: a line whose colon is its FIRST byte has no
//! name, and it must be an error rather than an header with an empty name.

use p2pwire_gnutella::handshake::{Handshake, Parsed};
use p2pwire_gnutella::GnuError;

#[test]
fn a_line_beginning_with_a_colon_has_no_header_name() {
    let msg = b"GNUTELLA CONNECT/0.6\r\n: value\r\n\r\n";
    assert!(
        matches!(Handshake::parse(msg), Err(GnuError::BadHeader(_))),
        "an empty name is not a header: {:?}",
        Handshake::parse(msg)
    );
}

#[test]
fn a_line_with_no_colon_at_all_is_a_bad_header() {
    let msg = b"GNUTELLA CONNECT/0.6\r\nnocolon\r\n\r\n";
    assert!(matches!(Handshake::parse(msg), Err(GnuError::BadHeader(_))));
}

#[test]
fn the_well_formed_handshake_still_parses() {
    let msg = b"GNUTELLA CONNECT/0.6\r\nUser-Agent: p2pwire\r\n\r\n";
    let Parsed::Complete(h, used) = Handshake::parse(msg).expect("valid") else {
        panic!("a complete message is Complete");
    };
    assert_eq!(h.headers.get("User-Agent"), Some("p2pwire"));
    assert_eq!(used, msg.len());
}
