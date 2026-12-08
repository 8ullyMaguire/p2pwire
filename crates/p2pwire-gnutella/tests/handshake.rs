//! The `GNUTELLA CONNECT/` handshake: a start line, RFC 822 headers, a blank line.
//!
//! Sources: `parse_major_minor` (`src/lib/parse.c:375`) and `header_append`
//! (`src/lib/header.c:477`) in gtk-gnutella, plus the two format strings that emit the
//! lines (`src/core/nodes.c:10187` for the request, `:7276` for the response).
//!
//! Four rules in `header_append` are easy to get wrong and each has a test here:
//!
//! * a blank line ends the block, and nothing else does;
//! * a line starting with a space **continues** the previous field, joined with a single
//!   space after its leading spaces are stripped;
//! * a repeated field is **comma-joined**, not overwritten and not kept twice;
//! * field lookup is case-insensitive, because gtk-gnutella keys its table with
//!   `ascii_strcase_hash` and compares with `ascii_strcase_eq`.

use p2pwire_gnutella::{GnuError, Handshake, Headers, Parsed, Start};

#[test]
fn a_connect_request_parses_its_version_and_headers() {
    let wire = b"GNUTELLA CONNECT/0.6\r\nUser-Agent: test/1.0\r\nX-Ultrapeer: True\r\n\r\n";
    let (h, used) = match Handshake::parse(wire).unwrap() {
        Parsed::Complete(h, n) => (h, n),
        Parsed::Incomplete => panic!("a whole block is not a partial one"),
    };
    assert_eq!(used, wire.len());
    assert_eq!(h.start, Start::Connect { major: 0, minor: 6 });
    assert_eq!(h.headers.get("User-Agent"), Some("test/1.0"));
    assert_eq!(h.headers.get("X-Ultrapeer"), Some("True"));
    assert_eq!(h.headers.len(), 2);
}

#[test]
fn the_request_line_is_exactly_what_gtk_gnutella_emits() {
    // `str_bprintf(..., "%s%d.%d\r\n", GNUTELLA_HELLO, proto_major, proto_minor)` with
    // `GNUTELLA_HELLO "GNUTELLA CONNECT/"`.
    assert_eq!(
        Handshake::connect(0, 6).encode(),
        b"GNUTELLA CONNECT/0.6\r\n\r\n".to_vec()
    );
}

#[test]
fn a_response_parses_its_code_and_reason() {
    let (h, _) = match Handshake::parse(b"GNUTELLA/0.6 200 OK\r\n\r\n").unwrap() {
        Parsed::Complete(h, n) => (h, n),
        Parsed::Incomplete => panic!("complete"),
    };
    assert_eq!(
        h.start,
        Start::Response { major: 0, minor: 6, code: 200, reason: "OK".to_string() }
    );
    assert_eq!(h.encode(), b"GNUTELLA/0.6 200 OK\r\n\r\n".to_vec());
}

#[test]
fn a_503_response_with_a_reason_keeps_the_whole_reason() {
    let wire = b"GNUTELLA/0.6 503 Network full\r\nX-Try-Ultrapeers: 1.2.3.4:6346\r\n\r\n";
    let h = match Handshake::parse(wire).unwrap() {
        Parsed::Complete(h, _) => h,
        Parsed::Incomplete => panic!("complete"),
    };
    match &h.start {
        Start::Response { code, reason, .. } => {
            assert_eq!(code, &503u16);
            assert_eq!(reason, "Network full", "spaces in the reason are part of it");
        }
        other => panic!("expected a response, got {other:?}"),
    }
    assert_eq!(h.headers.get("x-try-ultrapeers"), Some("1.2.3.4:6346"));
}

#[test]
fn an_unparsable_version_falls_back_to_0_4() {
    // `get_protocol_version`: if `parse_major_minor` fails, major 0 and minor 4.
    for line in [
        &b"GNUTELLA CONNECT/\r\n\r\n"[..],
        &b"GNUTELLA CONNECT/x\r\n\r\n"[..],
        &b"GNUTELLA CONNECT/4\r\n\r\n"[..],
    ] {
        let h = match Handshake::parse(line).unwrap() {
            Parsed::Complete(h, _) => h,
            Parsed::Incomplete => panic!("complete"),
        };
        assert_eq!(
            h.start,
            Start::Connect { major: 0, minor: 4 },
            "{} is not a version, so it is 0.4",
            String::from_utf8_lossy(line)
        );
    }
}

#[test]
fn header_names_are_case_insensitive() {
    let mut h = Headers::new();
    h.insert("X-Ultrapeer", "True");
    assert_eq!(h.get("x-ultrapeer"), Some("True"));
    assert_eq!(h.get("X-ULTRAPEER"), Some("True"));
    assert_eq!(h.get("X-Ultrapeer-Needed"), None, "prefix match is not a match");
}

#[test]
fn a_repeated_header_is_comma_joined() {
    // `add_header`: an existing field gets `", "` and the new text, per RFC 2616.
    let wire = b"GNUTELLA CONNECT/0.6\r\nUser-Agent: one\r\nUser-Agent: two\r\n\r\n";
    let h = match Handshake::parse(wire).unwrap() {
        Parsed::Complete(h, _) => h,
        Parsed::Incomplete => panic!("complete"),
    };
    assert_eq!(h.headers.get("User-Agent"), Some("one, two"));
    assert_eq!(h.headers.len(), 1, "one field, not two");
}

#[test]
fn a_continuation_line_joins_with_a_single_space() {
    // `header_append`: a leading space marks a continuation, its leading spaces are
    // stripped, and the text is appended to the previous field after one space.
    let wire = b"GNUTELLA CONNECT/0.6\r\nX-Long: first\r\n    second\r\n\tthird\r\n\r\n";
    let h = match Handshake::parse(wire).unwrap() {
        Parsed::Complete(h, _) => h,
        Parsed::Incomplete => panic!("complete"),
    };
    assert_eq!(h.headers.get("X-Long"), Some("first second third"));
}

#[test]
fn a_continuation_with_nothing_before_it_is_refused() {
    let wire = b"GNUTELLA CONNECT/0.6\r\n  stray\r\n\r\n";
    assert_eq!(Handshake::parse(wire), Err(GnuError::UnexpectedContinuation));
}

#[test]
fn an_incomplete_block_is_incomplete_rather_than_malformed() {
    // A stream reader must be able to wait for more bytes; only a broken line is an error.
    for partial in [
        &b""[..],
        &b"GNUTELLA CONNECT/0.6"[..],
        &b"GNUTELLA CONNECT/0.6\r\n"[..],
        &b"GNUTELLA CONNECT/0.6\r\nUser-Agent: x\r\n"[..],
    ] {
        assert_eq!(
            Handshake::parse(partial).unwrap(),
            Parsed::Incomplete,
            "{:?} is not a finished block",
            String::from_utf8_lossy(partial)
        );
    }
}

#[test]
fn a_header_without_a_colon_is_refused() {
    let wire = b"GNUTELLA CONNECT/0.6\r\nnot a header\r\n\r\n";
    assert!(matches!(
        Handshake::parse(wire),
        Err(GnuError::BadHeader(_))
    ));
}

#[test]
fn a_start_line_that_is_neither_a_connect_nor_a_response_is_refused() {
    assert!(matches!(
        Handshake::parse(b"GET / HTTP/1.1\r\n\r\n"),
        Err(GnuError::BadStartLine(_))
    ));
    // Not refused: `parse_major_minor` stops at the version and `get_protocol_version`
    // never looks at what follows, so trailing text is ignored rather than fatal.
    assert_eq!(
        Handshake::parse(b"GNUTELLA CONNECT/0.6 extra\r\n\r\n").unwrap(),
        Parsed::Complete(Handshake::connect(0, 6), 30)
    );
}

#[test]
fn leading_spaces_in_a_value_are_stripped_and_trailing_ones_are_kept() {
    let wire = b"GNUTELLA CONNECT/0.6\r\nX-A:    padded  \r\n\r\n";
    let h = match Handshake::parse(wire).unwrap() {
        Parsed::Complete(h, _) => h,
        Parsed::Incomplete => panic!("complete"),
    };
    assert_eq!(h.headers.get("X-A"), Some("padded  "));
}

#[test]
fn a_handshake_carries_the_limit_on_how_many_headers_it_will_take() {
    // `HEAD_MAX_LINES` is 128. A block past it is refused rather than growing forever.
    let mut wire = b"GNUTELLA CONNECT/0.6\r\n".to_vec();
    for i in 0..129 {
        wire.extend_from_slice(format!("X-{i}: v\r\n").as_bytes());
    }
    wire.extend_from_slice(b"\r\n");
    assert_eq!(Handshake::parse(&wire), Err(GnuError::TooManyHeaders(129)));
}

#[test]
fn an_encoded_handshake_parses_back_to_itself() {
    let mut h = Handshake::connect(0, 6);
    h.headers.insert("User-Agent", "test/1.0");
    h.headers.insert("X-Ultrapeer", "False");
    let wire = h.encode();
    let (back, used) = match Handshake::parse(&wire).unwrap() {
        Parsed::Complete(h, n) => (h, n),
        Parsed::Incomplete => panic!("complete"),
    };
    assert_eq!(used, wire.len());
    assert_eq!(back, h);
}

#[test]
fn a_version_with_a_dot_and_no_minor_is_not_a_version() {
    // `parse_major_minor`: "4." parses the major, sees '.', then `parse_uint32` on an
    // empty string fails, so the whole thing is the 0.4 fallback — not "4.0".
    let h = match Handshake::parse(b"GNUTELLA CONNECT/4.\r\n\r\n").unwrap() {
        Parsed::Complete(h, _) => h,
        Parsed::Incomplete => panic!("complete"),
    };
    assert_eq!(h.start, Start::Connect { major: 0, minor: 4 });
}

#[test]
fn spaces_before_the_colon_are_not_part_of_the_name() {
    // `header_append` accepts trailing spaces up to the ':' and stops the name there.
    let h = match Handshake::parse(b"GNUTELLA CONNECT/0.6\r\nX-A   : v\r\n\r\n").unwrap() {
        Parsed::Complete(h, _) => h,
        Parsed::Incomplete => panic!("complete"),
    };
    assert_eq!(h.headers.get("X-A"), Some("v"), "the name is X-A, not 'X-A   '");
    assert_eq!(h.headers.len(), 1);
}

#[test]
fn a_status_code_that_is_not_three_digits_is_refused() {
    // The response line is `GNUTELLA/<major>.<minor> <code> <reason>` and every code in
    // the protocol is three digits; `20 OK` is a truncated line, not a 20.
    for line in [
        &b"GNUTELLA/0.6 20 OK\r\n\r\n"[..],
        &b"GNUTELLA/0.6 OK\r\n\r\n"[..],
        &b"GNUTELLA/0.6 2000 OK\r\n\r\n"[..],
    ] {
        assert!(
            matches!(Handshake::parse(line), Err(GnuError::BadStartLine(_))),
            "{:?} has no three-digit code",
            String::from_utf8_lossy(line)
        );
    }
}
