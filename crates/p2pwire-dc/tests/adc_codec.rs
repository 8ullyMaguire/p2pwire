//! The ADC line protocol, against the normative grammar in §3.2.
//!
//! The tests are organised by the rule they pin, in the order §3.1 and §3.2 state them,
//! because the rules are where implementations diverge — not the happy path.

use p2pwire_dc::adc::{escape, unescape, AdcError, Kind, Message};

// ---------------------------------------------------------------------------
// §3.1: escapes are exactly three, and anything else must be discarded
// ---------------------------------------------------------------------------

#[test]
fn the_three_escapes_are_s_space_n_newline_and_backslash() {
    assert_eq!(unescape(b"a\\sb").unwrap(), "a b");
    assert_eq!(unescape(b"a\\nb").unwrap(), "a\nb");
    assert_eq!(unescape(b"a\\\\b").unwrap(), "a\\b");
}

#[test]
fn an_unknown_escape_discards_the_message() {
    // §3.1: "any message containing unknown escapes must be discarded". Passing a
    // `\t` through as a tab corrupts every parameter after it, and a client that
    // accepts it interoperates with nobody.
    for bad in [b"a\\tb".as_slice(), b"a\\zb", b"a\\0", b"a\\ "] {
        assert_eq!(
            unescape(bad),
            Err(AdcError::UnknownEscape(bad[2])),
            "{:?} must be refused",
            std::str::from_utf8(bad)
        );
    }
}

#[test]
fn a_trailing_backslash_is_not_a_backslash() {
    // §3.2's escaped_letter is an ordinary character, one of the three escapes, or the
    // escape character itself. A lone `\` at the end matches none of them.
    assert_eq!(unescape(b"abc\\"), Err(AdcError::TrailingEscape));
    assert_eq!(unescape(b"\\"), Err(AdcError::TrailingEscape));
}

#[test]
fn escaping_round_trips_every_defined_escape() {
    for original in [
        "plain",
        "with space",
        "with\nnewline",
        "with\\backslash",
        "all three \\ \n mixed",
        "\\s is not a space, it is a literal backslash-s",
        "",
    ] {
        let escaped = escape(original);
        assert_eq!(unescape(escaped.as_bytes()).unwrap(), original, "{original:?}");
    }
}

#[test]
fn escaping_produces_only_the_three_defined_sequences() {
    // A `\x` other than `s`, `n`, `\\` would be discarded by a compliant peer, so the
    // encoder must never emit one.
    let escaped = escape("a b\nc\\d");
    assert_eq!(escaped, "a\\sb\\nc\\\\d");
    let mut i = 0;
    let bytes = escaped.as_bytes();
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            assert!(
                matches!(bytes[i + 1], b's' | b'n' | b'\\'),
                "emitted an undefined escape: \\{}",
                bytes[i + 1] as char
            );
            i += 2;
        } else {
            i += 1;
        }
    }
}

#[test]
fn multi_byte_utf8_survives_escaping() {
    // §3.1 requires UTF-8 in NFC. A byte-oriented escaper that treats any 0x5c inside a
    // multi-byte sequence as an escape would corrupt it; UTF-8 never sets that bit, so
    // scanning at the byte level is safe, but the test pins it.
    for original in ["ünïcödé", "日本語", "emoji 🙂", "Ǆ"] {
        assert_eq!(unescape(escape(original).as_bytes()).unwrap(), original);
    }
}

// ---------------------------------------------------------------------------
// §3.2: the four-letter word and per-type headers
// ---------------------------------------------------------------------------

#[test]
fn the_routing_letter_is_read_before_the_command_name() {
    let (m, _) = Message::parse(b"BSUP 4ABC\n").unwrap();
    assert_eq!(m.kind, Kind::Broadcast);
    assert_eq!(m.command, "SUP");
    assert_eq!(m.sid.as_deref(), Some("4ABC"), "B carries my_sid");
    assert_eq!(m.target, None);
}

#[test]
fn a_client_message_has_no_sid() {
    // The B/C difference is the header: treating the four-letter word as one opaque
    // name and splitting on spaces puts a phantom SID in front of every parameter.
    let (m, _) = Message::parse(b"CSUP\n").unwrap();
    assert_eq!(m.kind, Kind::Client);
    assert_eq!(m.command, "SUP");
    assert_eq!(m.sid, None);
    assert_eq!(m.fields.len(), 0);
}

#[test]
fn a_direct_message_has_both_a_sid_and_a_target() {
    let (m, _) = Message::parse(b"DMSG 4ABC 5DEF hello\n").unwrap();
    assert_eq!(m.kind, Kind::Direct);
    assert_eq!(m.sid.as_deref(), Some("4ABC"));
    assert_eq!(m.target.as_deref(), Some("5DEF"));
    assert_eq!(m.fields, vec!["hello".to_string()]);
}

#[test]
fn an_echo_message_has_a_target_too() {
    let (m, _) = Message::parse(b"EMSG 4ABC 5DEF hi\n").unwrap();
    assert_eq!(m.kind, Kind::Echo);
    assert_eq!(m.target.as_deref(), Some("5DEF"));
}

#[test]
fn a_udp_message_carries_a_cid() {
    let (m, _) = Message::parse(b"URCM ABCDEFGH hello\n").unwrap();
    assert_eq!(m.kind, Kind::Udp);
    assert_eq!(m.cid.as_deref(), Some("ABCDEFGH"));
    assert_eq!(m.sid, None);
    assert_eq!(m.fields, vec!["hello".to_string()]);
}

#[test]
fn a_hub_message_carries_a_sid() {
    let (m, _) = Message::parse(b"HSUP 4ABC\n").unwrap();
    assert_eq!(m.kind, Kind::Hub);
    assert_eq!(m.sid.as_deref(), Some("4ABC"));
}

#[test]
fn an_info_message_carrying_no_sid_parses_an_empty_field() {
    // `ISUP` from a hub to a very new client: §3.2's I header has no sid.
    let (m, _) = Message::parse(b"ISUP\n").unwrap();
    assert_eq!(m.kind, Kind::Info);
    assert!(m.sid.is_none());
}

#[test]
fn a_feature_broadcast_collects_its_plus_and_minus_names() {
    let (m, _) = Message::parse(b"FMSG 4ABC +BAS0 +TCP4 -UCM0 hello\n").unwrap();
    assert_eq!(m.kind, Kind::Feature);
    assert_eq!(
        m.features,
        vec![
            ('+', "BAS0".to_string()),
            ('+', "TCP4".to_string()),
            ('-', "UCM0".to_string())
        ],
        "the sign is kept: -UCM0 is an exclusion, not an inclusion"
    );
    assert_eq!(m.fields, vec!["hello".to_string()]);
}

#[test]
fn every_routing_letter_is_recognised_and_named() {
    for b in b"BCDEFHIU" {
        // Kinds that carry a sid need one, and the ones that carry a target need two;
        // an empty SUP line is only valid for C and I.
        let line = match Kind::from_letter(*b).unwrap() {
            Kind::Client | Kind::Info => format!("{}SUP\n", *b as char),
            Kind::Direct | Kind::Echo => format!("{}SUP 4ABC 5DEF\n", *b as char),
            Kind::Udp => format!("{}SUP ABCD\n", *b as char),
            _ => format!("{}SUP 4ABC\n", *b as char),
        };
        let (m, _) = Message::parse(line.as_bytes())
            .unwrap_or_else(|e| panic!("letter {} must parse: {e}", *b as char));
        assert_eq!(m.kind.letter(), *b, "letter {} round trips", *b as char);
    }
}

#[test]
fn a_letter_that_is_not_a_routing_type_is_refused() {
    assert_eq!(Message::parse(b"ZSUP\n"), Err(AdcError::BadType(b'Z')));
    assert_eq!(Message::parse(b"1SUP\n"), Err(AdcError::BadType(b'1')));
    assert_eq!(Message::parse(b"BSUP\n"), Err(AdcError::BadFOURCC), "B requires a sid");
}

#[test]
fn the_command_name_must_be_three_uppercase_alphanumerics() {
    // §3.1: ADC is case-sensitive and command names are uppercase.
    assert_eq!(Message::parse(b"Bsup 4ABC\n"), Err(AdcError::BadCommand));
    assert!(Message::parse(b"BS1P 4ABC\n").is_ok(), "digits are allowed");
}

// ---------------------------------------------------------------------------
// §3.2: framing over a stream
// ---------------------------------------------------------------------------

#[test]
fn an_unterminated_message_is_incomplete_not_invalid() {
    // A TCP read can split anywhere, including in the middle of an escape sequence.
    let full = b"BSUP 4ABC\n";
    for cut in 0..full.len() {
        assert_eq!(
            Message::parse(&full[..cut]),
            Err(AdcError::Incomplete),
            "cut at {cut}"
        );
    }
    assert!(Message::parse(full).is_ok());
}

#[test]
fn the_consumed_count_includes_the_newline() {
    let (_, used) = Message::parse(b"BSUP 4ABC\nDMSG 4ABC 5DEF hi\n").unwrap();
    assert_eq!(used, "BSUP 4ABC\n".len());
}

#[test]
fn several_messages_parse_in_order() {
    let buf = b"BSUP 4ABC\nCINF\nHGET hello\n";
    let msgs = Message::parse_all(buf).unwrap();
    assert_eq!(msgs.len(), 3);
    assert_eq!(msgs[0].command, "SUP");
    assert_eq!(msgs[1].kind, Kind::Client);
    assert_eq!(msgs[2].kind, Kind::Hub);
}

#[test]
fn an_empty_line_carries_no_message_and_is_skipped() {
    // §3.2: `message ::= message_body? eol`, so a bare newline is a legal empty message
    // and acts as a keep-alive. It is not an error.
    let msgs = Message::parse_all(b"\n\nBSUP 4ABC\n\n").unwrap();
    assert_eq!(msgs.len(), 1);
    assert_eq!(msgs[0].command, "SUP");
}

#[test]
fn a_trailing_partial_message_is_not_consumed_by_parse_all() {
    // parse_all stops at an incomplete tail; the caller keeps the remainder.
    let msgs = Message::parse_all(b"BSUP 4ABC\nDMSG 4ABC 5D").unwrap();
    assert_eq!(msgs.len(), 1);
}

// ---------------------------------------------------------------------------
// Parameters
// ---------------------------------------------------------------------------

#[test]
fn a_named_parameter_with_no_value_is_present_but_empty() {
    // `NI` alone is how ADC says "no information", which is not the same as the
    // parameter being absent.
    let (m, _) = Message::parse(b"BINF 4ABC NI\n").unwrap();
    assert!(m.has("NI"), "NI is present");
    assert_eq!(m.get("NI"), Some(""));
    assert!(!m.has("I4"), "I4 is absent");
    assert_eq!(m.get("I4"), None);
}

#[test]
fn named_parameters_keep_their_wire_order() {
    // ADC fields are not sorted and are not a map: a client that emits them in a
    // different order is still valid, and one that reorders on parse loses the only
    // ordering information the protocol has.
    let (m, _) = Message::parse(b"BINF 4ABC VE:Test SS:1 ID4 CID\n").unwrap();
    let names: Vec<&str> = m.named.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(names, vec!["VE", "SS", "ID4", "CID"]);
    assert_eq!(m.get("VE"), Some("Test"), "the `:` introduces the value, it is not part of it");
}

#[test]
fn a_named_value_containing_an_escaped_space_stays_one_value() {
    let (m, _) = Message::parse(b"BINF 4ABC HO:my\\sshare\n").unwrap();
    assert_eq!(m.get("HO"), Some("my share"));
    assert_eq!(m.fields.len(), 1, "the escaped space is inside the value");
}

#[test]
fn every_parameter_is_also_available_unsplit() {
    // The honest view: positional-vs-named cannot be decided without the command
    // schema, because a positional may start with 2-4 uppercase chars.
    let (m, _) = Message::parse(b"BSUP 4ABC BASE ADCS\n").unwrap();
    assert_eq!(
        m.fields,
        vec!["BASE".to_string(), "ADCS".to_string()],
        "the wire order is what a schema-aware caller works from"
    );
}

#[test]
fn a_message_round_trips_through_encode() {
    for wire in [
        "BSUP 4ABC\n",
        "CSUP\n",
        "DMSG 4ABC 5DEF hello\n",
        "EMSG 4ABC 5DEF hi\n",
        "HSUP 4ABC\n",
        "ISUP\n",
        "URCM ABCDEFGH hello\n",
        "FMSG 4ABC +BAS0 -UCM0 hello\n",
        "BINF 4ABC VE:Some\\sClient\n",
    ] {
        let (m, used) = Message::parse(wire.as_bytes()).unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(
            String::from_utf8(m.encode()).unwrap(),
            wire,
            "re-encoding {wire:?} changed it"
        );
    }
}

#[test]
fn encode_escapes_values_so_a_space_cannot_shift_parameters() {
    let (mut m, _) = Message::parse(b"BINF 4ABC\n").unwrap();
    m.named = vec![("VE".to_string(), "A B".to_string())];
    let wire = String::from_utf8(m.encode()).unwrap();
    assert_eq!(wire, "BINF 4ABC VE:A\\sB\n");

    let (back, _) = Message::parse(wire.as_bytes()).unwrap();
    assert_eq!(back.get("VE"), Some("A B"));
    assert_eq!(back.fields.len(), 1, "one field, not two");
}

#[test]
fn a_command_name_in_lowercase_is_not_accepted_but_is_not_silently_upcased_either() {
    // The failure mode to avoid: upcasing an invalid name would make this crate accept
    // messages a compliant peer discards.
    assert_eq!(Message::parse(b"Csup\n"), Err(AdcError::BadCommand));
}
