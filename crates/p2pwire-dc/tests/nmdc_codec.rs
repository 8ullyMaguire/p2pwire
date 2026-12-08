//! The NMDC `$Command` codec.
//!
//! The two things that break first attempts are both about splitting: an argument can
//! contain a space (written `$`), and there is no escaping for `|`. A parser that
//! unescapes before splitting cuts a nickname in half; an encoder that passes a `|`
//! through silently truncates the command.

use p2pwire_dc::nmdc::{Command, NmdcError};

#[test]
fn a_simple_command_round_trips() {
    let c = Command::new("GetNickList", vec![]);
    let wire = c.encode().expect("representable");
    assert_eq!(wire, "$GetNickList|");
    assert_eq!(Command::parse(wire.as_bytes()).unwrap().unwrap().0, c);
}

#[test]
fn arguments_round_trip() {
    for args in [
        vec!["alice".to_string()],
        vec!["alice".to_string(), "1.2.3.4".to_string(), "411".to_string()],
        vec!["a".to_string(), String::new(), "c".to_string()],
    ] {
        let c = Command::new("MyINFO", args.clone());
        let wire = c.encode().expect("representable");
        let (back, used) = Command::parse(wire.as_bytes()).unwrap().unwrap();
        assert_eq!(used, wire.len());
        assert_eq!(back, c, "wire was {wire:?}");
    }
}

#[test]
fn a_space_in_an_argument_is_escaped_and_survives_the_round_trip() {
    // The trap: unescaping before splitting turns "Alice Smith" into two arguments.
    let c = Command::new("MyINFO", vec!["Alice Smith".to_string(), "1.2.3.4".to_string()]);
    let wire = c.encode().expect("representable");
    assert_eq!(wire, "$MyINFO Alice$Smith 1.2.3.4|");

    let (back, _) = Command::parse(wire.as_bytes()).unwrap().unwrap();
    assert_eq!(back.args.len(), 2, "the escaped space is not a separator");
    assert_eq!(back.args[0], "Alice Smith");
    assert_eq!(back.args[1], "1.2.3.4");
}

#[test]
fn a_space_escaped_nickname_with_several_spaces_round_trips() {
    let c = Command::new("MyINFO", vec!["A B C D".to_string()]);
    let wire = c.encode().expect("representable");
    assert_eq!(wire, "$MyINFO A$B$C$D|");
    let (back, _) = Command::parse(wire.as_bytes()).unwrap().unwrap();
    assert_eq!(back.args, vec!["A B C D".to_string()]);
}

#[test]
fn a_pipe_in_an_argument_is_refused_rather_than_truncating() {
    // There is no escape for `|` in NMDC. Emitting it produces a command the hub
    // parses to a different argument list, or drops the tail entirely.
    let c = Command::new("MyINFO", vec!["evil|$GetNickList".to_string()]);
    assert_eq!(c.encode(), None, "an unrepresentable argument must be refused");
}

#[test]
fn a_dollar_in_an_argument_is_refused_because_it_would_become_a_space() {
    // `$` is the space escape, so a literal `$` cannot survive: the far side restores
    // a space. Silently changing an argument is worse than refusing it.
    let c = Command::new("MyINFO", vec!["a$b".to_string()]);
    assert_eq!(c.encode(), None);
}

#[test]
fn a_newline_in_an_argument_is_refused() {
    // A newline is a command separator in some hub software, so it must not reach the
    // wire inside an argument.
    for bad in ["a\nb", "a\rb", "a\r\nb"] {
        let c = Command::new("MyINFO", vec![bad.to_string()]);
        assert_eq!(c.encode(), None, "{bad:?} must be refused");
    }
}

#[test]
fn an_empty_or_hostile_command_name_is_refused() {
    assert_eq!(Command::new("", vec![]).encode(), None);
    assert_eq!(Command::new("Get Nick", vec![]).encode(), None);
    assert_eq!(Command::new("Get|Nick", vec![]).encode(), None);
}

#[test]
fn a_partial_command_needs_more_bytes() {
    let c = Command::new("MyINFO", vec!["alice".to_string()]);
    let wire = c.encode().unwrap();
    for cut in 0..wire.len() {
        assert_eq!(
            Command::parse(&wire.as_bytes()[..cut]).unwrap(),
            None,
            "cut at {cut} is incomplete, not an error"
        );
    }
    assert!(Command::parse(wire.as_bytes()).unwrap().is_some());
}

#[test]
fn several_commands_in_one_buffer_parse_in_order() {
    let mut buf = String::new();
    for c in [
        Command::new("GetNickList", vec![]),
        Command::new("MyINFO", vec!["alice".to_string()]),
        Command::new("Supports", vec!["NoGetINFO".to_string(), "UserCommand".to_string()]),
    ] {
        buf.push_str(&c.encode().unwrap());
    }
    let (cmds, used) = Command::parse_all(buf.as_bytes()).unwrap();
    assert_eq!(used, buf.len());
    assert_eq!(cmds.len(), 3);
    assert_eq!(cmds[0].name, "GetNickList");
    assert_eq!(cmds[1].args[0], "alice");
    assert_eq!(cmds[2].args.len(), 2);
}

#[test]
fn a_trailing_partial_command_is_left_unconsumed() {
    let mut buf = "$GetNickList|$MyINFO ali".to_string();
    let (cmds, used) = Command::parse_all(buf.as_bytes()).unwrap();
    assert_eq!(cmds.len(), 1);
    assert_eq!(used, "$GetNickList|".len());
    // The caller must keep the remainder and feed it back with the next read.
    assert_eq!(&buf[used..], "$MyINFO ali");
    buf.clear();
    let _ = buf;
}

#[test]
fn a_buffer_not_starting_with_a_dollar_is_refused() {
    assert_eq!(
        Command::parse(b"GetNickList|"),
        Err(NmdcError::NotACommand(b'G'))
    );
}

#[test]
fn an_empty_command_name_is_refused() {
    assert_eq!(Command::parse(b"$|"), Err(NmdcError::EmptyCommand));
    assert_eq!(Command::parse(b"$ a|"), Err(NmdcError::EmptyCommand));
}

#[test]
fn non_utf8_is_refused_rather_than_guessed() {
    // NMDC has no charset agreement. DC++ and ncdc negotiate UTF-8 via $Supports;
    // guessing latin-1 for everything corrupts nicknames on the hubs that do speak
    // UTF-8, so the codec refuses and lets the caller decide.
    assert_eq!(
        Command::parse(b"$MyINFO \xff\xfe|"),
        Err(NmdcError::NotUtf8)
    );
}

#[test]
fn a_byte_after_a_complete_command_starts_the_next() {
    // Not a rule to enforce so much as one to pin: the parser stops at the first `|`,
    // so a `$` immediately after it begins the next command.
    let (cmds, used) = Command::parse_all(b"$A|$B|").unwrap();
    assert_eq!(cmds.len(), 2);
    assert_eq!(used, 6);
    assert_eq!(cmds[0].name, "A");
    assert_eq!(cmds[1].name, "B");
}

#[test]
fn the_arg_accessor_is_bounds_checked() {
    let c = Command::new("MyINFO", vec!["a".to_string()]);
    assert_eq!(c.arg(0), Some("a"));
    assert_eq!(c.arg(1), None);
    assert_eq!(c.arg(999), None);
}
