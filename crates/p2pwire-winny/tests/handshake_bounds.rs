//! Each opening message is exactly its own length, and one byte short is a truncation.
//!
//! The three messages are 21, 5 and 5 bytes. A guard written `< 5` accepts four bytes and then
//! indexes `bytes[1..5]`, which is a panic on a peer-controlled buffer.

use p2pwire_winny::handshake::{
    Hello, Linespeed, OpeningFlags, HELLO_BODY_LEN, TAG_HELLO, TAG_LINESPEED, TAG_OPFLAGS,
};
use p2pwire_winny::WinnyError;

#[test]
fn one_byte_short_is_a_truncation_not_a_panic() {
    let mut hello = vec![TAG_HELLO];
    hello.extend_from_slice(&[0u8; HELLO_BODY_LEN - 1]);
    assert_eq!(
        Hello::parse(&hello),
        Err(WinnyError::Truncated {
            need: HELLO_BODY_LEN + 1,
            got: hello.len()
        })
    );

    let four = [TAG_LINESPEED, 1, 2, 3];
    assert_eq!(
        Linespeed::parse(&four),
        Err(WinnyError::Truncated { need: 5, got: 4 }),
        "four bytes is one short of a linespeed"
    );

    let four = [TAG_OPFLAGS, 1, 0, 0];
    assert_eq!(
        OpeningFlags::parse(&four),
        Err(WinnyError::Truncated { need: 5, got: 4 }),
        "four bytes is one short of a flags message"
    );
}

#[test]
fn exactly_the_length_is_read() {
    let ls = Linespeed {
        bytes_per_sec: 1234.5,
    };
    let bytes = ls.encode();
    assert_eq!(bytes.len(), 5);
    assert_eq!(Linespeed::parse(&bytes), Ok(ls));

    let flags = OpeningFlags {
        link: 2,
        flag1: 1,
        flag2: 0,
        flag3: 1,
    };
    let bytes = flags.encode();
    assert_eq!(
        bytes,
        vec![TAG_OPFLAGS, 2, 1, 0, 1],
        "field order on the wire"
    );
    assert_eq!(OpeningFlags::parse(&bytes), Ok(flags));
}

#[test]
fn a_hello_round_trips_through_its_cipher() {
    let h = Hello::new();
    let bytes = h.encode();
    assert_eq!(bytes.len(), HELLO_BODY_LEN + 1);
    assert_eq!(bytes[0], TAG_HELLO);
    let back = Hello::parse(&bytes).expect("parse");
    assert_eq!(back.version, h.version);
    assert_eq!(back.banner, h.banner);
    assert!(back.banner_matches(), "our own banner is the compared one");
    assert!(back.version_accepted(), "our own version is in range");
}
