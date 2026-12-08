//! Tags 0, 1 and 2 — the connection's opening sequence.
//!
//! ```text
//! /* mf_CMainControl_0690, 71/CMainControl.cpp:3712 */
//! local_01 = 'a';
//! mf_CMainControl_0370(arg_0, &local_01, 1);        // a bare 'a', no tag
//!
//! local_02 = local_12 + 1;
//! local_12[0] = 0;
//! *((int *)local_02) = 12710;
//! sprintf(local_02+4, "Winny Ver2.0b1    ");
//! CRC4 local_00; local_00.setupkey("98789asj");
//! local_00.crypter(local_12+1, 20);                 // twenty bytes, in place
//! mf_CMainControl_0370(arg_0, local_12, 21);        // tag + twenty
//!
//! local_12[0] = 1;
//! *((float *)local_04) = (float)m_int_linespeed_;
//! mf_CMainControl_0370(arg_0, local_12, 5);         // tag + a float32
//!
//! local_12[0] = 2;
//! *local_05 = 0|1|2;                                // not a link / link / BBS node
//! *(local_05+1) = ...; *(local_05+2) = ...; *(local_05+3) = ...;
//! mf_CMainControl_0370(arg_0, local_12, 5);         // tag + four flags
//! ```
//!
//! **The only encrypted body in the protocol so far.** Tag 0's twenty bytes go through
//! RC4 keyed with `"98789asj"` — the class is named `CRC4` and is plain RC4, the same
//! finding as [`crate::filename`]'s field — and it is the one place a wrong key would still
//! produce a plausible-looking message, so the test carries the ciphertext the compiled
//! writer produces.
//!
//! The receiver (`:4052`) accepts a version in `12660..12900` or `20000..21000` and requires
//! the banner to begin `"Winny Ver2.0"` — twelve bytes, so the writer's trailing spaces are
//! not compared. A version outside those windows closes the link.

use p2pwire_winny::handshake::{
    Hello, Linespeed, OpeningFlags, BANNER, BANNER_COMPARED, BANNER_STR, HANDSHAKE_KEY,
    HELLO_BODY_LEN, HELLO_STR,
    TAG_HELLO, TAG_LINESPEED, TAG_OPFLAGS, VERSION, VERSION_MAX, VERSION_MIN,
};

#[test]
fn the_hello_is_a_tag_and_twenty_encrypted_bytes() {
    let h = Hello::new();
    let w = h.encode();
    assert_eq!(w.len(), 21);
    assert_eq!(w.len(), HELLO_BODY_LEN + 1);
    assert_eq!(w[0], TAG_HELLO);
    assert_eq!(w[0], 0);
    assert_eq!(HELLO_BODY_LEN, 20);
    assert_eq!(HANDSHAKE_KEY, b"98789asj");
    // The vector is from `scratch/handshake_check.c` compiling `mf_CMainControl_0690`.
    let expect = "005f9c51446217f43658711c5eb7332084e7bb9b5d";
    let got: String = w.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(got, expect, "the ciphertext the artefact's writer produces");
}

#[test]
fn the_hello_round_trips_to_the_version_and_banner_the_writer_intended() {
    let w = Hello::new().encode();
    let h = Hello::parse(&w).expect("parse");
    assert_eq!(h.version, VERSION);
    assert_eq!(h.version, 12710);
    assert_eq!(h.banner, BANNER);
    // Sixteen bytes of banner travel: the `sprintf` writes eighteen into the buffer, but the
    // message is `local_02` (tag) plus twenty, so its last two bytes are past the message.
    assert_eq!(&h.banner, b"Winny Ver2.0b1  ");
    assert_eq!(BANNER_STR, 18);
    assert_eq!(BANNER_STR as isize - HELLO_STR as isize, 2, "two bytes overflow the body");
    assert!(h.version_accepted(), "12710 is inside 12660..12900");
}

#[test]
fn the_receiver_accepts_two_version_windows_and_the_writer_sits_in_the_first() {
    assert_eq!(VERSION_MIN, 12660);
    assert_eq!(VERSION_MAX, 12900);
    // Inside the first window.
    assert!(Hello { version: 12660, banner: BANNER }.version_accepted());
    assert!(!Hello { version: 12599, banner: BANNER }.version_accepted());
    assert!(!Hello { version: 12900, banner: BANNER }.version_accepted(), "the bound is exclusive");
    // Inside the second, which the check ORs in.
    assert!(Hello { version: 20000, banner: BANNER }.version_accepted());
    assert!(Hello { version: 20999, banner: BANNER }.version_accepted());
    assert!(!Hello { version: 21000, banner: BANNER }.version_accepted());
    // Between the windows: refused.
    assert!(!Hello { version: 15000, banner: BANNER }.version_accepted());
}

#[test]
fn only_the_banner_s_first_twelve_bytes_are_compared() {
    // `memcmp(local_05+4, "Winny Ver2.0", 12)` — the trailing spaces are the writer's
    // padding and are not checked, so a banner that differs only there still matches.
    let a = Hello { version: VERSION, banner: BANNER };
    let mut b = Hello { version: VERSION, banner: BANNER };
    b.banner[10] = b'Z';
    b.banner[11] = b'Z';
    assert!(a.banner_matches());
    assert!(!b.banner_matches(), "bytes 10 and 11 are inside the twelve compared");
    let mut c = Hello { version: VERSION, banner: BANNER };
    c.banner[9] = b'3';
    assert!(!c.banner_matches(), "byte 9 is inside it");
    // The case that separates "compares twelve" from "compares sixteen": a banner equal in
    // the first twelve and different after. `BANNER` is `"Winny Ver2.0b1  "`, so byte 15 is
    // the second of its two trailing spaces.
    let mut d = Hello { version: VERSION, banner: BANNER };
    d.banner[15] = b'X';
    assert_eq!(&d.banner[..BANNER_COMPARED], &BANNER[..BANNER_COMPARED]);
    assert_ne!(d.banner, BANNER);
    assert!(d.banner_matches(), "byte 15 is past the twelve the receiver compares");
}

#[test]
fn the_linespeed_is_a_tag_and_a_float_not_an_integer() {
    let l = Linespeed { bytes_per_sec: 384_000.0 };
    let w = l.encode();
    assert_eq!(w.len(), 5);
    assert_eq!(w[0], TAG_LINESPEED);
    assert_eq!(w[0], 1);
    assert_eq!(&w[1..5], &384_000.0f32.to_le_bytes());
    assert_eq!(Linespeed::parse(&w).expect("parse").bytes_per_sec, 384_000.0);
    // A bit pattern that is an integer is a very small float: this is why the type is f32.
    let odd = Linespeed { bytes_per_sec: f32::from_bits(12710) };
    assert_eq!(Linespeed::parse(&odd.encode()).expect("parse"), odd);
}

#[test]
fn the_opening_flags_are_four_bytes_whose_first_is_the_link_kind() {
    let f = OpeningFlags { link: 2, flag1: 1, flag2: 0, flag3: 1 };
    let w = f.encode();
    assert_eq!(w.len(), 5);
    assert_eq!(w[0], TAG_OPFLAGS);
    assert_eq!(w[0], 2);
    assert_eq!(&w[1..5], &[2, 1, 0, 1]);
    assert_eq!(OpeningFlags::parse(&w).expect("parse"), f);
    // The writer produces 0, 1 or 2 only.
    for link in [0u8, 1, 2] {
        assert!(OpeningFlags::parse(&OpeningFlags { link, ..f }.encode()).is_ok());
    }
}

#[test]
fn a_wrong_key_produces_bytes_that_are_not_the_hello() {
    // What a reader with the wrong key would see: the version word is not in either window
    // and the banner does not match, so the artefact closes the link. This is the reason the
    // ciphertext vector above is worth carrying.
    let w = Hello::new().encode();
    let mut bad = w.clone();
    bad[1] ^= 0xFF;
    assert!(Hello::parse(&bad).is_err() || !Hello::parse(&bad).expect("parsed").version_accepted() || !Hello::parse(&bad).expect("parsed").banner_matches());
}

#[test]
fn a_short_hello_is_refused() {
    let w = Hello::new().encode();
    assert!(Hello::parse(&w[..20]).is_err());
    assert!(Hello::parse(&[]).is_err());
    let mut wrong = w;
    wrong[0] = 1;
    assert!(matches!(Hello::parse(&wrong), Err(p2pwire_winny::WinnyError::WrongTag { got: 1, .. })));
    assert_eq!(HELLO_STR, 16, "the banner field, after the four-byte version");
    assert_eq!(BANNER_STR, 18);
}
