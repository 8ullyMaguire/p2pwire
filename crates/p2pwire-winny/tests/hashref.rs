//! The textual form of a key hash: `ny_binhash2aschash`/`ny_aschash2binhash`
//! (`71/util.cpp:184`, `:196`) and the `%`-prefixed reference `CKey::mf_CKey_0040`
//! recognises (`71/CKey.cpp:214`).
//!
//! The writer is `sprintf(local_00, "%02x", src[local_01])` per byte and `strcat`, so the
//! text is exactly 32 lowercase hex characters, no separators, and the buffer it fills
//! starts at zero.
//!
//! The reader is `sscanf(src + i*2, "%2x", &v)` and **breaks** on failure, leaving every
//! later byte of the destination untouched. That is a defect rather than a feature: a
//! malformed string yields a hash that is partly the stale contents of a stack buffer.
//! This crate refuses malformed text instead of reproducing it, and says so here rather
//! than in a comment nobody reads.

use p2pwire_winny::hashref::{HashRef, HASH_REF_LEN, HASH_TEXT_LEN};
use p2pwire_winny::WinnyError;

const HASH: [u8; 16] = [
    0x00, 0x01, 0x0f, 0x10, 0x7f, 0x80, 0xab, 0xcd, 0xde, 0xad, 0xbe, 0xef, 0x12, 0x34, 0x56, 0x78,
];

#[test]
fn the_text_form_is_thirty_two_lowercase_hex_characters() {
    assert_eq!(HASH_TEXT_LEN, 32);
    assert_eq!(
        p2pwire_winny::hashref::to_text(&HASH),
        "00010f107f80abcddeadbeef12345678"
    );
    let text = p2pwire_winny::hashref::to_text(&[0xFF; 16]);
    assert_eq!(text, "ff".repeat(16), "lowercase, two digits per byte, no separators");
}

#[test]
fn the_text_form_round_trips_and_accepts_upper_case() {
    let text = p2pwire_winny::hashref::to_text(&HASH);
    assert_eq!(p2pwire_winny::hashref::from_text(&text).expect("parse"), HASH);
    let upper = text.to_uppercase();
    assert_eq!(p2pwire_winny::hashref::from_text(&upper).expect("parse"), HASH,
        "sscanf %2x accepts either case");
}

#[test]
fn malformed_text_is_refused_rather_than_leaving_a_stale_tail() {
    for bad in ["", "0", &"0".repeat(31)[..], &"0".repeat(33)[..], &format!("{}z", "0".repeat(31))[..]] {
        assert!(
            matches!(p2pwire_winny::hashref::from_text(bad), Err(WinnyError::BadHashText { .. })),
            "{bad:?} must be refused"
        );
    }
}

#[test]
fn a_reference_is_a_percent_sign_then_the_text() {
    // `mf_CKey_0040`: `if (! ((int)*arg_0!='%' || local_00!=33))` — thirty-three bytes,
    // first byte '%'. The 33 is the artefact's own constant, and 1 + 32 is ours.
    assert_eq!(HASH_REF_LEN, 33);
    let r = HashRef { hash: HASH };
    let bytes = r.to_bytes();
    assert_eq!(bytes.len(), HASH_REF_LEN);
    assert_eq!(bytes.len(), 1 + HASH_TEXT_LEN, "and it is the magic plus the text");
    assert_eq!(bytes[0], b'%');
    assert_eq!(&bytes[1..], b"00010f107f80abcddeadbeef12345678");
    assert_eq!(HashRef::from_bytes(&bytes).expect("parse"), r);
}

#[test]
fn a_reference_needs_its_sign_and_exactly_its_length() {
    let mut bytes = HashRef { hash: HASH }.to_bytes();
    assert!(matches!(
        HashRef::from_bytes(&bytes[1..]),
        Err(WinnyError::BadHashRef { .. })
    ), "no '%'");
    bytes.push(b'0');
    assert!(matches!(
        HashRef::from_bytes(&bytes),
        Err(WinnyError::BadHashRef { .. })
    ), "thirty-four bytes");
    let mut wrong = HashRef { hash: HASH }.to_bytes();
    wrong[0] = b'#';
    assert!(matches!(
        HashRef::from_bytes(&wrong),
        Err(WinnyError::BadHashRef { .. })
    ), "a different sign is not a reference");
    // And the error *kind* is part of the contract: a 32-byte field beginning with '%'
    // is a short reference, not a hash that failed to parse. Accepting it and letting the
    // text parser complain would report the wrong thing at the wrong layer.
    let short = HashRef { hash: HASH }.to_bytes();
    assert!(matches!(
        HashRef::from_bytes(&short[..32]),
        Err(WinnyError::BadHashRef { .. })
    ), "thirty-two bytes is a short reference");
    assert!(matches!(
        HashRef::from_bytes(&short[..31]),
        Err(WinnyError::BadHashRef { .. })
    ), "thirty-one bytes is a short reference");
}

#[test]
fn a_reference_is_printable_and_survives_a_round_trip_through_its_display_form() {
    let r = HashRef { hash: HASH };
    assert_eq!(format!("{r}"), "%00010f107f80abcddeadbeef12345678");
    assert_eq!(format!("{r}").parse::<HashRef>().expect("parse"), r);
}
