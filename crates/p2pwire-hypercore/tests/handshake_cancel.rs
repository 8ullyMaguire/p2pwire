//! The handshake's flags and the cancel's consumption.
//!
//! A hypercore wire message is not length-prefixed at this layer: each parse reports how much it
//! read so the caller can advance. A parser that reports the whole buffer consumes the *next*
//! message silently.

use p2pwire_hypercore::{Cancel, Handshake, HyperError};

#[test]
fn a_handshake_is_a_flags_uint_and_thirty_two_bytes() {
    let h = Handshake {
        seeks: true,
        capability: [0x5a; 32],
    };
    let wire = h.encode();
    assert_eq!(wire.len(), 33);
    assert_eq!(wire[0], 1, "the only defined bit");
    assert_eq!(Handshake::parse(&wire).expect("parse"), (h, 33));

    let quiet = Handshake {
        seeks: false,
        capability: [0x00; 32],
    };
    assert_eq!(quiet.encode()[0], 0);
    assert_eq!(Handshake::parse(&quiet.encode()).expect("parse").0, quiet);
}

#[test]
fn a_handshake_that_exactly_fits_is_legal_and_one_byte_short_is_not() {
    let wire = Handshake {
        seeks: false,
        capability: [1; 32],
    }
    .encode();
    assert_eq!(Handshake::parse(&wire).expect("thirty three bytes").1, 33);
    assert_eq!(
        Handshake::parse(&wire[..32]),
        Err(HyperError::Truncated),
        "thirty two bytes is a flags byte and thirty one capability bytes"
    );
}

#[test]
fn the_capability_starts_after_the_flags_not_at_the_buffer() {
    // With a zero flags byte the two readings differ in exactly one position: from the buffer the
    // capability would begin with the flags byte itself.
    let h = Handshake {
        seeks: false,
        capability: [0x11; 32],
    };
    let (parsed, used) = Handshake::parse(&h.encode()).expect("parse");
    assert_eq!(parsed.capability, [0x11; 32], "not one byte early");
    assert_eq!(used, 33);
}

#[test]
fn a_cancel_consumes_only_itself() {
    let mut wire = Cancel { request: 7 }.encode();
    assert_eq!(wire, vec![7], "a small request is one byte");
    wire.push(99);
    let (c, used) = Cancel::parse(&wire).expect("parse");
    assert_eq!(c.request, 7);
    assert_eq!(used, 1, "the second cancel is the caller's");
    let (next, _) = Cancel::parse(&wire[used..]).expect("parse");
    assert_eq!(next.request, 99);
}

#[test]
fn a_cancel_round_trips_across_a_varint_boundary() {
    for request in [0u64, 127, 128, 16_384, u64::MAX] {
        let wire = Cancel { request }.encode();
        assert_eq!(
            Cancel::parse(&wire).expect("parse"),
            (Cancel { request }, wire.len())
        );
    }
}
