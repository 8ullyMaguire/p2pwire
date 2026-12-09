//! The varint against Go's `encoding/binary.Uvarint` — an independent implementation.
//!
//! Oracle (Go 1.x, `go run uvarint.go` in the scratch dir):
//!
//! ```text
//! 00 0 1
//! 7f 127 1
//! 8001 128 2
//! 8000 0 2
//! ffffffff0f 4294967295 5
//! 80808080808080808001 9223372036854775808 10
//! ffffffffffffffffff01 18446744073709551615 10
//! 80808080808080808002 0 -10
//! 80 0 0
//! 8080 0 0
//! ```
//!
//! `n = -10` is Go's overflow sentinel; ours is `BadVarint`. `n = 0` is Go's "buffer too
//! small"; ours is `Incomplete`. The VALUES for every accepted case must agree exactly.

use p2pwire_ed3k::frame::{read_varint, FrameError};

/// (bytes, Go's value, Go's n) — copied from the oracle run above.
const GO: &[(&[u8], u64, i32)] = &[
    (&[0x00], 0, 1),
    (&[0x7f], 127, 1),
    (&[0x80, 0x01], 128, 2),
    (&[0x80, 0x00], 0, 2),
    (&[0xff, 0xff, 0xff, 0xff, 0x0f], 4_294_967_295, 5),
    (
        &[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01],
        9_223_372_036_854_775_808,
        10,
    ),
    (
        &[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01],
        18_446_744_073_709_551_615,
        10,
    ),
];

#[test]
fn every_value_go_accepts_is_the_value_we_return() {
    for (bytes, want, want_n) in GO {
        let (got, n) = read_varint(bytes)
            .unwrap_or_else(|e| panic!("Go accepted {bytes:02x?} as {want}: {e:?}"));
        assert_eq!(got, *want, "value for {bytes:02x?}");
        assert_eq!(n as i32, *want_n, "length for {bytes:02x?}");
    }
}

#[test]
fn the_two_cases_go_calls_overflow_or_short_are_errors_here() {
    // Go: 80808080808080808002 -> n = -10 (overflow).
    assert_eq!(
        read_varint(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x02]),
        Err(FrameError::BadVarint)
    );
    // Go: 80 -> n = 0 (buffer too small); 8080 -> n = 0 as well.
    assert_eq!(read_varint(&[0x80]), Err(FrameError::Incomplete));
    assert_eq!(read_varint(&[0x80, 0x80]), Err(FrameError::Incomplete));
}
