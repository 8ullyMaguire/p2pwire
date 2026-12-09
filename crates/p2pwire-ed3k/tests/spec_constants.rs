//! The version-1 constants, compared to the specification rather than to this crate.
//!
//! Spec: <https://github.com/ed3k-protocol/ed3k-spec>, `Protocol.md`, public domain.
//! Each assertion names the section whose number it pins. Before this file every one of
//! these constants could be changed without any test noticing.

use p2pwire_ed3k::{caps, ALPN, MAX_FRAME_BODY, WIRE_VERSION};

#[test]
fn apn_is_the_only_binding_in_version_one() {
    // §4.1, and the README's "obfuscated QUIC (ALPN `ed3k/1`)".
    assert_eq!(ALPN, b"ed3k/1");
    assert_eq!(WIRE_VERSION, 1, "the version this crate implements");
}

#[test]
fn the_capability_bits_are_the_spec_tables_rows() {
    // §2, "Roles and capabilities", rows 0, 1, 2 and 6.
    assert_eq!(caps::ROUTER, 1 << 0);
    assert_eq!(caps::RELAY, 1 << 1);
    assert_eq!(caps::INDEX, 1 << 2);
    assert_eq!(caps::ED2K, 1 << 6);
}

#[test]
fn a_frame_body_may_not_exceed_one_mebibyte() {
    // §5.1: "`len` above 1 MiB is an unparseable header".
    // §5.2: "A frame body MUST NOT exceed 1 MiB after decompression."
    assert_eq!(MAX_FRAME_BODY, 1024 * 1024);
    assert_eq!(MAX_FRAME_BODY, 1_048_576);
}
