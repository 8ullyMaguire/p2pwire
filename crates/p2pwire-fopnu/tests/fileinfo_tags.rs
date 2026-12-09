//! `tagged_strings`: what it must accept, and the four near-misses it must not.
//!
//! The doc comment states the whole rule — "A record is accepted only when the length byte
//! matches the remaining bytes and every byte is printable ASCII, which is what keeps random
//! 0x41 bytes in the encrypted head from producing phantom strings" — and nothing tested
//! any part of it.

use p2pwire_fopnu::fileinfo::tagged_strings;

#[test]
fn a_well_formed_record_is_found() {
    let found = tagged_strings(&[0x41, 0x02, b'h', b'i']);
    assert_eq!(found.len(), 1);
    assert_eq!(found[0].tag, 0x41);
    assert_eq!(found[0].value, b"hi");
}

#[test]
fn a_zero_length_record_is_not_a_record() {
    // Three bytes, because the scan needs `at + 2 < len` to run at all: a two-byte
    // buffer would test the loop bound, not the rule.
    assert!(tagged_strings(&[0x41, 0x00, 0x99]).is_empty());
}

#[test]
fn a_random_byte_is_not_the_tag() {
    assert!(tagged_strings(&[0x42, 0x02, b'h', b'i']).is_empty());
}

#[test]
fn a_length_that_overruns_the_buffer_is_skipped_not_sliced() {
    // Claims three bytes, carries two: the slice `buf[2..5]` would be out of bounds.
    assert!(tagged_strings(&[0x41, 0x03, b'a', b'b']).is_empty());
}

#[test]
fn delete_is_not_printable() {
    assert!(tagged_strings(&[0x41, 0x01, 0x7f]).is_empty(), "0x7f is not in 0x20..0x7f");
}
