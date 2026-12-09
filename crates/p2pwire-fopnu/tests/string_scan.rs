//! The floor and ceiling of what `scan_strings` will believe is a length-prefixed
//! printable string. Both mutants moved a bound by one; the suite tested neither.
//!
//! Assertions look for a string starting at offset 0 rather than counting hits: the payloads
//! contain long runs of `x` (0x78 = 120), so an inner offset can legitimately match and a
//! bare `is_empty()` would be measuring the fixture's alphabet, not the bound.

use p2pwire_fopnu::response::{scan_strings, MAX_STRING, MIN_STRING};

fn starts_at_zero(pt: &[u8]) -> bool {
    scan_strings(pt).iter().any(|s| s.at == 0)
}

#[test]
fn two_bytes_is_below_the_floor_and_three_is_not() {
    assert_eq!(MIN_STRING, 3);
    assert!(!starts_at_zero(&[2, b'a', b'b']), "a two-byte run is not a field");
    assert!(starts_at_zero(&[3, b'a', b'b', b'c']), "three is the shortest field");
}

#[test]
fn a_hundred_and_twenty_one_is_past_the_ceiling_and_a_hundred_and_twenty_is_not() {
    assert_eq!(MAX_STRING, 120);
    let mut over = vec![121u8];
    over.extend(std::iter::repeat(b'x').take(121));
    assert!(!starts_at_zero(&over), "121 is past the ceiling");

    let mut at = vec![120u8];
    at.extend(std::iter::repeat(b'x').take(120));
    assert!(starts_at_zero(&at), "120 is the longest field");
}
