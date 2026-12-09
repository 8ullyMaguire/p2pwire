//! The four widths of `compact-encoding`'s unsigned integer, including the widest one.

use p2pwire_hypercore::varint::{decode_uint, uint_bytes};

#[test]
fn each_width_boundary_picks_its_own_form() {
    // The boundary value belongs to the narrow form: 0xfc is one byte, 0xfd needs three.
    for (n, len, prefix) in [
        (0x00u64, 1usize, 0x00u8),
        (0xfc, 1, 0xfc),
        (0xfd, 3, 0xfd),
        (0xffff, 3, 0xfd),
        (0x1_0000, 5, 0xfe),
        (0xffff_ffff, 5, 0xfe),
        (0x1_0000_0000, 9, 0xff),
    ] {
        let b = uint_bytes(n);
        assert_eq!(b.len(), len, "{n:#x} must take {len} bytes, got {b:02x?}");
        assert_eq!(b[0], prefix, "{n:#x} prefix");
        assert_eq!(decode_uint(&b, 0).unwrap(), (n, len), "{n:#x} round trip");
    }
}

#[test]
fn every_payload_is_little_endian() {
    assert_eq!(uint_bytes(0x1234), vec![0xfd, 0x34, 0x12]);
    assert_eq!(uint_bytes(0x1234_5678), vec![0xfe, 0x78, 0x56, 0x34, 0x12]);
    let wide = 0x0123_4567_89ab_cdefu64;
    let b = uint_bytes(wide);
    assert_eq!(b.len(), 9);
    assert_eq!(b[0], 0xff);
    assert_eq!(&b[1..], &wide.to_le_bytes());
    assert_eq!(decode_uint(&b, 0).unwrap(), (wide, 9));
}

#[test]
fn a_wide_value_one_byte_short_is_truncation() {
    let wide = 0x0123_4567_89ab_cdefu64;
    let b = uint_bytes(wide);
    for cut in 1..b.len() {
        assert!(decode_uint(&b[..cut], 0).is_err(), "{} bytes is short", cut);
    }
}

#[test]
fn a_value_written_in_a_wider_form_than_it_needs_is_refused() {
    // Each of these decodes to a value the encoder would have written in a narrower form.
    assert!(
        decode_uint(&[0xfd, 0x10, 0x00], 0).is_err(),
        "0x10 as a two byte value"
    );
    assert!(
        decode_uint(&[0xfe, 0x00, 0x01, 0x00, 0x00], 0).is_err(),
        "0x100 as a four byte value"
    );
    let mut wide = vec![0xff];
    wide.extend_from_slice(&0x1_0000_0000u64.to_le_bytes());
    assert!(decode_uint(&wide, 0).is_ok());
}
