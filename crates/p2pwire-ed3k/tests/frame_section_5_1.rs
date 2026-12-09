//! §5.1's frame header, tested against the spec's own numbers.
//!
//! Every assertion cites a section: 5.1 for the layout and the tag-width rule, 5.2 for the
//! 1 MiB body cap and the non-canonical varint, 0 for the varint definition.

use p2pwire_ed3k::frame::{parse_header, read_varint, write_header, FrameError, FrameHeader};
use p2pwire_ed3k::MAX_FRAME_BODY;

#[test]
fn the_tag_is_the_type_shifted_once_with_the_z_bit_low() {
    // §5.1: `tag varint (type << 1) | z`. Hello is type 1; uncompressed its tag is 2.
    let (h, used) = parse_header(&[0x02, 0x00]).expect("two one-byte varints");
    assert_eq!(h.msg_type, 1, "Hello, §5.1's table");
    assert!(!h.zstd);
    assert_eq!(h.len, 0);
    assert_eq!(used, 2);

    // The same type with z set: tag 3.
    let (h, _) = parse_header(&[0x03, 0x00]).expect("z bit set");
    assert_eq!(h.msg_type, 1);
    assert!(h.zstd, "§5.1: z = 1 means the body is zstd-compressed");
}

#[test]
fn types_one_to_sixty_three_keep_a_one_byte_tag() {
    // §5.1: "Types 1–63 keep the tag at one byte; 64 and up take two."
    let mut buf = Vec::new();
    write_header(FrameHeader { msg_type: 63, zstd: false, len: 0 }, &mut buf);
    assert_eq!(buf.len(), 2, "tag 126 fits in one byte, plus len: {buf:?}");

    let mut buf = Vec::new();
    write_header(FrameHeader { msg_type: 64, zstd: false, len: 0 }, &mut buf);
    assert_eq!(buf.len(), 3, "tag 128 needs two bytes, plus len: {buf:?}");
}

#[test]
fn a_len_above_one_mebibyte_is_an_unparseable_header() {
    // §5.1/§5.2: `len` above 1 MiB fails. Exactly 1 MiB is allowed.
    assert_eq!(MAX_FRAME_BODY, 1024 * 1024, "§5.2's cap, absolutely");

    let mut ok = Vec::new();
    write_header(FrameHeader { msg_type: 8, zstd: false, len: MAX_FRAME_BODY }, &mut ok);
    let (h, _) = parse_header(&ok).expect("exactly the cap parses");
    assert_eq!(h.len, MAX_FRAME_BODY);

    let mut over = Vec::new();
    write_header(FrameHeader { msg_type: 8, zstd: false, len: MAX_FRAME_BODY + 1 }, &mut over);
    assert_eq!(
        parse_header(&over),
        Err(FrameError::BodyTooLarge(MAX_FRAME_BODY + 1)),
        "§5.1: len above 1 MiB does not parse"
    );
}

#[test]
fn a_varint_longer_than_its_value_needs_is_accepted() {
    // §0/§5.1: "A varint longer than its value needs is accepted." Zero as 0x80 0x00.
    let (v, used) = read_varint(&[0x80, 0x00]).expect("non-shortest zero is legal");
    assert_eq!(v, 0);
    assert_eq!(used, 2);
}

#[test]
fn a_varint_past_ten_bytes_is_refused() {
    // §5.1: "A frame header does not parse when tag or len is a varint > 10 bytes."
    assert_eq!(read_varint(&[0x80; 11]), Err(FrameError::BadVarint));
}

#[test]
fn a_truncated_header_asks_for_more() {
    assert_eq!(parse_header(&[]), Err(FrameError::Incomplete));
    // Tag present, len missing.
    assert_eq!(parse_header(&[0x02]), Err(FrameError::Incomplete));
}
