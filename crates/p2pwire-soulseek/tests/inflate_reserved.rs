//! Reserved symbols in a fixed-Huffman block.
//!
//! RFC 1951's fixed distance code carries 32 five-bit codes, and 30 and 31 have no meaning;
//! the fixed literal/length code carries 288, and 286 and 287 have none either. A decoder that
//! indexes a 30-entry table with 30 panics on a peer's bytes, and one that pushes an unknown
//! literal symbol writes garbage into the file.
//!
//! The two byte strings below are hand-built fixed-Huffman blocks, and CPython's zlib rejects
//! exactly these two with `invalid literal/length code` and `invalid distance code` — so the
//! claim is that this crate refuses for the same reason, not merely that it returns something.

use p2pwire_soulseek::inflate::inflate;

#[test]
fn a_reserved_literal_symbol_is_refused() {
    let err = inflate(&[0x1b, 0x03]).expect_err("symbol 286 has no meaning");
    let text = format!("{err}");
    assert!(
        text.contains("286") || text.to_lowercase().contains("literal"),
        "names the symbol it refused, got {text}"
    );
}

#[test]
fn a_reserved_distance_symbol_is_refused_not_indexed() {
    // `a`, then length 257 (three bytes), then distance symbol 30 — one past the table's end.
    let err = inflate(&[0x4b, 0x04, 0x3e]).expect_err("distance symbol 30 has no meaning");
    let text = format!("{err}");
    assert!(
        text.contains("30") || text.to_lowercase().contains("distance"),
        "names the symbol it refused, got {text}"
    );
}

#[test]
fn a_real_stream_still_decodes() {
    // CPython: zlib.compress(b"abcabcabcabcabcabcabc") = 78 9c 4b 4c 4a 4e c4 40 00 58 75 08 0b.
    // The overlap here is a distance of 3 with lengths of 18 — the copy runs forward through the
    // bytes it is writing, which is the rule the reserved codes must not be confused with.
    let raw = [0x4b, 0x4c, 0x4a, 0x4e, 0xc4, 0x40, 0x00];
    assert_eq!(inflate(&raw).expect("decode"), b"abcabcabcabcabcabcabc");
}
