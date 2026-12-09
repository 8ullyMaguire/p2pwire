//! The body codec: zlib, and the client's own compressor is lossy in both directions.
//!
//! `org.filetopia.core.util.Zlib` uses `new Deflater()` / `new Inflater()` — the no-argument
//! constructors, so **zlib-wrapped** RFC 1950 streams, not raw deflate. But both directions
//! size their output buffer from the length they were handed, not from what the stream says:
//!
//! ```text
//! compress(in):      out = new byte[in.length];    n = deflater.deflate(out); copy n bytes
//! decompress(comp):  out = new byte[CalcSize(comp.length)]; n = inflater.inflate(out); ...
//! ```
//!
//! So a compressed stream longer than its plaintext is truncated, and a plaintext larger than
//! `CalcSize(compressed)` is truncated too. Measured: `Zlib.compress` of 1000 `'a'` is 17 bytes
//! and `Zlib.decompress` of that returns **512**. This crate therefore ships a **correct** codec
//! and says so; the question that matters for interop is only whether a valid stream is
//! accepted, which is tested below against the client's decoder.

use p2pwire_filetopia::zlib::{inflate, deflate};


fn ramp(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(7).wrapping_add(3)).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len() / 2).map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex")).collect()
}

#[test]
fn the_clients_own_compressor_output_cannot_be_inflated_at_all() {
    // Every stream `Zlib.compress` emits is cut to `in.length` bytes, so even the 64-byte
    // stored-block case loses its adler trailer: `inflate` reports `incomplete deflate stream`.
    // There is therefore no "client stream -> this crate" direction to test; the defect is in
    // the sender, not in the format.
    let stream = unhex("789c014000bfff030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b");
    assert_eq!(stream.len(), 64, "the output buffer was the input length, not the compressed length");
    let err = inflate(&stream).expect_err("a truncated zlib stream must not inflate");
    assert!(format!("{err}").contains("incomplete"), "got {err}");
}

#[test]
fn the_clients_compressor_returns_exactly_the_plaintext_length_and_the_decompressor_truncates() {
    // n=64 ramp: compressed to 64 bytes, i.e. a stored block that exactly fits.
    let stream = unhex("789c014000bfff030a11181f262d343b424950575e656c737a81888f969da4abb2b9c0c7ced5dce3eaf1f8ff060d141b222930373e454c535a61686f767d848b");
    assert_eq!(stream.len(), 64, "the output buffer was the input length");
    // 1000 'a' compresses to 17 bytes, and the client's own decompressor returns 512 of them.
    let tiny = unhex("789c4b4c1c05a360140c770000f9d87af8");
    assert_eq!(tiny.len(), 17);
    assert_eq!(inflate(&tiny).expect("inflate").len(), 1000, "the stream itself is complete");
}

#[test]
fn the_crate_round_trips_at_many_lengths_including_incompressible_and_highly_compressible() {
    for n in [0usize, 1, 2, 15, 16, 63, 64, 65, 255, 256, 4096] {
        for payload in [ramp(n), vec![b'a'; n], vec![0u8; n]] {
            let z = deflate(&payload).expect("deflate");
            assert_eq!(inflate(&z).expect("inflate"), payload, "n={n}");
        }
    }
}

#[test]
fn the_stream_carries_the_zlib_header_not_raw_deflate() {
    let z = deflate(b"hello").expect("deflate");
    // 0x78 is the CMF byte: deflate, 32K window. Raw deflate would not start with it.
    assert_eq!(z[0], 0x78, "no-argument Deflater emits a zlib wrapper");
    let z9 = deflate(&vec![b'a'; 5000]).expect("deflate");
    assert!(z9.len() < 5000 / 10, "a correct compressor actually shrinks highly repetitive input");
    assert_eq!(inflate(&z9).expect("inflate").len(), 5000);
}

#[test]
fn a_corrupt_stream_is_an_error_and_not_a_silent_empty_body() {
    let z = deflate(b"hello world").expect("deflate");
    let mut bad = z.clone();
    bad[0] = 0x00;
    assert!(inflate(&bad).is_err(), "a wrong CMF byte must not decode as nothing");
    assert!(inflate(&z[..z.len() / 2]).is_err(), "a truncated stream must not decode silently");
}

#[test]
fn a_stream_this_crate_produces_is_a_stream_the_client_accepts() {
    // `tests/fixtures/zlib_ours.tsv` holds four streams from `examples/print_zlib.rs` with the
    // verdict `java ZlibCheck` (the client's own `Zlib.decompress`) gave each. The crate must
    // inflate its own streams, and the fixture records which of them the client read in full.
    let fixture = include_str!("fixtures/zlib_ours.tsv");
    let mut full = 0;
    for line in fixture.lines() {
        if line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let n: usize = f[1].parse().expect("n");
        let payload = p2pwire_filetopia::zlib::unhex_pub(f[2]);
        let got = inflate(&payload).expect("inflate");
        assert_eq!(got.len(), n, "{}", f[0]);
        if f[3].starts_with("FULL") {
            full += 1;
        }
    }
    assert_eq!(full, 3, "the client read ramp64, ramp256 and empty in full; a1000 it truncated");
}
