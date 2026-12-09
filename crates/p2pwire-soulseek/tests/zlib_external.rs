//! The zlib decoder, checked against Python's zlib.
//!
//! The fixture streams in `zlib_fixtures.rs` were produced by
//! `zlib.compress(data, 9)` in CPython. Two of them use **dynamic Huffman** blocks
//! (BTYPE=2), which this crate's encoder never emits but which every real Soulseek peer
//! sends — so a decoder validated only against its own stored-block output would pass
//! its tests and fail on the first real search result.

mod zlib_fixtures;

use p2pwire_soulseek::zlib_decompress;

fn hex(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

/// The payload each case compresses, rebuilt deterministically.
fn expected(name: &str) -> Vec<u8> {
    match name {
        "empty" => vec![],
        "one" => b"a".to_vec(),
        "repeat" => b"abc".repeat(300),
        "binary" => (0..256u32).map(|b| b as u8).collect::<Vec<_>>().repeat(9),
        "text9" => b"the quick brown fox jumps over the lazy dog. ".repeat(500),
        "big" => (0..200_000u32).map(|i| ((i * 7) % 251) as u8).collect(),
        other => panic!("unknown fixture {other}"),
    }
}

#[test]
fn every_python_stream_decompresses_to_the_original() {
    for (name, hexs, btype, len) in zlib_fixtures::CASES {
        let packed = hex(hexs);
        let got = zlib_decompress(&packed)
            .unwrap_or_else(|e| panic!("{name} (btype {btype}): {e}"));
        let want = expected(name);
        assert_eq!(got.len(), *len, "{name}: wrong length");
        assert_eq!(got, want, "{name}: wrong bytes");
    }
}

#[test]
fn the_dynamic_huffman_cases_really_are_dynamic() {
    // Without this, the two BTYPE=2 cases could silently become stored blocks and the
    // test would prove nothing about the decoder's Huffman path.
    let dynamic: Vec<&str> = zlib_fixtures::CASES
        .iter()
        .filter(|(_, _, btype, _)| *btype == 2)
        .map(|(name, _, _, _)| *name)
        .collect();
    assert!(
        dynamic.len() >= 2,
        "need at least two dynamic-Huffman fixtures, have {dynamic:?}"
    );
    assert!(dynamic.contains(&"text9") && dynamic.contains(&"big"));
}

#[test]
fn a_stream_whose_trailer_is_wrong_is_rejected() {
    // Adler-32 catches a truncation that happens to land on a block boundary: the
    // blocks decode, the data is short, and only the trailer notices.
    for (name, hexs, _, _) in zlib_fixtures::CASES {
        let mut packed = hex(hexs);
        if packed.len() < 8 {
            continue;
        }
        let last = packed.len() - 1;
        packed[last] ^= 0xff;
        assert!(
            zlib_decompress(&packed).is_err(),
            "{name}: a corrupted trailer must be refused"
        );
    }
}

#[test]
fn our_own_stored_encoder_output_is_accepted_by_pythons_zlib_semantics() {
    // The other direction: this crate writes stored blocks, and the Adler-32 it writes
    // must be the one a compliant decoder expects. That value is checked by
    // construction in tests/codec.rs against Python's adler32 for a known input.
    for (name, _, _, len) in zlib_fixtures::CASES {
        let plain = expected(name);
        let ours = p2pwire_soulseek::zlib_compress(&plain);
        assert!(ours.len() >= plain.len() + 6, "{name}: header+trailer+framing");
        let _ = len;
        assert_eq!(zlib_decompress(&ours).unwrap(), plain, "{name}");
    }
}

#[test]
fn a_run_of_one_byte_is_a_distance_one_match() {
    // `zlib.compress(b"a" * 512, 9)` in CPython -> 14 bytes, ending in a match whose
    // distance is 1. Nothing else in this suite forces distance code 0, whose base is
    // the entry a `1 -> 2` mutation moves.
    let compressed = hex("78da4b4c1c05231900006e5ec201");
    let out = zlib_decompress(&compressed).expect("decompresses");
    assert_eq!(out, vec![b'a'; 512]);
}

#[test]
fn a_distance_one_match_at_the_second_byte_copies_the_previous_byte() {
    // Hand-built: header, literal 'a', then length symbol 257 (3 bytes) at distance
    // code 0, then end-of-block. Python's `zlib.decompress` returns b"aaaa" for this
    // exact byte string, so it is a legal stream and not a construction of ours.
    //
    // Distance code 0 has base 1. With the base mutated to 2 the copy starts two bytes
    // back from an output that is only one byte long, which is not a wrong answer but
    // an error -- and no compressor emits this shape (a 512-'a' run from CPython does
    // not), so it takes a crafted stream to reach the entry.
    let out = zlib_decompress(&hex("789c4b04020003ce0185")).expect("decompresses");
    assert_eq!(out, b"aaaa");
}
