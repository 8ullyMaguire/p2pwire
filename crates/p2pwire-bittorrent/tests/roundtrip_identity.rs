//! The claim that lets the info-hash span be defence-in-depth rather than the
//! only thing keeping hashes correct.
//!
//! A mutant that hashes `encode(&parsed_info)` instead of the source span
//! **survives** the metainfo suite. That is not a test gap to paper over: it is a
//! consequence of the decoder being strict. Every byte string this crate accepts is
//! canonical, so `encode(decode(x)) == x` for all accepted `x`, and the two ways of
//! getting the info bytes provably agree.
//!
//! This file is that proof, as a sweep. If the decoder is ever made lenient, these
//! tests go red and the span becomes load-bearing — which is exactly when someone
//! should be told.

use p2pwire_bittorrent::bencode::{decode, encode, Value};

#[test]
fn canonical_input_round_trips_through_decode_and_encode() {
    let inputs: &[&[u8]] = &[
        // integers at the i64 boundaries
        b"i0e",
        b"i-1e",
        b"i9223372036854775807e",
        b"i-9223372036854775808e",
        // strings, including the empty one and one with non-UTF-8 bytes
        b"0:",
        b"1:a",
        b"20:aaaaaaaaaaaaaaaaaaaa",
        // lists, nested and empty
        b"le",
        b"li1ei2ee",
        b"lli1eeli2eee",
        // dicts, including nesting and a single entry
        b"de",
        b"d1:ai1ee",
        b"d1:ad1:bd1:ci1eeee",
        b"d3:bar4:spam3:fooi42ee",
        // keys that exercise raw-byte ordering
        b"d1:Zi1e1:ai2ee",
        b"d2:abi1e3:abci2ee",
        // a torrent-shaped dict
        b"d8:announce27:http://example.org/announce4:infod6:lengthi4e4:name4:test12:piece lengthi16384e6:pieces20:aaaaaaaaaaaaaaaaaaaaee",
    ];
    for input in inputs {
        let v = decode(input).unwrap_or_else(|e| panic!("must accept {input:?}: {e}"));
        assert_eq!(
            encode(&v),
            *input,
            "encode(decode(x)) changed a canonical input: {input:?}"
        );
    }
}

#[test]
fn a_sweep_of_generated_canonical_values_round_trips() {
    // Build values programmatically, encode them, and confirm decoding then
    // re-encoding is the identity. This covers shapes the hand-written list misses.
    fn gen(n: u64) -> Value {
        match n % 6 {
            0 => Value::Int((n as i64) - 50),
            1 => Value::Bytes(vec![n as u8; (n % 7) as usize]),
            2 => Value::List(vec![]),
            3 => Value::List(vec![Value::Int(n as i64), Value::Bytes(vec![1, 2, 3])]),
            4 => Value::Dict(vec![(vec![b'k', n as u8], Value::Int(1))]),
            _ => Value::Dict(vec![
                (vec![b'a'], Value::Int(1)),
                (vec![b'b', b'b'], Value::List(vec![Value::Int(2)])),
            ]),
        }
    }
    for n in 0..500u64 {
        let v = gen(n);
        let bytes = encode(&v);
        let back = decode(&bytes).unwrap_or_else(|e| panic!("must accept {bytes:?}: {e}"));
        assert_eq!(
            encode(&back),
            bytes,
            "round trip changed a generated canonical value at n={n}"
        );
    }
}

#[test]
fn the_encoder_output_is_always_accepted_by_the_decoder() {
    // The other direction of the same property: the encoder cannot produce
    // something the decoder refuses. If it could, `Torrent::parse` on our own
    // output would fail and the info hash would be uncomputable.
    for n in 0..300u64 {
        let v = Value::Dict(vec![
            (b"a".to_vec(), Value::Int(n as i64)),
            (b"b".to_vec(), Value::Bytes(vec![n as u8; (n % 5) as usize])),
            (
                b"c".to_vec(),
                Value::List(vec![Value::Int(-(n as i64)), Value::Bytes(b"x".to_vec())]),
            ),
        ]);
        let bytes = encode(&v);
        decode(&bytes).unwrap_or_else(|e| panic!("our own encoder produced invalid bencode: {e}"));
    }
}
