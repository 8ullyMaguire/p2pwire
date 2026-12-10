//! Canonical-form rules every torrent passes through, and the boundaries around them.

use p2pwire_bittorrent::bencode::MAX_DEPTH;
use p2pwire_bittorrent::{decode, decode_one, DecodeError, Value};

#[test]
fn the_only_spelling_of_a_length_is_the_shortest_one() {
    assert_eq!(decode(b"0:"), Ok(Value::Bytes(Vec::new())));
    assert_eq!(decode(b"3:abc"), Ok(Value::Bytes(b"abc".to_vec())));
    assert_eq!(decode(b"05:abcde"), Err(DecodeError::NonCanonicalLength));
    assert_eq!(decode(b"00:"), Err(DecodeError::NonCanonicalLength));
    // A string that ends exactly at the buffer end is complete, not truncated.
    assert_eq!(decode_one(b"3:abc"), Ok((Value::Bytes(b"abc".to_vec()), 5)));
    assert_eq!(decode(b"4:abc"), Err(DecodeError::UnexpectedEnd));
}

#[test]
fn integers_are_canonical_and_i64_min_is_representable() {
    assert_eq!(decode(b"i0e"), Ok(Value::Int(0)));
    assert_eq!(decode(b"i3e"), Ok(Value::Int(3)));
    assert_eq!(decode(b"i-1e"), Ok(Value::Int(-1)));
    assert_eq!(decode(b"i-0e"), Err(DecodeError::NegativeZero));
    assert_eq!(decode(b"i05e"), Err(DecodeError::NonCanonicalInteger));
    assert_eq!(decode(b"i-05e"), Err(DecodeError::NonCanonicalInteger));
    assert_eq!(decode(b"i-9223372036854775808e"), Ok(Value::Int(i64::MIN)));
    assert_eq!(
        decode(b"i9223372036854775808e"),
        Err(DecodeError::IntegerOverflow)
    );
}

#[test]
fn dictionary_keys_are_ordered_by_raw_bytes() {
    let sorted = b"d1:ai1e1:bi2ee";
    assert!(matches!(decode(sorted), Ok(Value::Dict(_))));
    assert_eq!(decode(b"d1:bi2e1:ai1ee"), Err(DecodeError::UnsortedKeys));
    assert_eq!(
        decode(b"d1:ai1e1:ai2ee"),
        Err(DecodeError::DuplicateKey(b"a".to_vec()))
    );
}

#[test]
fn the_depth_limit_is_two_hundred_and_fifty_six() {
    // The limit is pinned to a literal: a test that builds `MAX_DEPTH` levels passes whatever
    // that constant becomes, and so certifies nothing.
    assert_eq!(MAX_DEPTH, 256);

    let mut ok = vec![b'l'; 256];
    ok.extend(std::iter::repeat(b'e').take(256));
    assert!(
        matches!(decode(&ok), Ok(Value::List(_))),
        "256 nesting levels"
    );

    let mut deep = vec![b'l'; 257];
    deep.extend(std::iter::repeat(b'e').take(257));
    assert_eq!(decode(&deep), Err(DecodeError::TooDeep));
}
