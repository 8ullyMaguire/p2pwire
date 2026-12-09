//! The bencode rules, each test written so it fails if the rule is absent.
//!
//! The five strictness rules exist because lenient decoders accept torrents that
//! two clients then disagree about. Each rule has a positive test (the canonical
//! form decodes) and a negative test (the non-canonical form is *rejected*, not
//! quietly accepted).

use p2pwire_bittorrent::bencode::{decode, decode_one, encode, DecodeError, Value};

// ---------------------------------------------------------------------------
// Rule 1: integers are canonical
// ---------------------------------------------------------------------------

#[test]
fn a_canonical_integer_decodes() {
    assert_eq!(decode(b"i0e").unwrap(), Value::Int(0));
    assert_eq!(decode(b"i42e").unwrap(), Value::Int(42));
    assert_eq!(decode(b"i-42e").unwrap(), Value::Int(-42));
    assert_eq!(
        decode(b"i9223372036854775807e").unwrap(),
        Value::Int(i64::MAX)
    );
    assert_eq!(
        decode(b"i-9223372036854775808e").unwrap(),
        Value::Int(i64::MIN)
    );
}

#[test]
fn a_leading_zero_in_an_integer_is_rejected() {
    // i03e is another spelling of i3e. Two spellings mean two info-hashes.
    assert_eq!(decode(b"i03e"), Err(DecodeError::NonCanonicalInteger));
    assert_eq!(decode(b"i00e"), Err(DecodeError::NonCanonicalInteger));
    assert_eq!(decode(b"i-05e"), Err(DecodeError::NonCanonicalInteger));
}

#[test]
fn negative_zero_is_rejected() {
    // -0 is its own defect, not a leading-zero one: the digits are canonical and
    // the sign is what makes it non-canonical. A client that normalises -0 to 0
    // agrees with itself and disagrees with the wire.
    assert_eq!(decode(b"i-0e"), Err(DecodeError::NegativeZero));
    // and the leading-zero path still reports itself, so the two are separable
    assert_eq!(decode(b"i-00e"), Err(DecodeError::NonCanonicalInteger));
    assert_eq!(decode(b"i-01e"), Err(DecodeError::NonCanonicalInteger));
}

#[test]
fn an_empty_or_unterminated_integer_is_rejected() {
    assert_eq!(decode(b"ie"), Err(DecodeError::MalformedInteger));
    assert_eq!(decode(b"i42"), Err(DecodeError::UnexpectedEnd));
    assert_eq!(decode(b"i4x2e"), Err(DecodeError::MalformedInteger));
    // a lone minus is not a number
    assert_eq!(decode(b"i-e"), Err(DecodeError::MalformedInteger));
}

#[test]
fn an_integer_that_overflows_i64_is_rejected() {
    assert_eq!(
        decode(b"i9223372036854775808e"),
        Err(DecodeError::IntegerOverflow)
    );
    assert_eq!(
        decode(b"i-9223372036854775809e"),
        Err(DecodeError::IntegerOverflow)
    );
}

// ---------------------------------------------------------------------------
// Rule 2: string lengths are canonical
// ---------------------------------------------------------------------------

#[test]
fn a_string_decodes_and_keeps_its_bytes() {
    assert_eq!(decode(b"0:").unwrap(), Value::Bytes(vec![]));
    assert_eq!(decode(b"3:abc").unwrap(), Value::Bytes(b"abc".to_vec()));
    // not text: bytes are bytes
    assert_eq!(decode(b"2:\xff\x00").unwrap(), Value::Bytes(vec![0xff, 0x00]));
}

#[test]
fn a_leading_zero_in_a_length_is_rejected() {
    // 03:abc is another spelling of 3:abc
    assert_eq!(decode(b"03:abc"), Err(DecodeError::NonCanonicalLength));
    assert_eq!(decode(b"00:"), Err(DecodeError::NonCanonicalLength));
}

#[test]
fn a_truncated_string_is_rejected_not_silently_short() {
    // 5:abc claims five bytes and supplies three. A lenient parser returns "abc".
    assert_eq!(decode(b"5:abc"), Err(DecodeError::UnexpectedEnd));
    assert_eq!(decode(b"3:ab"), Err(DecodeError::UnexpectedEnd));
}

#[test]
fn a_length_without_a_colon_is_rejected() {
    assert_eq!(decode(b"3abc"), Err(DecodeError::MalformedLength));
    assert_eq!(decode(b"3x:abc"), Err(DecodeError::MalformedLength));
}

// ---------------------------------------------------------------------------
// Rule 3: dictionary keys are sorted as raw bytes
// ---------------------------------------------------------------------------

#[test]
fn a_sorted_dictionary_decodes() {
    let v = decode(b"d3:bar4:spam3:fooi42ee").unwrap();
    match v {
        Value::Dict(d) => {
            assert_eq!(d.len(), 2);
            assert_eq!(d[0].0, b"bar");
            assert_eq!(d[0].1, Value::Bytes(b"spam".to_vec()));
            assert_eq!(d[1].0, b"foo");
            assert_eq!(d[1].1, Value::Int(42));
        }
        other => panic!("expected a dict, got {other:?}"),
    }
}

#[test]
fn an_unsorted_dictionary_is_rejected() {
    // Keys out of order. librqbit-bencode accepts this; the info-hash of a torrent
    // whose dict is unsorted is ambiguous, so this crate refuses it.
    assert_eq!(decode(b"d3:fooi42e3:bar4:spame"), Err(DecodeError::UnsortedKeys));
}

#[test]
fn keys_are_compared_as_raw_bytes_not_as_text() {
    // "Z" (0x5a) sorts before "a" (0x61) bytewise, but after it case-insensitively.
    // A decoder that lowercases or compares as str gets this wrong.
    let sorted = b"d1:Zi1e1:ai2ee";
    assert!(decode(sorted).is_ok(), "0x5A < 0x61, so this is sorted");

    let unsorted = b"d1:ai2e1:Zi1ee";
    assert_eq!(
        decode(unsorted),
        Err(DecodeError::UnsortedKeys),
        "a str comparison would wrongly accept this"
    );

    // the prefix rule: "ab" < "abc" because the shorter is a prefix
    assert!(decode(b"d2:abi1e3:abci2ee").is_ok());
}

#[test]
fn a_duplicate_key_is_rejected() {
    // Sorted order, but the same key twice. RFC/BEP say one key, one value.
    assert_eq!(
        decode(b"d1:ai1e1:ai2ee"),
        Err(DecodeError::DuplicateKey(b"a".to_vec()))
    );
}

#[test]
fn nested_dictionaries_are_checked_too() {
    // The rule applies at every depth, not just the top.
    assert_eq!(
        decode(b"d1:ad3:fooi1e3:bari2eee"),
        Err(DecodeError::UnsortedKeys)
    );
    assert_eq!(
        decode(b"d1:ad1:ai1e1:ai2eee"),
        Err(DecodeError::DuplicateKey(b"a".to_vec()))
    );
}

// ---------------------------------------------------------------------------
// Rule 4: structure
// ---------------------------------------------------------------------------

#[test]
fn lists_and_their_order_are_preserved() {
    let v = decode(b"li1ei2ei3ee").unwrap();
    match v {
        Value::List(l) => {
            assert_eq!(l, vec![Value::Int(1), Value::Int(2), Value::Int(3)]);
        }
        other => panic!("expected a list, got {other:?}"),
    }
    // list order is NOT sorted: li3ei1ee is valid and stays as written
    let v = decode(b"li3ei1ee").unwrap();
    assert_eq!(v, Value::List(vec![Value::Int(3), Value::Int(1)]));
}

#[test]
fn an_empty_list_and_an_empty_dict_decode() {
    assert_eq!(decode(b"le").unwrap(), Value::List(vec![]));
    assert_eq!(decode(b"de").unwrap(), Value::Dict(vec![]));
}

#[test]
fn an_unterminated_list_or_dict_is_rejected() {
    assert_eq!(decode(b"li1e"), Err(DecodeError::UnexpectedEnd));
    assert_eq!(decode(b"d1:ai1e"), Err(DecodeError::UnexpectedEnd));
}

#[test]
fn unknown_tags_and_trailing_bytes_are_rejected() {
    assert_eq!(decode(b"x"), Err(DecodeError::UnexpectedByte(b'x')));
    // two values where one was asked for
    assert_eq!(decode(b"i1ei2e"), Err(DecodeError::TrailingBytes(3)));
}

// ---------------------------------------------------------------------------
// The encoder writes only the canonical form
// ---------------------------------------------------------------------------

#[test]
fn the_encoder_sorts_dictionary_keys() {
    let v = Value::Dict(vec![
        (b"foo".to_vec(), Value::Int(42)),
        (b"bar".to_vec(), Value::Bytes(b"spam".to_vec())),
    ]);
    assert_eq!(encode(&v), b"d3:bar4:spam3:fooi42ee");
}

#[test]
fn the_encoder_writes_the_shortest_integer() {
    assert_eq!(encode(&Value::Int(0)), b"i0e");
    assert_eq!(encode(&Value::Int(-1)), b"i-1e");
    assert_eq!(encode(&Value::Int(1000)), b"i1000e");
}

#[test]
fn encode_then_decode_is_the_identity_on_canonical_input() {
    for bytes in [
        &b"i0e"[..],
        b"3:abc",
        b"le",
        b"de",
        b"li1ei2ee",
        b"d3:bar4:spam3:fooi42ee",
        b"d1:ad1:bi2eee",
    ] {
        let v = decode(bytes).unwrap();
        assert_eq!(encode(&v), bytes, "round trip changed {bytes:?}");
    }
}

#[test]
fn encoding_a_dict_built_backwards_still_produces_sorted_output() {
    let v = Value::Dict(vec![
        (b"c".to_vec(), Value::Int(3)),
        (b"a".to_vec(), Value::Int(1)),
        (b"b".to_vec(), Value::Int(2)),
    ]);
    assert_eq!(encode(&v), b"d1:ai1e1:bi2e1:ci3ee");
}

// ---------------------------------------------------------------------------
// decode_one: useful when a stream has a value followed by other data
// ---------------------------------------------------------------------------

#[test]
fn decode_one_reports_how_many_bytes_it_used() {
    let (v, used) = decode_one(b"i42eREST").unwrap();
    assert_eq!(v, Value::Int(42));
    assert_eq!(used, 4);
}

#[test]
fn a_deeply_nested_value_does_not_blow_the_stack() {
    // 10,000 nested lists. A recursive-descent parser that does not bound depth
    // is a stack-overflow denial of service on a hostile torrent.
    let mut buf = vec![b'l'; 10_000];
    buf.extend(std::iter::repeat_n(b'e', 10_000));
    // Either it parses or it refuses on depth — but it must not abort the process.
    match decode(&buf) {
        Ok(_) | Err(DecodeError::TooDeep) => {}
        Err(e) => panic!("unexpected error for deep nesting: {e:?}"),
    }
}

#[test]
fn a_multi_digit_length_is_accumulated_in_base_ten() {
    // Every length fixture in this file is a single digit, so a base other than ten
    // decodes them all correctly. `10:` is the smallest length that can tell.
    assert_eq!(
        decode(b"10:abcdefghij").unwrap(),
        Value::Bytes(b"abcdefghij".to_vec())
    );
    assert_eq!(
        decode(b"12:ab").is_err(),
        true,
        "twelve asked for but only two present"
    );
}
