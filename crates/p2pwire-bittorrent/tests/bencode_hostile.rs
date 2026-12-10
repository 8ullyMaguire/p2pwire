//! Hostile input the decoder must refuse, and refuse for the stated reason.
//!
//! A length is digits and a colon — a minus sign there reaches `d - b'0'` and would underflow.
//! A dictionary key is a byte string — a list in key position is a malformed dictionary, not a
//! pair to skip.

use p2pwire_bittorrent::bencode::{decode, DecodeError};

#[test]
fn a_length_is_digits_only() {
    assert_eq!(decode(b"1-2:x"), Err(DecodeError::MalformedLength));
    assert_eq!(decode(b"1+2:x"), Err(DecodeError::MalformedLength));
    assert_eq!(decode(b"1a:x"), Err(DecodeError::MalformedLength));
    // And the shortest spelling only.
    assert_eq!(decode(b"00:"), Err(DecodeError::NonCanonicalLength));
    assert_eq!(
        decode(b"0:"),
        Ok(p2pwire_bittorrent::bencode::Value::Bytes(vec![]))
    );
}

#[test]
fn a_key_is_a_byte_string() {
    assert_eq!(
        decode(b"dle1:ae"),
        Err(DecodeError::MalformedLength),
        "a list in key position"
    );
    assert_eq!(
        decode(b"di1ei2ee"),
        Err(DecodeError::MalformedLength),
        "an integer in key position"
    );
    assert_eq!(
        decode(b"d1:ai1e1:ai2ee"),
        Err(DecodeError::DuplicateKey(b"a".to_vec())),
        "a duplicate key is named"
    );
    assert_eq!(
        decode(b"d1:bi1e1:ai2ee"),
        Err(DecodeError::UnsortedKeys),
        "descending keys are unsorted"
    );
}

#[test]
fn an_integer_keeps_its_sign_and_closing_byte() {
    assert_eq!(
        decode(b"i-5e"),
        Ok(p2pwire_bittorrent::bencode::Value::Int(-5))
    );
    assert_eq!(
        decode(b"i5E"),
        Err(DecodeError::MalformedInteger),
        "E is not an integer byte at all — the class check runs first"
    );
    assert_eq!(
        decode(b"i5"),
        Err(DecodeError::UnexpectedEnd),
        "digits and no closing byte is a truncation"
    );
    assert_eq!(decode(b"i-0e"), Err(DecodeError::NegativeZero));
    assert_eq!(decode(b"i05e"), Err(DecodeError::NonCanonicalInteger));
    // i64::MIN is representable because the magnitude is accumulated negatively.
    assert_eq!(
        decode(b"i-9223372036854775808e"),
        Ok(p2pwire_bittorrent::bencode::Value::Int(i64::MIN))
    );
    assert_eq!(
        decode(b"i9223372036854775808e"),
        Err(DecodeError::IntegerOverflow)
    );
}
