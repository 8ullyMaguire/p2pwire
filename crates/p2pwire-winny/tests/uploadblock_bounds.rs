//! The upload block's two bounds: a tail is at least a digest, and a header is at least nine.
//!
//! A tail of exactly sixteen bytes is legal — the digest with no payload — while fifteen is not.
//! A message of exactly nine bytes is a header and nothing else, and the dispatcher hands the
//! handler a tail of zero, which is its own error rather than a truncation.

use p2pwire_winny::uploadblock::{cipher_len, UploadBlock, DIGEST_LEN, HEADER_LEN, TAG};
use p2pwire_winny::WinnyError;

fn header() -> Vec<u8> {
    let mut b = vec![TAG];
    b.extend_from_slice(&7u32.to_le_bytes());
    b.extend_from_slice(&9u32.to_le_bytes());
    b
}

#[test]
fn a_tail_of_exactly_a_digest_is_accepted() {
    let mut b = header();
    b.extend_from_slice(&[0xab; DIGEST_LEN]);
    let u = UploadBlock::parse(&b).expect("a digest with no payload is a legal tail");
    assert_eq!(u.work, 7);
    assert_eq!(u.block, 9);
    assert_eq!(u.digest, [0xab; DIGEST_LEN]);
    assert!(u.payload.is_empty());
}

#[test]
fn a_tail_one_byte_short_of_a_digest_is_short() {
    let mut b = header();
    b.extend_from_slice(&[0u8; DIGEST_LEN - 1]);
    assert_eq!(
        UploadBlock::parse(&b),
        Err(WinnyError::ShortTail {
            need: DIGEST_LEN,
            got: DIGEST_LEN - 1
        })
    );
}

#[test]
fn a_header_and_nothing_else_has_a_zero_tail() {
    // Nine bytes exactly: the header guard passes, the tail is zero, and that is ShortTail —
    // not Truncated.
    let b = header();
    assert_eq!(b.len(), 1 + HEADER_LEN);
    assert_eq!(
        UploadBlock::parse(&b),
        Err(WinnyError::ShortTail {
            need: DIGEST_LEN,
            got: 0
        })
    );
}

#[test]
fn the_length_helpers_agree_with_the_encoding() {
    let u = UploadBlock {
        work: 1,
        block: 2,
        digest: [0u8; DIGEST_LEN],
        payload: vec![9u8; 5],
    };
    assert_eq!(
        u.tail_len(),
        DIGEST_LEN + 5,
        "the tail is the digest plus the payload"
    );
    assert_eq!(u.wire_len(), 1 + HEADER_LEN + DIGEST_LEN + 5);
    let bytes = u.encode().expect("encode");
    assert_eq!(bytes.len(), u.wire_len());
    assert_eq!(UploadBlock::parse(&bytes).expect("round trip"), u);
    assert_eq!(
        cipher_len(u.tail_len()),
        5,
        "the handler ciphers the payload only"
    );
    assert_eq!(
        cipher_len(0),
        -(DIGEST_LEN as i64),
        "a zero tail is negative"
    );
}
