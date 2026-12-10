//! The info hashes: the span they cover, which field gates each one, and the hex form.

use p2pwire_bittorrent::Value;
use p2pwire_bittorrent::{InfoHashes, MetaError, Span, Torrent};

/// `{"length": 40000, "name": "n6", "piece length": 16384, "pieces": 20 bytes 00..20}`, keys sorted.
const INFO_WITH_PIECES: &[u8] = b"d6:lengthi40000e4:name2:n612:piece lengthi16384e6:pieces20:\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13e";

/// The same shape without `pieces`, so no v1 hash is produced.
const INFO_NO_PIECES: &[u8] = b"d6:lengthi40000e4:name2:n012:piece lengthi16384ee";

fn torrent(info: &[u8]) -> Vec<u8> {
    let mut v = Vec::from(b"d4:info".as_slice());
    v.extend_from_slice(info);
    v.push(b'e');
    v
}

#[test]
fn the_v1_hash_is_twenty_bytes_and_zero_padded() {
    // This info dictionary hashes to 9614d98900fa… — byte 4 is 0x00, so an unpadded formatter
    // renders it as a single `0` and the hex comes out 39 characters, which no tracker accepts.
    let buf = torrent(INFO_WITH_PIECES);
    let t = Torrent::parse(&buf).expect("parses");
    let hashes = t.info_hashes(&buf);
    assert_eq!(
        hashes.v1_hex().as_deref(),
        Some("7c00b0f09cb26fd032aa6e00b6a4de64dbea552e")
    );
    assert_eq!(hashes.v1_hex().unwrap().len(), 40);
    assert_eq!(hashes.v2_hex(), None, "a v1 torrent has no v2 hash");
    assert!(!hashes.is_hybrid());

    // The span is the info dictionary, not the file: hashing the whole buffer is a different
    // value, so the assertion above cannot be satisfied by the wrong slice.
    assert_ne!(
        p2pwire_bittorrent::sha1(&buf),
        p2pwire_bittorrent::sha1(INFO_WITH_PIECES)
    );
}

#[test]
fn only_meta_version_two_gets_a_v2_hash() {
    let v2 = b"d12:meta versioni2e4:name1:x12:piece lengthi16384ee";
    let buf = torrent(v2);
    let t = Torrent::parse(&buf).expect("parses");
    let hashes = t.info_hashes(&buf);
    assert_eq!(hashes.v2, Some(p2pwire_bittorrent::sha256(v2)));
    assert_eq!(hashes.v1, None, "no pieces field, so no v1 hash");

    // A newer version is refused outright: BEP 52 says to check this field first.
    let future = b"d12:meta versioni3e4:name1:x12:piece lengthi16384ee";
    let buf = torrent(future);
    assert_eq!(
        Torrent::parse(&buf),
        Err(MetaError::UnsupportedMetaVersion(3))
    );

    // And `info_hashes` itself, which is public and takes any `Torrent`: version 3 is not 2.
    let t = Torrent {
        root: Value::Dict(vec![]),
        info: Value::Dict(vec![(b"meta version".to_vec(), Value::Int(3))]),
        info_span: Span { start: 0, end: 0 },
        name: None,
        total_length: None,
        piece_count: None,
        piece_layers: None,
    };
    let hashes = t.info_hashes(b"xx");
    assert_eq!(hashes, InfoHashes { v1: None, v2: None });
}

#[test]
fn the_piece_count_uses_the_size_and_the_piece_length() {
    let buf = torrent(INFO_NO_PIECES);
    let t = Torrent::parse(&buf).expect("parses");
    // ceil(40000 / 16384) == 3. Asking the chunker the other way round gives ceil(16384 / 40000) == 1.
    assert_eq!(t.piece_count_for_size(), Some(3));
    assert_eq!(t.piece_length(), Some(16384));

    // A zero piece length is not a chunking: it must be refused, not divided by.
    let zero = b"d6:lengthi40000e4:name1:x12:piece lengthi0ee";
    let buf = torrent(zero);
    let t = Torrent::parse(&buf).expect("parses");
    assert_eq!(t.piece_length(), None);
    assert_eq!(t.piece_count_for_size(), None);
}
