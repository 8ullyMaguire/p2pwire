//! Hash correctness and metainfo behaviour, cross-checked against independent code.
//!
//! Two separate oracles:
//!
//! * `sha1`/`sha2` crates for the hash functions themselves — a hand-written SHA is
//!   the kind of code that is subtly wrong for one input length, and a bug there
//!   makes every info hash wrong while all the structural tests still pass.
//! * `librqbit` for the info-hash definition — it computes a v1 hash by hashing the
//!   serialised info dict, which is the same operation from a different codebase.

use p2pwire_bittorrent::bencode::encode;
use p2pwire_bittorrent::metainfo::{sha1, sha256, MetaError, Torrent};

use sha1::Digest as _;

// ---------------------------------------------------------------------------
// The hash functions, against the published vectors
// ---------------------------------------------------------------------------

#[test]
fn sha1_matches_the_published_vectors() {
    // FIPS 180 / RFC 3174 test suite. Each length is here because a SHA
    // implementation usually breaks at a specific padding boundary.
    let cases: &[(&[u8], &str)] = &[
        (b"", "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        (b"abc", "a9993e364706816aba3e25717850c26c9cd0d89d"),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "84983e441c3bd26ebaae4aa1f95129e5e54670f1",
        ),
        (
            b"abcdefghbcdefghicdefghijdefghijkefghijklfghijklmghijklmnhijklmnoijklmnopjklmnopqklmnopqrlmnopqrsmnopqrstnopqrstu",
            "a49b2446a02c645bf419f995b67091253a04a259",
        ),
    ];
    for (input, want) in cases {
        let got: String = sha1(input).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(&got, want, "sha1({} bytes)", input.len());
    }
}

#[test]
fn sha1_matches_the_sha1_crate_at_every_length_up_to_200() {
    // Length sweeps catch the padding bug: the boundary is at 55/56/64 bytes, and a
    // single vector at "abc" misses it.
    for n in 0..=200usize {
        let data: Vec<u8> = (0..n).map(|i| (i * 7 + 13) as u8).collect();
        let mut h = sha1::Sha1::new();
        h.update(&data);
        let want: [u8; 20] = h.finalize().into();
        assert_eq!(sha1(&data), want, "sha1 differed at {n} bytes");
    }
}

#[test]
fn sha256_matches_the_sha256_crate_at_every_length_up_to_200() {
    use sha2::Digest as _;
    for n in 0..=200usize {
        let data: Vec<u8> = (0..n).map(|i| (i * 11 + 5) as u8).collect();
        let mut h = sha2::Sha256::new();
        h.update(&data);
        let want: [u8; 32] = h.finalize().into();
        assert_eq!(sha256(&data), want, "sha256 differed at {n} bytes");
    }
}

#[test]
fn sha256_matches_the_published_vectors() {
    let cases: &[(&[u8], &str)] = &[
        (
            b"",
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        ),
        (
            b"abc",
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
        ),
        (
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq",
            "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
        ),
    ];
    for (input, want) in cases {
        let got: String = sha256(input).iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(&got, want, "sha256({} bytes)", input.len());
    }
}

// ---------------------------------------------------------------------------
// The info hash is over the ORIGINAL bytes
// ---------------------------------------------------------------------------


/// Build a torrent whose `info` value is `info`, encoded canonically.
///
/// Hand-written bencode fixtures in this file were wrong four times (a wrong
/// string length, two unbalanced dicts, a miscounted key). Building them from
/// `Value` makes the length arithmetic the encoder's problem, so a test can only
/// fail for a reason under test.
fn torrent_with(info: p2pwire_bittorrent::bencode::Value) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(b"d8:announce27:http://example.org/announce4:info");
    out.extend_from_slice(&encode(&info));
    out.push(b'e');
    out
}


/// A single-file v1 torrent, keys sorted as raw bytes.
fn v1_torrent() -> Vec<u8> {
    let info = p2pwire_bittorrent::bencode::Value::Dict(vec![
        (b"length".to_vec(), p2pwire_bittorrent::bencode::Value::Int(4)),
        (b"name".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(b"test".to_vec())),
        (
            b"piece length".to_vec(),
            p2pwire_bittorrent::bencode::Value::Int(16384),
        ),
        (
            b"pieces".to_vec(),
            p2pwire_bittorrent::bencode::Value::Bytes(vec![0xab; 20]),
        ),
    ]);
    let info_bytes = encode(&info);
    // Splice the info dict in as bencode, not as a byte string: a torrent's info
    // value is a dict, and a string there would parse but not be a torrent.
    let mut out = Vec::new();
    out.extend_from_slice(b"d8:announce27:http://example.org/announce4:info");
    out.extend_from_slice(&info_bytes);
    out.push(b'e');
    out
}

#[test]
fn the_info_hash_covers_the_info_dict_only() {
    let buf = v1_torrent();
    let t = Torrent::parse(&buf).expect("valid torrent");
    let raw = &buf[t.info_span.start..t.info_span.end];

    // The span must select exactly the info dict, starting with 'd' and balanced.
    assert_eq!(raw[0], b'd', "the span starts at the info dict");
    assert_eq!(*raw.last().unwrap(), b'e');

    // And it must be the same bytes as re-encoding the parsed info, because this
    // torrent is canonical. For a non-canonical source these would differ, which is
    // the whole reason the span exists.
    assert_eq!(raw, encode(&t.info).as_slice());

    let want: [u8; 20] = {
        let mut h = sha1::Sha1::new();
        h.update(raw);
        h.finalize().into()
    };
    assert_eq!(t.info_hashes(&buf).v1, Some(want));
}

#[test]
fn the_info_hash_uses_the_source_bytes_not_a_re_encoding() {
    // The decay this catches: a parser that decodes info into a struct and
    // re-serialises it. A re-encode loses any key the model does not carry, so two
    // torrents differing only in an unmodelled field would share an info hash.
    // Hashing the source span keeps the unknown key in.
    let info = p2pwire_bittorrent::bencode::Value::Dict(vec![
        (b"length".to_vec(), p2pwire_bittorrent::bencode::Value::Int(4)),
        (b"name".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(b"test".to_vec())),
        (b"piece length".to_vec(), p2pwire_bittorrent::bencode::Value::Int(16384)),
        (b"pieces".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(vec![0xab; 20])),
        (b"x-extra".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(b"abc".to_vec())),
    ]);
    let buf = torrent_with(info);
    let t = Torrent::parse(&buf).expect("valid, if unusual, torrent");
    let raw = &buf[t.info_span.start..t.info_span.end];
    assert!(
        raw.windows(7).any(|w| w == b"x-extra"),
        "the hashed bytes must include the unknown key"
    );
    let want: [u8; 20] = {
        let mut h = sha1::Sha1::new();
        h.update(raw);
        h.finalize().into()
    };
    assert_eq!(t.info_hashes(&buf).v1, Some(want));
}

#[test]
fn a_v2_only_torrent_gets_no_v1_hash() {
    // A pure v2 torrent (BEP 52) declares `meta version = 2` and has no `pieces`.
    // Giving it a v1 hash would make it announce itself to v1 peers as a torrent
    // it is not, and the fabricated hash would match nothing.
    let info = p2pwire_bittorrent::bencode::Value::Dict(vec![
        (b"file tree".to_vec(), p2pwire_bittorrent::bencode::Value::Dict(vec![])),
        (b"meta version".to_vec(), p2pwire_bittorrent::bencode::Value::Int(2)),
        (b"name".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(b"test".to_vec())),
        (b"piece length".to_vec(), p2pwire_bittorrent::bencode::Value::Int(16384)),
    ]);
    let buf = torrent_with(info);
    let t = Torrent::parse(&buf).expect("a v2-only torrent must parse");
    let h = t.info_hashes(&buf);
    assert!(h.v2.is_some(), "a v2 torrent has a v2 hash");
    assert!(h.v1.is_none(), "a v2-only torrent must NOT be given a v1 hash");
    assert!(!h.is_hybrid());
}

#[test]
fn a_hybrid_torrent_has_both_hashes() {
    // BEP 52's hybrid form: `pieces` (v1) plus `meta version = 2` (v2).
    let info = p2pwire_bittorrent::bencode::Value::Dict(vec![
        (b"length".to_vec(), p2pwire_bittorrent::bencode::Value::Int(4)),
        (b"meta version".to_vec(), p2pwire_bittorrent::bencode::Value::Int(2)),
        (b"name".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(b"test".to_vec())),
        (b"piece length".to_vec(), p2pwire_bittorrent::bencode::Value::Int(16384)),
        (b"pieces".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(vec![0xcd; 20])),
    ]);
    let buf = torrent_with(info);
    let t = Torrent::parse(&buf).expect("a hybrid torrent must parse");
    let h = t.info_hashes(&buf);
    assert!(h.v1.is_some(), "the v1 half");
    assert!(h.v2.is_some(), "the v2 half");
    assert!(h.is_hybrid());
    assert_eq!(h.v1_hex().unwrap().len(), 40);
    assert_eq!(h.v2_hex().unwrap().len(), 64);
}

#[test]
fn a_v1_torrent_has_no_v2_hash() {
    let buf = v1_torrent();
    let t = Torrent::parse(&buf).unwrap();
    let h = t.info_hashes(&buf);
    assert!(h.v1.is_some(), "a v1 torrent has a v1 hash");
    assert!(h.v2.is_none(), "and must not be given a fabricated v2 hash");
    assert!(!h.is_hybrid());
}

#[test]
fn the_torrent_fields_are_read() {
    let buf = v1_torrent();
    let t = Torrent::parse(&buf).unwrap();
    assert_eq!(t.name.as_deref(), Some("test"));
    assert_eq!(t.total_length, Some(4));
    assert_eq!(t.piece_count, Some(1));
}

#[test]
fn a_multi_file_torrent_sums_its_lengths() {
    let info = p2pwire_bittorrent::bencode::Value::Dict(vec![
        (
            b"files".to_vec(),
            p2pwire_bittorrent::bencode::Value::List(vec![
                p2pwire_bittorrent::bencode::Value::Dict(vec![(
                    b"length".to_vec(),
                    p2pwire_bittorrent::bencode::Value::Int(10),
                )]),
                p2pwire_bittorrent::bencode::Value::Dict(vec![(
                    b"length".to_vec(),
                    p2pwire_bittorrent::bencode::Value::Int(32),
                )]),
            ]),
        ),
        (b"name".to_vec(), p2pwire_bittorrent::bencode::Value::Bytes(b"dir".to_vec())),
        (
            b"piece length".to_vec(),
            p2pwire_bittorrent::bencode::Value::Int(16384),
        ),
        (
            b"pieces".to_vec(),
            p2pwire_bittorrent::bencode::Value::Bytes(vec![0u8; 40]),
        ),
    ]);
    let mut buf = Vec::new();
    buf.extend_from_slice(b"d4:info");
    buf.extend_from_slice(&encode(&info));
    buf.push(b'e');

    let t = Torrent::parse(&buf).unwrap();
    assert_eq!(t.total_length, Some(42));
    assert_eq!(t.piece_count, Some(2), "40 bytes of pieces is two 20-byte hashes");
}

// ---------------------------------------------------------------------------
// Refusals
// ---------------------------------------------------------------------------

#[test]
fn a_torrent_that_is_not_a_dictionary_is_refused() {
    assert_eq!(Torrent::parse(b"i42e"), Err(MetaError::NotADictionary));
}

#[test]
fn a_torrent_without_info_is_refused() {
    assert_eq!(
        Torrent::parse(b"d8:announce3:urle"),
        Err(MetaError::NoInfo)
    );
}

#[test]
fn info_that_is_not_a_dictionary_is_refused() {
    assert_eq!(Torrent::parse(b"d4:infoi42ee"), Err(MetaError::InfoNotADictionary));
}

#[test]
fn length_and_files_together_are_refused() {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"d4:infod5:filesle6:lengthi1e4:name1:x6:pieces0:ee");
    match Torrent::parse(&buf) {
        Err(MetaError::LengthAndFiles) => {}
        other => panic!("expected LengthAndFiles, got {other:?}"),
    }
}

#[test]
fn pieces_that_are_not_a_multiple_of_twenty_are_refused() {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"d4:infod6:lengthi1e4:name1:x6:pieces3:abcee");
    match Torrent::parse(&buf) {
        Err(MetaError::PiecesNotMultipleOf20(3)) => {}
        other => panic!("expected PiecesNotMultipleOf20(3), got {other:?}"),
    }
}

#[test]
fn an_unsupported_meta_version_is_refused() {
    let mut buf = Vec::new();
    buf.extend_from_slice(b"d4:infod12:meta versioni3e4:name1:xee");
    match Torrent::parse(&buf) {
        Err(MetaError::UnsupportedMetaVersion(3)) => {}
        other => panic!("expected UnsupportedMetaVersion(3), got {other:?}"),
    }
}

// ---------------------------------------------------------------------------
// Agreement with librqbit: same info dict, same v1 hash
// ---------------------------------------------------------------------------

#[test]
fn the_v1_info_hash_agrees_with_librqbit_building_the_same_torrent() {
    // librqbit computes its info hash by serialising its own info struct and
    // hashing that. This crate hashes the source bytes. For the same logical info
    // dict the two must agree, so build a librqbit info dict, serialise it, wrap it
    // in a torrent and hash it here.
    use librqbit_bencode::bencode_serialize_to_writer;

    let info = librqbit_bencode::BencodeValue::Dict(
        [
            (
                librqbit_bencode::ByteBuf::from("length".as_bytes()),
                librqbit_bencode::BencodeValue::Integer(4),
            ),
            (
                librqbit_bencode::ByteBuf::from("name".as_bytes()),
                librqbit_bencode::BencodeValue::Bytes(librqbit_bencode::ByteBuf::from(
                    "test".as_bytes(),
                )),
            ),
            (
                librqbit_bencode::ByteBuf::from("piece length".as_bytes()),
                librqbit_bencode::BencodeValue::Integer(16384),
            ),
            (
                librqbit_bencode::ByteBuf::from("pieces".as_bytes()),
                librqbit_bencode::BencodeValue::Bytes(librqbit_bencode::ByteBuf::from(
                    [0xab; 20].as_slice(),
                )),
            ),
        ]
        .into_iter()
        .collect(),
    );

    let mut info_bytes = Vec::new();
    bencode_serialize_to_writer(&info, &mut info_bytes).expect("librqbit must serialise");

    // Its own hash of those bytes.
    let want: [u8; 20] = {
        let mut h = sha1::Sha1::new();
        h.update(&info_bytes);
        h.finalize().into()
    };

    // Wrap it in a torrent and hash through this crate.
    let mut buf = Vec::new();
    buf.extend_from_slice(b"d8:announce3:urle4:info");
    // rebuild the outer dict properly: announce sorts before info
    buf.clear();
    buf.extend_from_slice(b"d8:announce3:url4:info");
    buf.extend_from_slice(&info_bytes);
    buf.push(b'e');

    let t = Torrent::parse(&buf).expect("our parser must accept librqbit's serialisation");
    assert_eq!(
        t.info_hashes(&buf).v1,
        Some(want),
        "the two codebases must agree on the v1 info hash"
    );
}
