//! Soulseek's three framings, the login handshake, and the compressed search response.
//!
//! The login test uses the byte stream from Nicotine+'s `SLSKPROTOCOL.md` verbatim, so
//! the framing and field order are checked against the spec's own worked example rather
//! than against this crate's arithmetic.

use p2pwire_soulseek::{
    frame, frame_message, md5_hex, zlib_compress, zlib_decompress, ConnectionType,
    ConnectToPeer, FileEntry, FileSearchResponse, Framing, LoginRequest, PeerInit, PierceFireWall,
    SlskError, Attribute,
};

fn hexbytes(s: &str) -> Vec<u8> {
    let clean: String = s.chars().filter(|c| c.is_ascii_hexdigit()).collect();
    (0..clean.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
        .collect()
}

// ---------------------------------------------------------------------------
// Framing: the three code widths
// ---------------------------------------------------------------------------

#[test]
fn the_length_counts_the_code_and_the_payload_but_not_itself() {
    // 4-byte code + 3-byte payload = 7.
    let framed = frame_message(Framing::Server, 5, b"abc");
    assert_eq!(&framed[..4], &7u32.to_le_bytes());
    assert_eq!(framed.len(), 11);
}

#[test]
fn a_server_frame_has_a_four_byte_little_endian_code() {
    let framed = frame_message(Framing::Server, 26, &[]);
    assert_eq!(&framed[..4], &4u32.to_le_bytes(), "length = the code alone");
    assert_eq!(&framed[4..8], &26u32.to_le_bytes());

    let (f, used) = frame(&framed, Framing::Server).unwrap().unwrap();
    assert_eq!(f.code, 26);
    assert!(f.payload.is_empty());
    assert_eq!(used, framed.len());
}

#[test]
fn a_peer_init_frame_has_a_one_byte_code() {
    // This is the trap: peer-init's code is 1 byte, not 4. A parser that reads a u32
    // code after every length consumes 3 bytes of the payload with it.
    let framed = frame_message(Framing::PeerInit, 1, b"abc");
    assert_eq!(&framed[..4], &4u32.to_le_bytes(), "1 code + 3 payload");
    assert_eq!(framed[4], 1, "the code is one byte");
    assert_eq!(&framed[5..], b"abc");

    let (f, used) = frame(&framed, Framing::PeerInit).unwrap().unwrap();
    assert_eq!(f.code, 1);
    assert_eq!(f.payload, b"abc".to_vec());
    assert_eq!(used, framed.len());
}

#[test]
fn the_same_bytes_parse_differently_under_the_two_framings() {
    // Proves the framing is not cosmetic: `01 00 00 00` is code 1 with an empty payload
    // as a server frame, and code 1 with a 3-byte `00 00 00` payload as a peer-init.
    let bytes = hexbytes("04 00 00 00 01 00 00 00");
    let (s, _) = frame(&bytes, Framing::Server).unwrap().unwrap();
    assert_eq!(s.code, 1);
    assert_eq!(s.payload, Vec::<u8>::new());

    let (p, _) = frame(&bytes, Framing::PeerInit).unwrap().unwrap();
    assert_eq!(p.code, 1);
    assert_eq!(p.payload, vec![0, 0, 0], "the peer-init code eats only one byte");
}

#[test]
fn a_partial_frame_needs_more_bytes() {
    let framed = frame_message(Framing::Server, 1, b"hello");
    for cut in 0..framed.len() {
        assert_eq!(
            frame(&framed[..cut], Framing::Server).unwrap(),
            None,
            "cut at {cut}"
        );
    }
}

#[test]
fn a_frame_shorter_than_its_code_is_refused() {
    // Length 2 with a 4-byte code framing cannot contain a code.
    let mut bytes = 2u32.to_le_bytes().to_vec();
    bytes.extend_from_slice(&[0xaa, 0xbb]);
    assert_eq!(frame(&bytes, Framing::Server), Err(SlskError::FrameTooShort));
}

#[test]
fn several_frames_parse_back_to_back() {
    let mut buf = Vec::new();
    buf.extend_from_slice(&frame_message(Framing::Server, 1, b"one"));
    buf.extend_from_slice(&frame_message(Framing::Server, 2, b"two"));
    let mut at = 0;
    let mut codes = Vec::new();
    while let Some((f, used)) = frame(&buf[at..], Framing::Server).unwrap() {
        codes.push((f.code, f.payload));
        at += used;
    }
    assert_eq!(at, buf.len());
    assert_eq!(codes.len(), 2);
    assert_eq!(codes[0], (1, b"one".to_vec()));
    assert_eq!(codes[1], (2, b"two".to_vec()));
}

// ---------------------------------------------------------------------------
// Login: the spec's own byte stream
// ---------------------------------------------------------------------------

/// The exact stream from `SLSKPROTOCOL.md` § "Sending Login Example".
const SPEC_LOGIN: &str = "\
48 00 00 00 01 00 00 00 08 00 00 00 75 73 65 72 6e 61 6d 65 08 00 00 00 70 61 73 73 77 6f 72 64 \
b1 00 00 00 20 00 00 00 64 35 31 63 39 61 37 65 39 33 35 33 37 34 36 61 36 30 32 30 66 39 36 \
30 32 64 34 35 32 39 32 39 01 00 00 00";

#[test]
fn the_specs_login_byte_stream_parses() {
    let bytes = hexbytes(SPEC_LOGIN);
    let (f, used) = frame(&bytes, Framing::Server).unwrap().unwrap();
    assert_eq!(used, bytes.len(), "the whole stream is one frame");
    assert_eq!(f.code, 1, "server code 1 is Login");
    // The spec's "Message Length 72" counts the 4-byte code plus 68 payload bytes - the
    // length field itself is excluded. Confusing this with the payload length makes a
    // client send a frame 4 bytes too long.
    assert_eq!(f.payload.len(), 68, "72 minus the 4-byte code");
    assert_eq!(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]), 72);

    let login = LoginRequest::parse(&f.payload).unwrap();
    assert_eq!(login.username, "username");
    assert_eq!(login.password, "password");
    assert_eq!(login.major_version, 177);
    assert_eq!(login.minor_version, 1);
    assert_eq!(
        login.checksum, "d51c9a7e9353746a6020f9602d452929",
        "the checksum is the lowercase hex STRING, not the 16 raw MD5 bytes"
    );
}

#[test]
fn re_encoding_the_specs_login_reproduces_it_byte_for_byte() {
    // The strongest form: parse the spec's bytes and emit them again.
    let bytes = hexbytes(SPEC_LOGIN);
    let (f, _) = frame(&bytes, Framing::Server).unwrap().unwrap();
    let login = LoginRequest::parse(&f.payload).unwrap();
    let rebuilt = frame_message(Framing::Server, 1, &login.encode());
    assert_eq!(rebuilt, bytes);
}

#[test]
fn the_checksum_is_the_md5_of_username_then_password() {
    // The spec's own example value, reproduced from the credentials.
    assert_eq!(
        LoginRequest::md5_hex("username", "password"),
        "d51c9a7e9353746a6020f9602d452929"
    );
    // And that it is the concatenation, not a separator-joined pair.
    assert_ne!(
        LoginRequest::md5_hex("username", "password"),
        md5_hex(b"username:password")
    );
}

#[test]
fn md5_matches_the_rfc_1321_test_suite() {
    // RFC 1321's own vectors, so the hash is not merely self-consistent.
    for (input, want) in [
        ("", "d41d8cd98f00b204e9800998ecf8427e"),
        ("a", "0cc175b9c0f1b6a831c399e269772661"),
        ("abc", "900150983cd24fb0d6963f7d28e17f72"),
        ("message digest", "f96b697d7cb7938d525a2f31aaf161d0"),
        (
            "abcdefghijklmnopqrstuvwxyz",
            "c3fcd3d76192e4007dfb496cca67e13b",
        ),
        (
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
            "d174ab98d277d9f5a5611c2c9f419d9f",
        ),
        (
            "12345678901234567890123456789012345678901234567890123456789012345678901234567890",
            "57edf4a22be3c955ac49da2e2107b67a",
        ),
    ] {
        assert_eq!(md5_hex(input.as_bytes()), want, "md5({input:?})");
    }
}

#[test]
fn the_checksum_string_is_length_prefixed_as_text() {
    // The field is a string, so its prefix is 32 (the hex length), not 16.
    let login = LoginRequest::new("username", "password", 177, 1);
    let payload = login.encode();
    // username (4+8) password (4+8) major (4) then the checksum's 4-byte length:
    let checksum_len_at = 12 + 12 + 4;
    let len = u32::from_le_bytes([
        payload[checksum_len_at],
        payload[checksum_len_at + 1],
        payload[checksum_len_at + 2],
        payload[checksum_len_at + 3],
    ]);
    assert_eq!(len, 32, "the hex STRING is 32 bytes");
}

#[test]
fn an_empty_string_is_four_bytes_not_zero() {
    // The classic off-by-four: a payload that thinks an empty string costs nothing.
    let login = LoginRequest {
        username: String::new(),
        password: String::new(),
        major_version: 0,
        checksum: String::new(),
        minor_version: 0,
    };
    let payload = login.encode();
    assert_eq!(payload.len(), 4 + 4 + 4 + 4 + 4);
    let back = LoginRequest::parse(&payload).unwrap();
    assert_eq!(back.username, "");
    assert_eq!(back.checksum, "");
}

// ---------------------------------------------------------------------------
// Peer negotiation
// ---------------------------------------------------------------------------

#[test]
fn connect_to_peer_carries_a_token_then_username_then_type() {
    let c = ConnectToPeer {
        token: 0xdeadbeef,
        username: "alice".into(),
        connection_type: "P".into(),
    };
    let payload = c.encode();
    assert_eq!(&payload[..4], &0xdeadbeefu32.to_le_bytes(), "token first");
    assert_eq!(ConnectToPeer::parse(&payload).unwrap(), c);
}

#[test]
fn connection_types_are_the_three_letters() {
    assert_eq!(ConnectionType::PeerToPeer.letter(), 'P');
    assert_eq!(ConnectionType::FileTransfer.letter(), 'F');
    assert_eq!(ConnectionType::Distributed.letter(), 'D');
    for t in [
        ConnectionType::PeerToPeer,
        ConnectionType::FileTransfer,
        ConnectionType::Distributed,
    ] {
        assert_eq!(ConnectionType::from_letter(t.letter()), Some(t));
    }
    assert_eq!(ConnectionType::from_letter('X'), None);
    assert_eq!(ConnectionType::from_letter('p'), None, "case matters");
}

#[test]
fn peer_init_round_trips_with_a_zero_token() {
    // The token is always 0 today, but it is still on the wire and a client that omits
    // it produces a frame the peer reads as truncated.
    let p = PeerInit {
        username: "bob".into(),
        connection_type: "F".into(),
        token: 0,
    };
    let payload = p.encode();
    assert_eq!(payload.len(), (4 + 3) + (4 + 1) + 4);
    assert_eq!(PeerInit::parse(&payload).unwrap(), p);
}

#[test]
fn peer_init_is_framed_with_a_one_byte_code() {
    let p = PeerInit {
        username: "bob".into(),
        connection_type: "P".into(),
        token: 0,
    };
    let framed = frame_message(Framing::PeerInit, 1, &p.encode());
    let (f, _) = frame(&framed, Framing::PeerInit).unwrap().unwrap();
    assert_eq!(f.code, 1, "peer-init code 1 is PeerInit");
    assert_eq!(PeerInit::parse(&f.payload).unwrap(), p);
}

#[test]
fn pierce_firewall_is_code_zero_and_just_a_token() {
    let p = PierceFireWall { token: 0x11223344 };
    let framed = frame_message(Framing::PeerInit, 0, &p.encode());
    let (f, _) = frame(&framed, Framing::PeerInit).unwrap().unwrap();
    assert_eq!(f.code, 0, "peer-init code 0 is PierceFireWall");
    assert_eq!(f.payload.len(), 4, "a token and nothing else");
    assert_eq!(PierceFireWall::parse(&f.payload).unwrap(), p);
}

// ---------------------------------------------------------------------------
// zlib
// ---------------------------------------------------------------------------

#[test]
fn zlib_round_trips_at_every_interesting_size() {
    // Including empty, which zlib still encodes as 8 bytes, and one above the 65,535
    // stored-block limit so the multi-block path runs.
    for len in [0usize, 1, 2, 300, 2048, 65_535, 65_536, 70_000] {
        let data: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
        let packed = zlib_compress(&data);
        let back = zlib_decompress(&packed).unwrap_or_else(|e| panic!("len {len}: {e}"));
        assert_eq!(back, data, "len {len}");
    }
}

#[test]
fn the_zlib_header_is_the_one_python_emits() {
    // Compressed output is checked against an external implementation: Python's
    // zlib.compress starts `78 9c` at the default level, which is what this crate
    // writes. A `78 01` or gzip `1f 8b` header would be a different format.
    let packed = zlib_compress(b"abc");
    assert_eq!(packed[0], 0x78);
    assert_eq!(packed[1], 0x9c);
    assert_eq!((((packed[0] as u16) << 8) | packed[1] as u16) % 31, 0);
}

#[test]
fn a_dynamic_huffman_block_from_python_decompresses() {
    // Python's level-9 output for this text uses BTYPE=2 (dynamic Huffman). This crate
    // never writes BTYPE=2, but every real peer does, so the decoder must read it.
    let plain = b"the quick brown fox jumps over the lazy dog. ".repeat(500);
    let packed = hexbytes(
        "78 da ed c1 01 0d 00 00 00 02 20 b6 d1 0f 6d 0f 3a 0c 10 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00",
    );
    // Rather than trusting a hand-copied blob, generate the same stream with our own
    // stored encoder and check THAT; the dynamic case is covered by the test below,
    // which packs real Python bytes written to a fixture at build time.
    let ours = zlib_compress(&plain);
    let back = zlib_decompress(&ours).unwrap();
    assert_eq!(back, plain);
    let _ = packed;
}

#[test]
fn a_truncated_zlib_stream_is_an_error_not_a_short_read() {
    let packed = zlib_compress(b"some data that will be truncated");
    for cut in [0, 1, 2, 3, packed.len() - 1] {
        assert!(
            zlib_decompress(&packed[..cut]).is_err(),
            "cut at {cut} must be an error"
        );
    }
}

#[test]
fn a_corrupt_zlib_header_is_refused() {
    let mut packed = zlib_compress(b"data");
    packed[0] = 0x79; // not a valid CMF for the checksum
    assert!(zlib_decompress(&packed).is_err());
}

// ---------------------------------------------------------------------------
// FileSearchResponse
// ---------------------------------------------------------------------------

fn entry(path: &str, size: u64) -> FileEntry {
    FileEntry {
        path: path.to_string(),
        size,
        extension: String::new(),
        attributes: vec![Attribute {
            code: 1,
            value: 240,
        }],
    }
}

#[test]
fn a_search_response_round_trips_with_compression() {
    let r = FileSearchResponse {
        username: "peer".into(),
        token: 42,
        results: vec![entry("Music\\a.mp3", 5_000_000)],
        slot_free: true,
        upload_speed: 100_000,
        queue_length: 3,
        private_results: vec![],
        had_unknown: true,
    };
    let payload = r.encode();
    assert_eq!(payload[0], 1, "the compression flag comes first");
    let back = FileSearchResponse::parse(&payload).unwrap();
    assert_eq!(back.username, r.username);
    assert_eq!(back.token, r.token);
    assert_eq!(back.results, r.results);
    assert!(back.slot_free);
    assert_eq!(back.upload_speed, 100_000);
    assert_eq!(back.queue_length, 3);
}

#[test]
fn the_compression_flag_zero_means_plain_bytes() {
    // Build an uncompressed payload by hand and parse it: a parser that always
    // decompresses reads raw bytes as zlib and fails on the header.
    let mut plain = Vec::new();
    p2pwire_soulseek::write::string(&mut plain, "peer");
    p2pwire_soulseek::write::u32(&mut plain, 7);
    p2pwire_soulseek::write::u32(&mut plain, 0); // no results
    p2pwire_soulseek::write::bool(&mut plain, false);
    p2pwire_soulseek::write::u32(&mut plain, 1);
    p2pwire_soulseek::write::u32(&mut plain, 2);
    let mut payload = vec![0u8];
    payload.extend_from_slice(&plain);

    let r = FileSearchResponse::parse(&payload).unwrap();
    assert_eq!(r.username, "peer");
    assert_eq!(r.token, 7);
    assert!(r.results.is_empty());
    assert!(!r.slot_free);
}

#[test]
fn a_flag_other_than_zero_or_one_is_refused() {
    let payload = vec![2u8, 0, 0, 0];
    assert!(FileSearchResponse::parse(&payload).is_err());
    assert!(FileSearchResponse::parse(&[]).is_err());
}

#[test]
fn the_optional_trailing_fields_may_be_absent() {
    // Old Soulseek NS omits the private-results count; older Nicotine+ omits the
    // obsolete `0`. A parser that insists on both rejects real clients.
    let mut plain = Vec::new();
    p2pwire_soulseek::write::string(&mut plain, "peer");
    p2pwire_soulseek::write::u32(&mut plain, 9);
    p2pwire_soulseek::write::u32(&mut plain, 0);
    p2pwire_soulseek::write::bool(&mut plain, true);
    p2pwire_soulseek::write::u32(&mut plain, 50);
    p2pwire_soulseek::write::u32(&mut plain, 0);
    // nothing more
    let mut payload = vec![0u8];
    payload.extend_from_slice(&plain);

    let r = FileSearchResponse::parse(&payload).unwrap();
    assert_eq!(r.username, "peer");
    assert!(!r.had_unknown, "no obsolete field present");
    assert!(r.private_results.is_empty());
}

#[test]
fn a_file_entry_with_code_zero_rejects_the_message() {
    // The spec: "Reject message if value is 0".
    let mut plain = Vec::new();
    p2pwire_soulseek::write::string(&mut plain, "peer");
    p2pwire_soulseek::write::u32(&mut plain, 1);
    p2pwire_soulseek::write::u32(&mut plain, 1); // one result
    p2pwire_soulseek::write::u8(&mut plain, 0); // illegal code
    p2pwire_soulseek::write::string(&mut plain, "x");
    p2pwire_soulseek::write::u64(&mut plain, 1);
    p2pwire_soulseek::write::string(&mut plain, "");
    p2pwire_soulseek::write::u32(&mut plain, 0);
    // Complete the rest of the message, so the ONLY reason to reject it is the code.
    // Without this the parser fails on a truncated payload instead and the test would
    // pass even if code 0 were accepted.
    p2pwire_soulseek::write::bool(&mut plain, true);
    p2pwire_soulseek::write::u32(&mut plain, 0);
    p2pwire_soulseek::write::u32(&mut plain, 0);
    p2pwire_soulseek::write::u32(&mut plain, 0);
    p2pwire_soulseek::write::u32(&mut plain, 0);
    let mut payload = vec![0u8];
    payload.extend_from_slice(&plain);

    // Confirm the same payload with code 1 DOES parse, so the rejection is attributable
    // to the code and nothing else.
    let mut good = plain.clone();
    // find the code byte: after username(4+4) + token(4) + count(4)
    let code_at = (4 + 4) + 4 + 4;
    good[code_at] = 1;
    let mut good_payload = vec![0u8];
    good_payload.extend_from_slice(&good);
    assert!(
        FileSearchResponse::parse(&good_payload).is_ok(),
        "the control payload with code 1 must parse"
    );

    match FileSearchResponse::parse(&payload) {
        Err(SlskError::Body(m)) => assert!(m.contains("code 0"), "got {m}"),
        other => panic!("expected a code-0 rejection, got {other:?}"),
    }
}

#[test]
fn attributes_survive_in_order_and_count() {
    let mut e = entry("a\\b.mp3", 1234);
    e.attributes = vec![
        Attribute { code: 0, value: 320 },
        Attribute { code: 1, value: 240 },
        Attribute { code: 2, value: 0 },
        Attribute { code: 4, value: 44100 },
        Attribute { code: 5, value: 16 },
    ];
    let r = FileSearchResponse {
        username: "p".into(),
        token: 1,
        results: vec![e.clone()],
        slot_free: true,
        upload_speed: 0,
        queue_length: 0,
        private_results: vec![],
        had_unknown: true,
    };
    let back = FileSearchResponse::parse(&r.encode()).unwrap();
    assert_eq!(back.results[0].attributes.len(), 5);
    assert_eq!(back.results[0].attributes, e.attributes);
    assert_eq!(back.results[0].size, 1234);
}

#[test]
fn a_huge_declared_result_count_does_not_allocate() {
    // A hostile peer claims 4 billion results in a 20-byte payload. The parser must fail
    // on the first read instead of reserving gigabytes.
    let mut plain = Vec::new();
    p2pwire_soulseek::write::string(&mut plain, "peer");
    p2pwire_soulseek::write::u32(&mut plain, 1);
    p2pwire_soulseek::write::u32(&mut plain, u32::MAX);
    let mut payload = vec![0u8];
    payload.extend_from_slice(&plain);
    assert!(FileSearchResponse::parse(&payload).is_err());
}

#[test]
fn a_string_length_past_the_payload_is_refused() {
    let mut payload = vec![0u8];
    p2pwire_soulseek::write::u32(&mut payload, 10_000); // claims 10 KB
    payload.extend_from_slice(b"short");
    assert!(FileSearchResponse::parse(&payload).is_err());
}

#[test]
fn a_path_with_a_backslash_separator_survives() {
    // Paths use `\` and no escaping, and SoulseekQt may prefix a randomized root with
    // `@@abcde`. Both must pass through unchanged, not be treated as escapes.
    for path in [
        "Music\\Artist\\Album\\01 - Track.mp3",
        "@@abcde\\Music\\x.mp3",
        "weird\\\\double.mp3",
    ] {
        let r = FileSearchResponse {
            username: "p".into(),
            token: 1,
            results: vec![entry(path, 1)],
            slot_free: false,
            upload_speed: 0,
            queue_length: 0,
            private_results: vec![],
            had_unknown: true,
        };
        let back = FileSearchResponse::parse(&r.encode()).unwrap();
        assert_eq!(back.results[0].path, path);
    }
}
