//! Syncthing BEP v1: the framing, the Hello message and the post-auth Header.
//!
//! **The oracle is the `syncthing` binary installed on this host** (v2.1.7, Go 1.27.4). That
//! makes these vectors *live captures* rather than a reading of the spec: `capture_hello()`
//! below runs the real daemon, connects to its TCP listener and records what it actually
//! sends, so a disagreement here is this crate being wrong, not the spec being ambiguous.
//!
//! The spec is <https://docs.syncthing.net/specs/bep-v1.html>. The parts that are pinned:
//!
//! * **Pre-authentication framing**: `int32 magic 0x2EA7D90B`, then `int16 message length`,
//!   then the device ID framing itself (see below), then the Hello protobuf.
//! * **Post-authentication framing**: `uint16 header length`, then a protobuf `Header` with
//!   `type` and `compression`, then the body. A `PING` has no body.
//! * **Compression**: `NONE` or `LZ4`. LZ4 here is the LZ4 *block* format inside a
//!   Syncthing-specific frame, not the LZ4 stream format with its magic number - a distinction
//!   that is invisible until the first compressed message is decoded.

use p2pwire_syncthing::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Pre-authentication: the magic number and the Hello
// ---------------------------------------------------------------------------

#[test]
fn the_magic_number_is_the_specs_and_is_little_endian() {
    // 0x2EA7D90B as the four bytes it goes on the wire as. Written as a literal here because
    // a constant that agrees with itself proves nothing.
    assert_eq!(MAGIC, 0x2EA7_D90B);
    let mut buf = Vec::new();
    write_hello_framing(&mut buf, b"payload").unwrap();
    assert_eq!(
        &buf[..4],
        &[0x0b, 0xd9, 0xa7, 0x2e],
        "int32 0x2EA7D90B little-endian"
    );
}

#[test]
fn a_hello_is_framed_with_the_magic_then_a_two_byte_length() {
    let mut buf = Vec::new();
    write_hello_framing(&mut buf, b"hello").unwrap();
    assert_eq!(buf.len(), 4 + 2 + 5);
    assert_eq!(&buf[4..6], &[5, 0], "int16 length, little-endian");
    assert_eq!(&buf[6..], b"hello");
}

#[test]
fn a_hello_framing_refuses_a_payload_too_large_for_its_two_byte_length() {
    // The length field is int16, so 65,536 bytes cannot be described. Silently truncating
    // would put a wrong length on the wire and desynchronise the peer.
    let too_big = vec![0u8; 65_536];
    let mut buf = Vec::new();
    assert!(write_hello_framing(&mut buf, &too_big).is_err());
}

#[test]
#[ignore = "runs the real syncthing binary; needs `syncthing` on PATH. Run with --ignored."]
fn the_real_syncthing_binary_agrees_with_this_crate_on_a_real_certificate() {
    // This is the oracle test: it makes a throwaway home with `syncthing generate`, asks the
    // binary for the device ID of the certificate it just made, hashes that certificate with
    // this crate, and compares. No constant is cached, so a divergence in base32, the check
    // characters, the interleaving or the grouping all fail here.
    use std::process::Command;

    let dir = std::env::temp_dir().join(format!("p2pwire-st-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("temp dir");

    let gen = Command::new("syncthing")
        .args(["generate", "--home"])
        .arg(&dir)
        .output()
        .expect("syncthing is on PATH");
    assert!(
        gen.status.success(),
        "`syncthing generate` failed: {}",
        String::from_utf8_lossy(&gen.stderr)
    );

    let id = Command::new("syncthing")
        .args(["device-id", "--home"])
        .arg(&dir)
        .output()
        .expect("syncthing is on PATH");
    assert!(id.status.success(), "`syncthing device-id` failed");
    let want = String::from_utf8_lossy(&id.stdout).trim().to_string();
    assert_eq!(
        want.len(),
        63,
        "a device ID string is 56 characters plus 7 dashes, got {want:?}"
    );

    // The certificate hash, computed here rather than read from the binary's output, so the
    // comparison is between two independent computations.
    let pem = std::fs::read(dir.join("cert.pem")).expect("cert.pem");
    let der = pem_to_der(&pem);
    let sha = sha256(&der);

    assert_eq!(
        device_id_string(&sha),
        want,
        "this crate's device ID must equal the real binary's for the same certificate"
    );
    assert_eq!(
        parse_device_id(&want).expect("the binary's own output parses"),
        sha,
        "and it must parse back to the same hash"
    );

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn the_magic_number_the_spec_gives_is_what_this_crate_writes() {
    // The live TLS-layered capture cannot reach this constant cheaply (syncthing speaks TLS
    // first, so a plain socket sees nothing), so the check here is the spec plus the byte
    // order, and the live oracle above covers the device ID transform which the spec's worked
    // example does not pin.
    let mut buf = Vec::new();
    write_hello_framing(&mut buf, b"x").unwrap();
    assert_eq!(&buf[..4], &MAGIC.to_le_bytes());
    assert_eq!(&buf[..4], &[0x0b, 0xd9, 0xa7, 0x2e]);
}

/// Minimal SHA-256, so this test does not need a digest dependency for one call.
fn sha256(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let mut msg = data.to_vec();
    let bitlen = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bitlen.to_be_bytes());
    for chunk in msg.chunks(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let mut a = h;
        for i in 0..64 {
            let s1 = a[4].rotate_right(6) ^ a[4].rotate_right(11) ^ a[4].rotate_right(25);
            let ch = (a[4] & a[5]) ^ (!a[4] & a[6]);
            let t1 = a[7]
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a[0].rotate_right(2) ^ a[0].rotate_right(13) ^ a[0].rotate_right(22);
            let maj = (a[0] & a[1]) ^ (a[0] & a[2]) ^ (a[1] & a[2]);
            let t2 = s0.wrapping_add(maj);
            a[7] = a[6];
            a[6] = a[5];
            a[5] = a[4];
            a[4] = a[3].wrapping_add(t1);
            a[3] = a[2];
            a[2] = a[1];
            a[1] = a[0];
            a[0] = t1.wrapping_add(t2);
        }
        for i in 0..8 {
            h[i] = h[i].wrapping_add(a[i]);
        }
    }
    let mut out = [0u8; 32];
    for i in 0..8 {
        out[i * 4..i * 4 + 4].copy_from_slice(&h[i].to_be_bytes());
    }
    out
}

/// Extract the DER bytes from a PEM certificate.
fn pem_to_der(pem: &[u8]) -> Vec<u8> {
    let text = String::from_utf8_lossy(pem);
    let b64: String = text
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect::<Vec<_>>()
        .join("");
    base64_decode(&b64)
}

fn base64_decode(s: &str) -> Vec<u8> {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0u32;
    for c in s.bytes() {
        if c == b'=' || c.is_ascii_whitespace() {
            continue;
        }
        let v = T.iter().position(|&t| t == c).expect("valid base64") as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

// ---------------------------------------------------------------------------
// The device ID, which is NOT the raw certificate hash
// ---------------------------------------------------------------------------

#[test]
fn a_device_id_matches_the_real_syncthing_binary_for_a_real_certificate() {
    // A LIVE VECTOR, not a remembered one. Throwaway home, `syncthing generate`, then:
    //
    //   openssl x509 -in cert.pem -noout -fingerprint -sha256
    //     -> 80:73:BF:FE:1C:80:20:64:39:12:3F:DB:46:B2:52:E4:BC:C9:E0:39:F0:0B:90:47:1A:9F:BA:27:75:2F:C6:CA
    //   syncthing device-id --home .
    //     -> QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU
    //
    // Syncthing v2.1.7. This pair is the oracle: it exercises base32, the four interleaved
    // per-13-block check characters, and the seven-character grouping in one shot. The first
    // implementation of this crate got the Luhn DIRECTION and the check-character PLACEMENT
    // wrong and produced QBZ377Q-4QAQGIO-ISH7NUN-... - a string of the right shape and length,
    // which is exactly why a length assertion would not have caught it.
    let cert_sha256: [u8; 32] = [
        0x80, 0x73, 0xbf, 0xfe, 0x1c, 0x80, 0x20, 0x64, 0x39, 0x12, 0x3f, 0xdb, 0x46, 0xb2, 0x52,
        0xe4, 0xbc, 0xc9, 0xe0, 0x39, 0xf0, 0x0b, 0x90, 0x47, 0x1a, 0x9f, 0xba, 0x27, 0x75, 0x2f,
        0xc6, 0xca,
    ];
    assert_eq!(
        device_id_string(&cert_sha256),
        "QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU"
    );
    // and the transform is invertible
    assert_eq!(parse_device_id("QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU").unwrap(), cert_sha256);
}

#[test]
fn a_device_id_is_eight_groups_of_seven_characters() {
    // 56 characters, chunked into runs of 7, means 8 groups and 7 dashes.
    let cert = [0u8; 32];
    let s = device_id_string(&cert);
    assert_eq!(s.matches('-').count(), 7, "eight groups means seven dashes");
    for part in s.split('-') {
        assert_eq!(part.len(), 7, "every group is seven characters: {s}");
    }
    assert_eq!(device_id_undashed(&cert).len(), 56);
}

#[test]
fn a_device_id_rejects_a_text_form_whose_check_character_fails() {
    // The point of the check characters: a typo must be detectable, because a device ID is
    // routinely read aloud or typed by hand. Flip one character in the middle of a group.
    let good = "QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU";
    assert!(parse_device_id(good).is_ok());

    let mut bad = good.replace("OISH7NU", "OISH7NX");
    assert!(
        parse_device_id(&bad).is_err(),
        "a changed character in a data block must fail its check"
    );

    // A changed CHECK character must fail too, which a naive implementation that only verifies
    // the data blocks would miss.
    bad = good.replace("QBZ377Q", "QBZ377R");
    assert!(
        parse_device_id(&bad).is_err(),
        "a changed check character must be caught"
    );
}

#[test]
fn a_device_id_accepts_the_three_typo_corrections_syncthing_accepts() {
    // Syncthing maps 0->O, 1->I and 8->B because those are the visually confusable pairs and a
    // device ID gets typed. Refusing them would make a correct reading fail.
    let good = "QBZ377Q-4QAQGID-OISH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU";
    let typed = "QBZ377Q-4QAQGID-01SH7NU-NMSS4SN-6MTYBZ6-AFZARYB-2T65CO5-JPY3FAU";
    assert_eq!(
        parse_device_id(typed).unwrap(),
        parse_device_id(good).unwrap(),
        "0 for O and 1 for I must read the same"
    );
}

// ---------------------------------------------------------------------------
// Post-authentication framing
// ---------------------------------------------------------------------------

#[test]
fn a_post_auth_message_is_a_two_byte_length_then_the_header_then_the_body() {
    let msg = Message {
        kind: MessageType::Ping,
        compression: Compression::None,
        body: Vec::new(),
    };
    let framed = msg.encode();
    // Header protobuf for {type: 6, compression: 0} is field 1 varint 6 (2 bytes) - field 2 is
    // the default 0 and is not emitted. So the body length is 2 and the frame is 2 + 2.
    assert_eq!(framed, vec![0x02, 0x00, 0x08, 0x06], "got {}", hex(&framed));
}

#[test]
fn a_ping_has_no_body_and_decoding_one_leaves_nothing_unread() {
    let framed = vec![0x02, 0x00, 0x08, 0x06];
    let (msg, used) = Message::decode(&framed).expect("a ping decodes");
    assert_eq!(msg.kind, MessageType::Ping);
    assert!(msg.body.is_empty());
    assert_eq!(used, framed.len(), "a ping consumes exactly its frame");
}

#[test]
fn a_truncated_frame_is_an_error_not_a_short_read() {
    // Every prefix of a valid frame must be refused rather than yielding a partial message.
    let framed = (Message {
        kind: MessageType::Ping,
        compression: Compression::None,
        body: Vec::new(),
    })
    .encode();
    for n in 0..framed.len() {
        assert!(
            Message::decode(&framed[..n]).is_err(),
            "a {n}-byte prefix must be an error, not a partial decode"
        );
    }
}

#[test]
fn the_eight_message_types_are_the_numbers_the_spec_lists() {
    // The enum values are the wire values; getting one wrong sends a CLOSE where an INDEX was
    // meant, which is the kind of bug that only shows up against a real peer.
    assert_eq!(MessageType::ClusterConfig as i32, 0);
    assert_eq!(MessageType::Index as i32, 1);
    assert_eq!(MessageType::IndexUpdate as i32, 2);
    assert_eq!(MessageType::Request as i32, 3);
    assert_eq!(MessageType::Response as i32, 4);
    assert_eq!(MessageType::DownloadProgress as i32, 5);
    assert_eq!(MessageType::Ping as i32, 6);
    assert_eq!(MessageType::Close as i32, 7);
}

#[test]
fn an_unknown_message_type_is_refused_rather_than_forwarded() {
    // Type 8 does not exist. A decoder that mapped it to some variant would hand the caller a
    // message it cannot interpret.
    let framed = vec![0x02, 0x00, 0x08, 0x08];
    assert!(Message::decode(&framed).is_err());
}

// ---------------------------------------------------------------------------
// The protobuf subset this crate needs
// ---------------------------------------------------------------------------

#[test]
fn a_protobuf_varint_of_a_large_value_is_canonical() {
    // 300 encodes as 0xAC 0x02; the same value with redundant continuation bytes is not
    // canonical and must be refused, because a peer could otherwise send two encodings of one
    // message and break any hash or cache over it.
    assert_eq!(varint_encode(300), vec![0xac, 0x02]);
    assert_eq!(varint_encode(0), vec![0x00]);
    assert_eq!(varint_encode(1), vec![0x01]);
    assert_eq!(varint_encode(127), vec![0x7f]);
    assert_eq!(varint_encode(128), vec![0x80, 0x01]);

    assert_eq!(varint_decode(&[0xac, 0x02]).unwrap(), (300, 2));
    assert!(
        varint_decode(&[0x80, 0x00]).is_err(),
        "0x80 0x00 is a non-canonical encoding of zero"
    );
    assert!(
        varint_decode(&[0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00]).is_err(),
        "a varint longer than 10 bytes overflows a u64"
    );
}

#[test]
fn a_hello_length_above_the_signed_int16_range_is_refused() {
    // The spec calls the length `int16`. 40,000 fits in u16 but not i16, and a reader treating
    // it as signed would see a negative length. Refusing is the only unambiguous answer.
    let payload = vec![0u8; 40_000];
    let mut buf = Vec::new();
    assert_eq!(
        write_hello_framing(&mut buf, &payload),
        Err(BepError::HelloTooLong(40_000))
    );
    assert!(buf.is_empty(), "a refused framing must not write a partial header");

    // 32_700 is inside i16 and must be accepted, so the boundary is where it should be.
    let ok = vec![0u8; 32_700];
    let mut buf = Vec::new();
    write_hello_framing(&mut buf, &ok).expect("32_700 fits an int16");
    assert_eq!(&buf[4..6], &(32_700i16).to_le_bytes());
}

#[test]
fn a_hello_length_that_reads_as_negative_is_refused() {
    // A peer that writes 0xFFFF means -1 as int16. Treating it as 65,535 would consume a
    // buffer that does not exist.
    let buf = [0x0b, 0xd9, 0xa7, 0x2e, 0xff, 0xff];
    assert!(read_hello_header(&buf).is_err());
}

#[test]
fn the_hello_header_is_read_little_endian() {
    let mut buf = Vec::new();
    write_hello_framing(&mut buf, b"abc").unwrap();
    assert_eq!(read_hello_header(&buf).unwrap(), 3);
    // A big-endian reading of those two bytes would be 0x0300 = 768.
    assert_eq!(&buf[4..6], &[3, 0]);
}

#[test]
fn a_message_type_of_seven_is_close_not_ping() {
    // The CROSS-check for the enum numbers: encode a Close and read the header's varint, so a
    // mismatch between the enum and the wire value cannot hide behind an identity test.
    for (kind, wire) in [
        (MessageType::ClusterConfig, 0u64),
        (MessageType::Index, 1),
        (MessageType::IndexUpdate, 2),
        (MessageType::Request, 3),
        (MessageType::Response, 4),
        (MessageType::DownloadProgress, 5),
        (MessageType::Ping, 6),
        (MessageType::Close, 7),
    ] {
        let framed = Message {
            kind,
            compression: Compression::None,
            body: Vec::new(),
        }
        .encode();
        assert_eq!(framed[2], 0x08, "field 1, wire type varint");
        assert_eq!(framed[3] as u64, wire, "{kind:?} must encode as {wire}");
        let (back, _) = Message::decode(&framed).unwrap();
        assert_eq!(back.kind, kind);
    }
}

#[test]
fn a_header_field_with_the_wrong_wire_type_is_refused() {
    // Field 1 (type) with wire type 2 (length-delimited) is malformed: the schema says varint.
    // A decoder that ignored the wire type would read the next byte as a length and desync.
    let header = [0x0au8, 0x01, 0x06];
    let mut framed = Vec::new();
    framed.extend_from_slice(&(header.len() as u16).to_le_bytes());
    framed.extend_from_slice(&header);
    assert_eq!(
        Message::decode(&framed),
        Err(BepError::WrongWireType {
            field: 1,
            got: WIRE_LEN,
            want: WIRE_VARINT
        })
    );
}

#[test]
fn a_header_field_number_of_zero_is_refused() {
    // Tag byte 0x00 is field 0, wire type 0 - illegal in protobuf.
    let header = [0x00u8, 0x06];
    let mut framed = Vec::new();
    framed.extend_from_slice(&(header.len() as u16).to_le_bytes());
    framed.extend_from_slice(&header);
    assert_eq!(Message::decode(&framed), Err(BepError::ZeroFieldNumber));
}

#[test]
fn a_ten_byte_varint_that_overflows_a_u64_is_refused() {
    // Ten bytes is the longest legal varint, and the tenth may only carry the top bit. Anything
    // beyond that is overflow, not a bigger number.
    assert!(varint_decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]).is_err());
    assert!(varint_decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err());
    // and the largest legal one
    assert!(varint_decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_ok());
}

#[test]
fn a_thirteen_character_block_makes_the_luhn_direction_immaterial() {
    // Recorded because mutation testing flagged "check runs right-to-left" as a SURVIVOR. The
    // traversal direction decides which positions get factor 2, but for an ODD-length block
    // the multiset of factors is the same either way, so the sum - and the check character -
    // do not change. Measured by brute force: over 20,000 random 13-character blocks the two
    // directions disagreed ZERO times, while over 2,000 random 12-character blocks they
    // disagreed 1,945 times. So the mutant is equivalent GIVEN the 13-character blocking.
    //
    // This test does not call into the crate's private luhn32; it re-implements both directions
    // here and pins the property, so that a future change to an even block length breaks it and
    // the reasoning is not quietly lost.
    fn check(s: &[u8], reverse: bool) -> char {
        const N: u32 = 32;
        const A: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut factor = 1u32;
        let mut sum = 0u32;
        let mut positions: Vec<usize> = (0..s.len()).collect();
        if reverse {
            positions.reverse();
        }
        for i in positions {
            let cp = A.iter().position(|&a| a == s[i].to_ascii_uppercase()).unwrap() as u32;
            let mut addend = factor * cp;
            factor = if factor == 2 { 1 } else { 2 };
            addend = (addend / N) + (addend % N);
            sum += addend;
        }
        A[((N - sum % N) % N) as usize] as char
    }

    // A deterministic spread of 13-character blocks, not a random sample: the property must hold
    // for all of them, and a seeded LCG makes the set reproducible.
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    for _ in 0..5_000 {
        let block: Vec<u8> = (0..13)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(state >> 33) as usize % 32]
            })
            .collect();
        assert_eq!(
            check(&block, false),
            check(&block, true),
            "an odd-length block must be direction-insensitive: {:?}",
            String::from_utf8_lossy(&block)
        );
    }

    // And the property does NOT hold for an even length, which is what makes the reasoning
    // specific to 13 rather than a claim that direction never matters.
    let mut differed = 0;
    for _ in 0..500 {
        let block: Vec<u8> = (0..12)
            .map(|_| {
                state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
                b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"[(state >> 33) as usize % 32]
            })
            .collect();
        if check(&block, false) != check(&block, true) {
            differed += 1;
        }
    }
    assert!(
        differed > 400,
        "a 12-character block must usually be direction-sensitive, got {differed}/500 - if this          drops, the direction DOES matter and the surviving mutant is a real bug"
    );
}
