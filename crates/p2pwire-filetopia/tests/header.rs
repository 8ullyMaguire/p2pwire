//! The four-byte header, against vectors from the shipping client's `Header` class.
//!
//! ```text
//! /* Header(int, int, String) — the encoder */
//! plain[0] = 4;                        // PROTOCOL_REVISION, a literal
//! plain[1] = (byte) type;
//! plain[2] = len & 0xff;               // intToByteArray[0]
//! plain[3] = (len >>> 8) & 0xff;       // intToByteArray[1]
//! data = FastCrypt.Encrypt1(plain, password, 4);
//!
//! /* decodeHeader(byte[], String) — the decoder */
//! h = FastCrypt.Decrypt1(headerBytes, password, 4);
//! type = h[1] & 0xff;
//! len  = (h[2] & 0xff) | ((h[3] & 0xff) << 8);
//! ```
//!
//! Two things the decoder does **not** do: it never reads `h[0]`, so `PROTOCOL_REVISION` is
//! written on every packet and checked on none; and it never sets `protocol`, which stays at
//! its default. Both are recorded in the claims rather than smoothed over.

use p2pwire_filetopia::header::{Header, HeaderType, HEADER_LEN, PROTOCOL_REVISION};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_six_headers_match_the_client_byte_for_byte() {
    let cases: [(u8, u16, &str); 7] = [
        (181, 0, "049acb22"),
        (182, 1, "0499ca22"),
        (183, 255, "04983422"),
        (184, 256, "0497cb23"),
        (185, 65535, "049634dd"),
        (186, 4096, "0495cb32"),
        (181, 4, "049acf22"),
    ];
    for (kind, len, want) in cases {
        let h = Header {
            kind: HeaderType::from_u8(kind).expect("a known type"),
            len,
        };
        assert_eq!(hex(&h.encode()), want, "type {kind} len {len}");
        assert_eq!(Header::decode(&h.encode()).expect("decode"), h, "type {kind} len {len}");
    }
}

#[test]
fn the_first_byte_is_the_plaintext_revision_and_is_never_checked() {
    assert_eq!(PROTOCOL_REVISION, 4);
    assert_eq!(HEADER_LEN, 4);
    let h = Header { kind: HeaderType::Text, len: 0 };
    assert_eq!(h.encode()[0], 4, "the revision byte travels in the clear");
    // A body whose revision byte says 99 still decodes: the decoder reads `h[1]` onward only.
    let mut w = h.encode();
    w[0] = 99;
    let back = Header::decode(&w).expect("decode ignores byte 0");
    assert_eq!(back, h);
    assert!(!Header::checks_revision(), "recorded, not smoothed over");
}

#[test]
fn the_length_is_little_endian_and_the_type_is_the_high_byte_of_a_word_read() {
    let h = Header { kind: HeaderType::Request, len: 0x1234 };
    let w = h.encode();
    // Decode by hand the way the class does: type from h[1], len from h[2] | h[3]<<8.
    let plain = p2pwire_filetopia::fastcrypt::decrypt1(&w, b"freqhead").expect("dec");
    assert_eq!(plain[0], 4);
    assert_eq!(plain[1], 182);
    assert_eq!(plain[2], 0x34);
    assert_eq!(plain[3], 0x12);
    assert_eq!(u16::from_le_bytes([plain[2], plain[3]]), 0x1234);
}

#[test]
fn the_type_table_is_six_values_and_anything_else_is_refused_by_kind() {
    let all = [181u8, 182, 183, 184, 185, 186];
    for v in all {
        let t = HeaderType::from_u8(v).expect("known");
        assert_eq!(t.as_u8(), v);
    }
    assert_eq!(HeaderType::Text.as_u8(), 181);
    assert_eq!(HeaderType::Request.as_u8(), 182);
    assert_eq!(HeaderType::Group.as_u8(), 183);
    assert_eq!(HeaderType::Buffer.as_u8(), 184);
    assert_eq!(HeaderType::BufComp, HeaderType::from_u8(185).expect("known"));
    assert_eq!(HeaderType::ReqSmall.as_u8(), 186);
    for v in [0u8, 1, 180, 187, 255].iter().copied() {
        assert!(
            matches!(
                Header::decode(&{
                    let mut w = Header { kind: HeaderType::Text, len: 0 }.encode();
                    let p = p2pwire_filetopia::fastcrypt::encrypt1(&[4, v, 0, 0], b"freqhead").expect("enc");
                    w.copy_from_slice(&p);
                    w
                }),
                Err(p2pwire_filetopia::HeaderError::UnknownType { .. })
            ),
            "type {v} should be refused"
        );
    }
}

#[test]
fn a_short_header_is_refused_and_the_message_length_is_the_declared_length() {
    assert!(Header::decode(&[4, 0x9a]).is_err());
    let h = Header { kind: HeaderType::Buffer, len: 300 };
    assert_eq!(h.wire_len(), HEADER_LEN + 300, "the length counts the body only");
    assert_eq!(h.total_len(), HEADER_LEN + 300);
}
