//! `Base` — the constant table and the request-code encoding, against the client.

use p2pwire_filetopia::base::{
    code_request, code_request_string, decode_request, ConnectionType, RequestCodeError,
    ServerCode, ServerResponse, BC_MAXBUFSIZE, BC_MAXREQSIZE, CORE_VERSION, MAXQUEUEBLOCK,
};

const VECTORS: &str = include_str!("fixtures/base_codes.tsv");

fn unescape(s: &str) -> String {
    let mut out = String::new();
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            let v = u32::from_str_radix(&s[i + 1..i + 5], 16).expect("hex");
            out.push(char::from_u32(v).expect("scalar"));
            i += 5;
        } else {
            out.push(b[i] as char);
            i += 1;
        }
    }
    out
}

fn escape(s: &str) -> String {
    let mut out = String::new();
    for c in s.chars() {
        let v = c as u32;
        if (33..=126).contains(&v) && c != '%' {
            out.push(c);
        } else {
            out.push_str(&format!("%{v:04x}"));
        }
    }
    out
}

#[test]
fn the_twenty_seven_vectors_from_the_running_client_are_reproduced() {
    let mut checked = 0;
    for line in VECTORS.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut f = line.split('\t');
        let n: u16 = f.next().expect("n").parse().expect("n");
        let want = f.next().expect("code");
        let decoded: u16 = f.next().expect("decoded").parse().expect("decoded");
        assert_eq!(escape(&code_request_string(n)), want, "codeRequest({n})");
        let code = unescape(want);
        assert_eq!(decode_request(&code), Ok(decoded), "decodeRequest({want})");
        checked += 1;
    }
    assert_eq!(checked, 27);
}

#[test]
fn the_fnv_digest_of_all_ten_thousand_encodings_matches_the_client() {
    // Computed by `java BaseVec`, which walks 0..=9999 in the same order:
    //   for each n: for each char of codeRequest(n) { h ^= char; h *= 1099511628211 }
    //               then h ^= 0xff; h *= 1099511628211
    let mut h: u64 = 1_469_598_103_934_665_603;
    for n in 0u16..=9999 {
        for c in code_request_string(n).chars() {
            h ^= c as u32 as u64;
            h = h.wrapping_mul(1_099_511_628_211);
        }
        h ^= 0xFF;
        h = h.wrapping_mul(1_099_511_628_211);
    }
    assert_eq!(format!("{h:016x}"), "d9a40ac7629dacdb");
}

#[test]
fn the_second_character_is_not_a_digit_and_often_is_a_control_character() {
    // `48 + n % 100` was never reduced, so the second char spans ':'..='\u{93}'.
    assert_eq!(code_request(10), ['0', ':']);
    assert_eq!(code_request(99), ['0', '\u{93}']);
    assert_eq!(code_request(569), ['5', 'u']);
    assert_eq!(code_request(1000), [':', '0']);
    // Exactly 100 of 0..=9999 encode as two digits: both `n / 100 <= 9` and `n % 100 <= 9`
    // are needed, which is 10 hundreds times 10 remainders. Above 999 the first character is
    // 48 + 10 = ':' or beyond, so nothing larger can be two digits.
    let two_digits = (0u16..10_000)
        .filter(|n| code_request(*n).iter().all(|c| c.is_ascii_digit()))
        .count();
    assert_eq!(two_digits, 100);
    // And 90 of every hundred put a C1 control character (0x7f..=0x93) or ':'..'~' in slot two.
    let c1 = (0u16..100).filter(|n| (0x7fu32..=0x93).contains(&(code_request(*n)[1] as u32))).count();
    assert_eq!(c1, 21, "0x7f..=0x93 is 21 code points");
}

#[test]
fn the_codec_round_trips_over_the_whole_u16_domain() {
    for n in 0u16..=u16::MAX {
        let s = code_request_string(n);
        assert_eq!(decode_request(&s), Ok(n), "n={n}");
    }
}

#[test]
fn the_empty_string_is_zero_and_a_one_character_string_is_an_error() {
    assert_eq!(decode_request(""), Ok(0), "the client returns 0 for isEmpty()");
    assert_eq!(decode_request("5"), Err(RequestCodeError::ShortCode { len: 1 }));
}

#[test]
fn the_constant_table_matches_and_its_gaps_are_gaps() {
    assert_eq!(CORE_VERSION, "FX 0.7");
    assert_eq!(BC_MAXREQSIZE, 65_536);
    assert_eq!(BC_MAXBUFSIZE, 131_072);
    const { assert!(BC_MAXBUFSIZE > BC_MAXREQSIZE, "the buffer is not the request limit") };

    for (v, want) in [
        (1u16, ConnectionType::UserReg), (2, ConnectionType::RegNet), (3, ConnectionType::SingleNet),
        (4, ConnectionType::Subnet), (5, ConnectionType::Node), (6, ConnectionType::File),
        (8, ConnectionType::Chat), (9, ConnectionType::Search), (10, ConnectionType::Web),
        (11, ConnectionType::Proxy), (12, ConnectionType::RegBackup),
        (14, ConnectionType::OneInstance), (15, ConnectionType::Audio), (16, ConnectionType::Video),
    ] {
        assert_eq!(ConnectionType::from_u16(v), Some(want));
        assert_eq!(want.as_u16(), v);
    }
    // 7 and 13 are not declared by the client; a crate that invented them would be guessing.
    assert_eq!(ConnectionType::from_u16(7), None);
    assert_eq!(ConnectionType::from_u16(13), None);
    assert_eq!(ConnectionType::from_u16(0), None);

    assert_eq!(ServerResponse::from_u16(110), None, "110 is not declared");
    assert_eq!(ServerResponse::from_u16(150), Some(ServerResponse::Message));
    assert_eq!(ServerResponse::from_u16(155), Some(ServerResponse::Error));
    assert_eq!(ServerResponse::from_u16(159), Some(ServerResponse::Dummy));
    assert_eq!(ServerResponse::from_u16(569), Some(ServerResponse::Quit));
    assert_eq!(ServerResponse::Quit.as_u16(), 569);
    // Every declared constant must round-trip through its discriminant, or a drifted number
    // hides behind a matching `from_u16` arm.
    assert_eq!(MAXQUEUEBLOCK, 4096);
    for v in [
        ServerResponse::Command, ServerResponse::Who, ServerResponse::Route, ServerResponse::Key2,
        ServerResponse::Logged, ServerResponse::Ready, ServerResponse::Abort, ServerResponse::Ack,
        ServerResponse::End, ServerResponse::Connect, ServerResponse::Buffer,
        ServerResponse::Message, ServerResponse::Error, ServerResponse::Dummy,
        ServerResponse::Redirect, ServerResponse::Guarded, ServerResponse::Quit,
    ] {
        assert_eq!(ServerResponse::from_u16(v.as_u16()), Some(v), "{v:?} as_u16");
    }
    for v in [
        ServerCode::UnknownClient, ServerCode::AuthFailed, ServerCode::Abort,
        ServerCode::InternalError,
    ] {
        assert_eq!(ServerCode::from_u16(v.as_u16()), Some(v), "{v:?} as_u16");
    }
    assert_eq!(ServerCode::AuthFailed.as_u16(), 403);
    assert_eq!(ServerCode::UnknownClient.as_u16(), 400);
    assert_eq!(ServerCode::Abort.as_u16(), 404);
    assert_eq!(ServerCode::InternalError.as_u16(), 500);
    assert_eq!(ServerCode::from_u16(400), Some(ServerCode::UnknownClient));
    assert_eq!(ServerCode::from_u16(403), Some(ServerCode::AuthFailed));
    assert_eq!(ServerCode::from_u16(404), Some(ServerCode::Abort));
    assert_eq!(ServerCode::from_u16(500), Some(ServerCode::InternalError));
    assert_eq!(ServerCode::from_u16(501), None);
}
