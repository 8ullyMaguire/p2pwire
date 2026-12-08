//! Share's node-ID form, against the same reference implementation.

use p2pwire_share::node::{NodeId, KEY};

#[test]
fn node_ids_match_the_reference_for_every_case_its_driver_covered() {
    let cases: [(&str, u16, &str); 6] = [
        ("0.0.0.0", 1, "IKwLoHt1JDdn9pi7+mQxqvMAdggprMYTHHpacJ80sA"),
        ("192.168.1.9", 8080, "kwEqGtaksaFcyw0ktB44sNlXAUqeAVegZEk/9oHEcHw7zzE"),
        ("example.com", 65535, "qOEnPU5poNDxUU67Fj9zTj78xo2l4ThLw0BDzON16gBjO/Q"),
        ("", 0, "eMhzwCdD42IfwQcfPsPiHK5Y/l56yMe/"),
        ("a.b.c.d.e.f", 50000, "7lAsk9HDcYDw/K9XH6wWTGJbt+jjUJe/97RBtXnLdsKsU/g"),
        ("10.0.0.1", 1024, "Te3NvPkTXllAnl3og/EIqHvaGyNH7ce72k9xMtHz0ac"),
    ];
    for (host, port, want) in cases {
        let n = NodeId { host: host.to_string(), port };
        assert_eq!(n.encode(), want, "{host}:{port}");
        let back = NodeId::decode(want).expect("decode");
        assert_eq!(back, n, "{host}:{port} round trip");
    }
}

#[test]
fn the_layout_is_a_digest_two_sum_bytes_then_the_ciphertext() {
    let n = NodeId { host: "0.0.0.0".to_string(), port: 1 };
    let enc = n.encode();
    // 9 address bytes -> 9 ciphertext bytes; 20 + 2 + 9 = 31 bytes -> 42 base64 chars,
    // and the reference strips the "=" padding.
    assert_eq!(n.address().len(), 9);
    assert_eq!(n.ciphertext().len(), 9);
    assert_eq!(enc.len(), 42);
    assert!(!enc.contains('='));
    // base64 without padding is a multiple of 4 chars only when the input is a multiple
    // of 3 bytes; 31 is not, so this is the stripped form.
    assert_eq!(enc.len() % 4, 2);
}

#[test]
fn the_two_sum_bytes_are_the_length_and_the_digest_s_first_two_bytes() {
    let n = NodeId { host: "192.168.1.9".to_string(), port: 8080 };
    let raw = n.to_bytes();
    let digest = &raw[..20];
    let enc = &raw[22..];
    assert_eq!(raw[20], (enc.len() as u8) ^ digest[0]);
    assert_eq!(raw[21], digest[1]);
    assert_eq!(raw.len(), 22 + enc.len());
}

#[test]
fn a_corrupted_digest_or_sum_byte_is_refused_by_kind() {
    let good = NodeId { host: "example.com".to_string(), port: 65535 }.encode();
    // The sum bytes are checked before the digest, and the sum is built from `digest[0]`
    // and `digest[1]` — so corrupting either of those surfaces as a **sum** error even
    // though the digest is also wrong. That ordering is the reference's, and it is what
    // makes the two error kinds distinguishable at all.
    let mut d0 = p2pwire_share::base64::decode(&good).expect("decode");
    d0[0] ^= 0xFF;
    assert!(matches!(
        NodeId::from_bytes(&d0),
        Err(p2pwire_share::ShareError::Sum)
    ), "digest[0] feeds the sum byte");
    // A digest byte the sum does not use reaches the hash check.
    let mut d5 = p2pwire_share::base64::decode(&good).expect("decode");
    d5[5] ^= 0xFF;
    assert!(matches!(
        NodeId::from_bytes(&d5),
        Err(p2pwire_share::ShareError::Hash)
    ));
    // And a corrupted ciphertext byte is a hash error too.
    let mut ct = p2pwire_share::base64::decode(&good).expect("decode");
    let last = ct.len() - 1;
    ct[last] ^= 0xFF;
    assert!(matches!(
        NodeId::from_bytes(&ct),
        Err(p2pwire_share::ShareError::Hash)
    ));
    let mut bytes2 = p2pwire_share::base64::decode(&good).expect("decode");
    bytes2[20] ^= 0xFF;
    assert!(matches!(
        NodeId::from_bytes(&bytes2),
        Err(p2pwire_share::ShareError::Sum)
    ));
    assert!(matches!(
        NodeId::decode("not base64!"),
        Err(p2pwire_share::ShareError::Base64)
    ));
    // A base64 text cannot have length 4k+1: one character is six bits, not a byte.
    assert!(matches!(
        p2pwire_share::base64::decode("A"),
        Err(p2pwire_share::ShareError::Base64)
    ));
    assert!(matches!(
        p2pwire_share::base64::decode("AAAAA"),
        Err(p2pwire_share::ShareError::Base64)
    ));
}

#[test]
fn the_fixed_key_is_the_one_the_implementation_ships() {
    assert_eq!(KEY.len(), 20);
    assert_eq!(
        KEY,
        [
            0x9E, 0xED, 0x11, 0x7C, 0x85, 0xCD, 0x12, 0x8A, 0x63, 0xAF, 0x45, 0x9B, 0x96, 0xD6,
            0xFB, 0x8F, 0x09, 0x4D, 0x3A, 0x09
        ]
    );
}

#[test]
fn the_port_is_little_endian_in_the_address() {
    let n = NodeId { host: String::new(), port: 0x1234 };
    assert_eq!(&n.address()[..2], &[0x34, 0x12]);
    // And the host follows as raw bytes, not as a terminated string.
    let m = NodeId { host: "a".to_string(), port: 1 };
    assert_eq!(&m.address()[..3], &[0x01, 0x00, b'a']);
}

#[test]
fn a_truncated_node_id_is_refused() {
    assert!(matches!(
        NodeId::from_bytes(&[0u8; 22]),
        Err(p2pwire_share::ShareError::TooShort { .. })
    ));
}
