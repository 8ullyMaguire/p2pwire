//! Where this cipher stands against published RC6-32/20.
//!
//! `tests/rc6.rs` pins the crate to the **reference Java** (`RC6Cipher.java`, run under
//! OpenJDK). This file pins it against the published cipher and measures the difference, so
//! that neither direction can be changed by accident.
//!
//! The measurement, over all three published vectors: words 0, 1 and 3 are the published
//! ones, and word 2 is the published word 2 **minus that key's `S[2r+3]`**. Share's cipher is
//! therefore published RC6 with the final `C += S[2r+3]` missing — adding it back reproduces
//! all three published ciphertexts exactly. An implementation that has to talk to Share nodes
//! is not free to be the cipher the paper describes, so the omission is reproduced here on
//! purpose and this test fails if anyone completes it.

use p2pwire_share::rc6::RC6;

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}

fn words(hex: &str) -> [u32; 4] {
    let b = hex_decode(hex);
    [
        u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        u32::from_le_bytes([b[4], b[5], b[6], b[7]]),
        u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        u32::from_le_bytes([b[12], b[13], b[14], b[15]]),
    ]
}

/// The three published RC6-32/20/16 pairs, each with the `S[2r+3]` its key expands to and the
/// word 2 the reference therefore produces.
const CASES: [(&str, &str, &str, u32, u32); 3] = [
    // (key, plaintext, published ciphertext, that key's S[43], the reference's word 2)
    (
        "00000000000000000000000000000000",
        "00000000000000000000000000000000",
        "8fc3a53656b1f778c129df4e9848a41e",
        0x4b38_ac83,
        0x03a6_7d3e,
    ),
    (
        "0123456789abcdef0112233445566778",
        "02132435465768798a9bacbdcedfe0f1",
        "524e192f4715c6231f51f6367ea43f18",
        0x45f0_60d1,
        0xf105_f04e,
    ),
    (
        "000102030405060708090a0b0c0d0e0f",
        "000102030405060708090a0b0c0d0e0f",
        "3a96f9c7f6755cfe46f00e3dcd5d2a3c",
        0x3863_b2ab,
        0x04ab_3d9b,
    ),
];

#[test]
fn the_reference_s_omission_is_the_whole_deviation() {
    for (key, pt, ct, s43, want_c) in CASES {
        let key = hex_decode(key);
        let got = RC6::new(&key).expect("key").encrypt_block(words(pt));
        let published = words(ct);
        assert_eq!(got[0], published[0], "word 0, key {key:02x?}");
        assert_eq!(got[1], published[1], "word 1, key {key:02x?}");
        assert_eq!(got[3], published[3], "word 3, key {key:02x?}");

        // The deviation is one missing subkey addition, and it is the *only* one: putting
        // `S[43]` back turns the reference word into the published word.
        assert_eq!(got[2], want_c, "the reference word 2, key {key:02x?}");
        assert_eq!(
            got[2].wrapping_add(s43),
            published[2],
            "reference word 2 + S[2r+3] != published word 2, key {key:02x?}"
        );
    }
}

#[test]
fn cfb8_matches_an_independent_implementation() {
    // CFB-8 uses only word 0 of each keystream block, so this vector is independent of the
    // word 2 deviation. Computed from the paper's algorithm by a from-the-paper
    // implementation that was itself checked against all three published block vectors.
    let pt = b"0123456789abcdef";
    let mut c = p2pwire_share::rc6::Cfb8::new(&[0u8; 16]).expect("key");
    let mut buf = pt.to_vec();
    c.encrypt(&mut buf);
    assert_eq!(buf, hex_decode("bf9a64e05ef194fc7928ed970098d3c5"));

    let mut c = p2pwire_share::rc6::Cfb8::new(&[0u8; 16]).expect("key");
    c.decrypt(&mut buf);
    assert_eq!(&buf[..], pt);

    // A four-byte message is legal because the feedback is a byte, not a block — and it has
    // its own expected value, because one feedback byte makes the keystreams diverge from
    // the second byte on.
    let mut c = p2pwire_share::rc6::Cfb8::new(&[0u8; 16]).expect("key");
    let mut four = vec![0u8; 4];
    c.encrypt(&mut four);
    assert_eq!(four, hex_decode("8fd2a008"));
}
