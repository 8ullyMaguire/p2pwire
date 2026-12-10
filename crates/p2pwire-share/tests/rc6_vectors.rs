//! RC6-32/20 against the published vectors, and CFB-8 against the same cipher.
//!
//! The three block vectors are the RC6 submission's appendix values (zero key; key
//! `0123456789abcdef0112233445566778`; and the `000102…0f` key/plaintext pair that the IETF
//! `draft-krovetz-rc6-rc5-vectors` repeats). Each ciphertext is loaded **little-endian** into
//! four 32-bit words, which is the convention every published RC6 implementation uses and the
//! one `byteToIntArray` implements.
//!
//! The expected words were produced by an independent from-the-paper implementation, and that
//! implementation was itself checked against the published ciphertext strings before being
//! used here — so these are not "whatever the crate says".

use p2pwire_share::rc6::{Cfb8, RC6};

fn words(hex: &str) -> [u32; 4] {
    let bytes = <[u8; 16]>::try_from(hex_decode(hex).as_slice()).expect("16 bytes");
    [
        u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]),
        u32::from_le_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        u32::from_le_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        u32::from_le_bytes([bytes[12], bytes[13], bytes[14], bytes[15]]),
    ]
}

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}

#[test]
fn the_published_block_vectors() {
    // K = 00..00, P = 00..00, C = 8fc3a53656b1f778c129df4e9848a41e
    let c = RC6::new(&[0u8; 16]).expect("key");
    assert_eq!(
        c.encrypt_block([0; 4]),
        words("8fc3a53656b1f778c129df4e9848a41e")
    );

    // K = 0123456789abcdef0112233445566778, P = 02132435465768798a9bacbdcedfe0f1,
    // C = 524e192f4715c6231f51f6367ea43f18
    let c = RC6::new(&hex_decode("0123456789abcdef0112233445566778")).expect("key");
    assert_eq!(
        c.encrypt_block(words("02132435465768798a9bacbdcedfe0f1")),
        words("524e192f4715c6231f51f6367ea43f18")
    );

    // K = P = 000102030405060708090a0b0c0d0e0f, C = 3a96f9c7f6755cfe46f00e3dcd5d2a3c
    let key = hex_decode("000102030405060708090a0b0c0d0e0f");
    let c = RC6::new(&key).expect("key");
    assert_eq!(
        c.encrypt_block(words("000102030405060708090a0b0c0d0e0f")),
        words("3a96f9c7f6755cfe46f00e3dcd5d2a3c")
    );
}

#[test]
fn our_decrypt_inverts_even_though_the_reference_one_does_not() {
    assert!(!RC6::reference_decrypt_inverts());
    for (k, p) in [
        (
            "00000000000000000000000000000000",
            "00000000000000000000000000000000",
        ),
        (
            "0123456789abcdef0112233445566778",
            "02132435465768798a9bacbdcedfe0f1",
        ),
    ] {
        let c = RC6::new(&hex_decode(k)).expect("key");
        let pt = words(p);
        assert_eq!(
            c.decrypt_block(c.encrypt_block(pt)),
            pt,
            "round trip under {k}"
        );
    }
}

#[test]
fn cfb8_chains_one_byte_at_a_time() {
    // Independently computed: RC6-32/20 with the all-zero key, a zero IV and CFB-8
    // feedback over the ASCII bytes `0123456789abcdef`.
    let pt = b"0123456789abcdef";
    let want = hex_decode("bf9a64e05ef194fc7928ed970098d3c5");

    let mut c = Cfb8::new(&[0u8; 16]).expect("key");
    let mut buf = pt.to_vec();
    c.encrypt(&mut buf);
    assert_eq!(buf, want);

    // Decrypt is its own inverse from the same starting state.
    let mut c = Cfb8::new(&[0u8; 16]).expect("key");
    c.decrypt(&mut buf);
    assert_eq!(&buf[..], pt);

    // A four-byte message is legal because the feedback is a byte, not a block. Its own
    // expected value, not a prefix of the other one: a single feedback byte makes the two
    // keystreams diverge from the second byte on.
    let mut c = Cfb8::new(&[0u8; 16]).expect("key");
    let mut four = vec![0u8; 4];
    c.encrypt(&mut four);
    assert_eq!(four, hex_decode("8fd2a008"));
}
