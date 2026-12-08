//! RC6-32/20 and CFB-8, against the reference implementation that circulated as
//! an applet (`node_applet_src.zip`, `RC6Cipher.java` + `ShareNode.java`, archived
//! from `nurs.or.jp/~nagadomi/misc/`).
//!
//! Every constant here was produced by **running that Java**, not by reading it:
//! `javac -encoding SJIS` then `java ShareVectors`, OpenJDK 21.0.13.1.

use p2pwire_share::rc6::{Cfb8, RC6};

const NODE_KEY: [u8; 20] = [
    0x9E, 0xED, 0x11, 0x7C, 0x85, 0xCD, 0x12, 0x8A, 0x63, 0xAF,
    0x45, 0x9B, 0x96, 0xD6, 0xFB, 0x8F, 0x09, 0x4D, 0x3A, 0x09,
];

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn ecb_blocks_match_the_reference_at_three_fixed_blocks() {
    let c = RC6::new(&NODE_KEY).expect("a twenty-byte key");
    // The reference's blocks are four little-endian words.
    let cases: [([u32; 4], &str); 3] = [
        ([0, 0, 0, 0], "c6d5c3c7f5f6177420334bb9700b4eb1"),
        ([u32::MAX; 4], "de04c9e49c7dd34347492be00d91341e"),
        (
            [0x3332_3130, 0x3736_3534, 0x6261_3938, 0x6665_6463],
            "71411d74bde6c76c6e26cf102b627b43",
        ),
    ];
    for (input, want) in cases {
        let got = c.encrypt_block(input);
        // The reference prints its four words with `%08x`, i.e. big-endian text, so the
        // words are rendered that way here; the CFB vectors below are raw bytes instead.
        let bytes: Vec<u8> = got.iter().flat_map(|w| w.to_be_bytes()).collect();
        assert_eq!(hex(&bytes), want, "input {input:08x?}");
    }
}

#[test]
fn the_cipher_round_trips_where_the_reference_s_own_inverse_does_not() {
    let c = RC6::new(&NODE_KEY).expect("key");
    for input in [[0u32; 4], [u32::MAX; 4], [1, 2, 3, 4], [0xdead_beef, 0, 0xfeed_face, 7]] {
        let enc = c.encrypt_block(input);
        assert_eq!(c.decrypt_block(enc), input, "round trip of {input:08x?}");
    }
    // The reference's `decryptECB` is labelled untested in its own source and does not
    // invert: its `main` printed `ecb_roundtrip=0`. Recorded, not reproduced.
    assert!(!RC6::reference_decrypt_inverts());
}

#[test]
fn cfb8_is_one_byte_at_a_time_so_a_longer_message_extends_the_shorter_one() {
    // The reference's example: [1, 0] then "0.0.0.0".
    let mut plain = vec![1u8, 0];
    plain.extend_from_slice(b"0.0.0.0");
    let mut cfb = Cfb8::new(&NODE_KEY).expect("key");
    let mut buf = plain.clone();
    cfb.encrypt(&mut buf);
    assert_eq!(hex(&buf), "c6131c7a5a709f34b0");

    let cases: [(usize, &str); 4] = [
        (1, "c7"),
        (4, "c7be0143"),
        (16, "c7be0143862b2448bf8ba2c3070aa31d"),
        (17, "c7be0143862b2448bf8ba2c3070aa31d93"),
    ];
    for (n, want) in cases {
        let mut c = Cfb8::new(&NODE_KEY).expect("key");
        let mut b: Vec<u8> = (0..n as u8).collect();
        c.encrypt(&mut b);
        assert_eq!(hex(&b), want, "{n} bytes");
    }
    // The 17-byte ciphertext begins with the 16-byte one: CFB-8's keystream depends only
    // on the preceding state, so two messages sharing a prefix share that prefix's
    // ciphertext. A property of the mode, and the reason a 4-byte Hello is legal.
}

#[test]
fn the_state_chains_across_calls_so_the_same_plaintext_ciphers_differently() {
    let mut c = Cfb8::new(&NODE_KEY).expect("key");
    let mut a = *b"abcdef";
    let mut b = *b"abcdef";
    c.encrypt(&mut a);
    c.encrypt(&mut b);
    assert_eq!(hex(&a), "a600381c4454");
    assert_eq!(hex(&b), "8f93242a28a8");
    assert_ne!(a, b, "a fresh object per message would have made these equal");
}

#[test]
fn cfb8_decrypts_and_a_fresh_cipher_starts_from_a_zero_iv() {
    for n in [0usize, 1, 4, 9, 16, 17, 64] {
        let plain: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(7)).collect();
        let mut enc = plain.clone();
        Cfb8::new(&NODE_KEY).expect("key").encrypt(&mut enc);
        let mut dec = enc.clone();
        Cfb8::new(&NODE_KEY).expect("key").decrypt(&mut dec);
        assert_eq!(dec, plain, "{n} bytes");
    }
}

#[test]
fn the_key_schedule_is_the_standard_rc6_fill_and_rejects_a_bad_length() {
    // `SBOX` in the reference is `S[i] = P32 + i*Q32`, forty-four words — the standard
    // RC6-32 fill, not a Share-specific table.
    assert_eq!(RC6::rounds(), 20);
    assert_eq!(RC6::p32(), 0xB7E1_5163);
    assert_eq!(RC6::q32(), 0x9E37_79B9);
    assert!(RC6::new(&[]).is_err(), "no key");
    let mut long = [0u8; 257];
    long[0] = 1;
    assert!(RC6::new(&long).is_err(), "the reference caps at 256 bytes");
}
