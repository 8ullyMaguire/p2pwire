//! `org.filetopia.core.util.FastCrypt.Encrypt1` / `Decrypt1`, against the class itself.
//!
//! Filetopia is closed source, but the client ships as Java: `filetopiaFX.zip` (2025-03-29)
//! carries `lib/FTCore.jar`, and the cipher is `public static`. So this crate's oracle is the
//! **shipping client's own bytecode, executed** — `java Ks` on OpenJDK 21.0.13.1 — not a
//! transcription of it.
//!
//! The recurrence, from `javap -c org/filetopia/core/util/FastCrypt.class`, `Encrypt1`
//! offsets 43–141, in this order per byte `i` (with `j` advancing and wrapping at `keylen`):
//!
//! ```text
//! k[j] = (byte)(1 + k[j] * 13);      // 75–88
//! out[i] = (byte)(in[i] ^ k[j]);     // 89–103
//! k[j] = (byte)(prev ^ k[j]);        // 104–116
//! prev = out[i];                     // 116–121   (Decrypt1: prev = in[i], offset 116 loads arg 0)
//! ```
//!
//! with `prev` starting at `(byte)(k[0] - keylen)` (43–51) and `out[0] = in[0]` (132–139).
//!
//! The `1 +` in the multiply is easy to misread as `k[j] * 14` — I did, and the first eight
//! keystream bytes came out wrong until the measured vector corrected it.

use p2pwire_filetopia::fastcrypt::{decrypt1, encrypt1, keystream};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

#[test]
fn the_keystream_matches_the_running_class_at_four_passwords() {
    let cases: [(&str, &str); 4] = [
        ("a", "00ee37067e193ce24762e28108f6e7dee6d9340a"),
        ("ab", "00eefbfe1242fd11b4fd62b614c53b9ee76226c2"),
        ("abc", "00eefb08f11258a688c3e757d0d5f1dc42d54a07"),
        ("freqhead", "002fcb22be4922ee15be95d6ed8c705dc0b03068"),
    ];
    for (pw, want) in cases {
        assert_eq!(hex(&keystream(pw.as_bytes(), 20).expect("ks")), want, "pw={pw}");
    }
}

#[test]
fn the_keystream_is_the_cipher_of_zeros_which_is_what_a_stream_cipher_must_be() {
    for pw in [b"a".as_slice(), b"ab", b"freqhead"] {
        let z = vec![0u8; 12];
        assert_eq!(hex(&encrypt1(&z, pw).expect("enc")), hex(&keystream(pw, 12).expect("ks")));
    }
}

#[test]
fn byte_zero_passes_through_and_only_the_rest_is_transformed() {
    let q = [0xAAu8, 1, 2, 3];
    let got = encrypt1(&q, b"ab").expect("enc");
    assert_eq!(hex(&got), "aaeff9fd");
    assert_eq!(got[0], q[0], "out[0] = in[0], offsets 132–139");
    assert_ne!(got[1], q[1]);
}

#[test]
fn the_pad_stops_being_plaintext_independent_at_keylen_plus_two() {
    // `k[j] = prev ^ k[j]` feeds back the ciphertext, so the pad is fixed while `j` has not
    // wrapped — i.e. for the first `keylen` bytes. Both facts are asserted, because a crate
    // that XORed a plaintext-independent pad everywhere would pass a header-only test.
    let p1: Vec<u8> = (0u8..20).collect();
    let p2 = vec![0xFFu8; 20];
    let c1 = encrypt1(&p1, b"ab").expect("enc");
    let c2 = encrypt1(&p2, b"ab").expect("enc");
    assert_eq!(hex(&c1), "00eff9fd01599fbdc9eb473b63014bab6535555d");
    assert_eq!(hex(&c2), "ff1104011c4c841b331e1354b4a66bf57411982c");
    // The pad at index `i` is written from `k[j]` that was updated at index `i - keylen`, using
    // `prev = out[i - keylen - 1]`. So it stops being plaintext-independent at `i = keylen + 2`
    // and not before: with a two-byte key, index 3 still agrees with the zero run and index 4
    // is the first that cannot.
    let k = keystream(b"ab", 20).expect("ks");
    for i in [1usize, 2, 3] {
        assert_eq!(c1[i] ^ p1[i], k[i], "index {i} should be pad-only");
        assert_eq!(c2[i] ^ p2[i], k[i], "index {i} should be pad-only");
    }
    assert_ne!(c1[4] ^ p1[4], k[4], "from keylen + 2 the pad is input-dependent");
    assert_ne!(c1[4] ^ p1[4], c2[4] ^ p2[4]);
}

#[test]
fn encrypt_and_decrypt_invert_each_other_at_every_length() {
    for n in [0usize, 1, 2, 3, 4, 5, 8, 9, 16, 64] {
        let plain: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(37).wrapping_add(11)).collect();
        let enc = encrypt1(&plain, b"freqhead").expect("enc");
        assert_eq!(enc.len(), n);
        let dec = decrypt1(&enc, b"freqhead").expect("dec");
        assert_eq!(dec, plain, "{n} bytes");
    }
}

#[test]
fn an_empty_password_is_refused_rather_than_panicking_on_k_index_zero() {
    // `k[0]` at offset 44 raises ArrayIndexOutOfBounds in Java; the crate names it.
    assert!(keystream(b"", 4).is_err());
    assert!(encrypt1(&[1, 2, 3], b"").is_err());
}

#[test]
fn a_key_longer_than_the_message_never_wraps() {
    // 4-byte header, 8-byte key: `j` reaches 3 at most, so the pad is constant for every
    // header the protocol sends — which is why one vector covers all six types.
    assert_eq!(hex(&keystream(b"freqhead", 4).expect("ks")), "002fcb22");
    assert_eq!(hex(&keystream(b"freqhead", 5).expect("ks")), "002fcb22be");
}
