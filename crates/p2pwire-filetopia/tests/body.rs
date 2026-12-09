//! `FastCrypt.Decrypt` / `Encrypt` — the cipher over a packet *body*, which is not `Decrypt1`.
//!
//! From `javap -c org/filetopia/core/util/FastCrypt.class`:
//!
//! | | `Decrypt1` (header) | `Decrypt` (body) |
//! |---|---|---|
//! | loop starts at | `iconst_1` (offset 53) | `iconst_0` (offset 53) |
//! | byte 0 | copied through, `out[0] = in[0]` (132-139) | **transformed**, no passthrough |
//! | feedback | `prev = in[i]` | `prev = in[i]` |
//!
//! Everything else is the same recurrence, so a body is the header cipher shifted one byte with
//! the passthrough removed. That is easy to get wrong by reusing `decrypt1`, which is why the
//! two live side by side and both are tested against the class.
//!
//! Vectors: `java BodyVec` on the shipping client.

use p2pwire_filetopia::fastcrypt::{decrypt_body, encrypt_body};

const VECTORS: &str = include_str!("fixtures/body_vectors.tsv");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ramp(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(7).wrapping_add(3)).collect()
}

#[test]
fn the_body_vectors_from_the_running_client_are_reproduced() {
    let mut checked = 0;
    for line in VECTORS.lines() {
        // Not `trim()`: a zero-length ciphertext is an empty final field, and trimming would
        // delete the tab that delimits it.
        let line = line.trim_end_matches(['\r', '\n']);
        if line.is_empty() || line.starts_with('#') || line.starts_with("key\t") {
            continue;
        }
        let mut f = line.split('\t');
        let key = f.next().expect("key");
        let n: usize = f.next().expect("n").parse().expect("n");
        let input = f.next().expect("input");
        let want = f.next().expect("ct").trim();
        let ct = match input {
            "zeros" => vec![0u8; n],
            "ramp" => ramp(n),
            other => panic!("unknown input {other}"),
        };
        let got = decrypt_body(&ct, key.as_bytes()).expect("decrypt");
        assert_eq!(hex(&got), want, "key {key} n {n}");
        checked += 1;
    }
    assert_eq!(checked, 28);
}

#[test]
fn the_header_cipher_skips_byte_zero_and_the_body_cipher_does_not() {
    // Same 16-byte zero input, same key: Decrypt1 gave `002fcb22be4922ee15...` and Decrypt gives
    // `2fcb22be4922ee15...` — one byte shifted, no leading zero.
    let z = vec![0u8; 16];
    let body = decrypt_body(&z, b"freqhead").expect("body");
    let head = p2pwire_filetopia::fastcrypt::decrypt1(&z, b"freqhead").expect("header");
    assert_eq!(hex(&body), "2fcb22be4922ee15be50bba7b6bb1712");
    // Note this is **not** the `Encrypt1` keystream `002fcb22be4922ee15be95d6ed8c705d`:
    // the two differ from index 9 on, because `Encrypt1` feeds back the output and `Decrypt1`
    // the input, and for zero input those diverge once `j` has wrapped.
    assert_eq!(hex(&head), "002fcb22be4922ee15be50bba7b6bb17");
    assert_ne!(body[0], head[0], "byte 0 is transformed by the body cipher");
    assert_eq!(&body[..15], &head[1..16], "and the rest is the header pad shifted one");
}

#[test]
fn changing_the_first_ciphertext_byte_changes_only_the_first_plaintext_byte() {
    // `java BodyVec` printed B0 `2fca20bd4d27e812` / `d0ca20bd4d27e812`. The feedback affects a
    // key byte that is not read again until `j` wraps, so within one key length the pad is fixed.
    let mut x = vec![0u8, 1, 2, 3, 4, 5, 6, 7];
    let d1 = decrypt_body(&x, b"freqhead").expect("d");
    x[0] = 0xFF;
    let d2 = decrypt_body(&x, b"freqhead").expect("d");
    assert_eq!(hex(&d1), "2fca20bd4d27e812");
    assert_eq!(hex(&d2), "d0ca20bd4d27e812");
    assert_eq!(&d1[1..], &d2[1..], "only byte 0 moves");
}

#[test]
fn encrypt_and_decrypt_invert_each_other_at_every_length() {
    for n in [0usize, 1, 2, 3, 4, 5, 7, 8, 9, 16, 33, 64, 255] {
        let plain: Vec<u8> = (0..n as u8).map(|i| i.wrapping_mul(31).wrapping_add(5)).collect();
        let enc = encrypt_body(&plain, b"freqhead").expect("enc");
        assert_eq!(enc.len(), n);
        assert_eq!(decrypt_body(&enc, b"freqhead").expect("dec"), plain, "{n} bytes");
    }
}

#[test]
fn an_empty_password_is_refused() {
    assert!(decrypt_body(&[1, 2, 3], b"").is_err());
    assert!(encrypt_body(&[1, 2, 3], b"").is_err());
}
