//! Where this cipher stands against published RC6-32/20.
//!
//! `tests/rc6.rs` pins the crate to the **reference Java** (`RC6Cipher.java`, run under
//! OpenJDK). This file pins it against the published cipher and states the difference, so
//! that neither direction can be changed by accident:
//!
//! * words 0, 1 and 3 of the zero-key/zero-block result are the published ones;
//! * word 2 is not.
//!
//! Share's cipher is therefore not RC6-32/20 as submitted to NIST, and the crate follows
//! Share — an implementation that has to talk to Share nodes is not free to be the cipher
//! the paper describes. The mechanism of the difference is **UNVERIFIED**: `encryptECB` is
//! not among the sources carried here, and the obvious "the second post-whitening is
//! missing" hypothesis is wrong — applying it reproduces neither the published vector nor
//! the reference Java's. Do not "fix" this without a Java run to compare against.

use p2pwire_share::rc6::RC6;

/// RC6-32/20/16, key `00…00`, plaintext `00…00`, from the submission's appendix:
/// `8fc3a53656b1f778c129df4e9848a41e`, read as four little-endian words.
const PUBLISHED: [u32; 4] = [0x36a5_c38f, 0x78f7_b156, 0x4edf_29c1, 0x1ea4_4898];

#[test]
fn the_published_vector_agrees_on_every_word_but_the_third() {
    let got = RC6::new(&[0u8; 16]).expect("key").encrypt_block([0; 4]);
    assert_eq!(got[0], PUBLISHED[0], "word 0");
    assert_eq!(got[1], PUBLISHED[1], "word 1");
    assert_eq!(got[3], PUBLISHED[3], "word 3");
    assert_ne!(
        got[2], PUBLISHED[2],
        "word 2 agrees again: either the cipher was changed to published RC6, in which case \
         the reference Java no longer interoperates, or the deviation moved"
    );
    // Whatever Share does instead, it is fixed and reproducible.
    assert_eq!(
        got[2], 0x03a6_a03e,
        "the reference's own word 2 for a zero key"
    );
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

fn hex_decode(s: &str) -> Vec<u8> {
    (0..s.len() / 2)
        .map(|i| u8::from_str_radix(&s[i * 2..i * 2 + 2], 16).expect("hex"))
        .collect()
}
