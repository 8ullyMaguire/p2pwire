//! RC4 — the cipher a live Filetopia connection actually bodies packets with.
//!
//! `P2PListener$Peer` builds a `javax.crypto.spec.SecretKeySpec` and the class carries the
//! literal string `RC4`; `P2PPacketReader.nextPacket` calls `cipher.update(body, 0, len, out, 0)`
//! and never `init` inside that method. So the cipher is initialised once and **the keystream
//! continues across packets** — proved below against the same provider the client uses.
//!
//! `P2PPacketReader`/`P2PPacketWriter` both call `cipher.getOutputSize(len)` **before** the
//! `sKey.isEmpty()` branch, so the `FastCrypt` body path cannot run without a `Cipher`: RC4 is
//! the live path and `FastCrypt.Decrypt` is legacy.
//!
//! Vectors: `java Rc4Vec` and `java Rc4Vec2` on OpenJDK 21.0.13.1 (SunJCE).

use p2pwire_filetopia::rc4::Rc4;

const VECTORS: &str = include_str!("fixtures/rc4_vectors.tsv");

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn ramp(n: usize) -> Vec<u8> {
    (0..n).map(|i| (i as u8).wrapping_mul(7).wrapping_add(3)).collect()
}

#[test]
fn the_jdk_vectors_are_reproduced() {
    let mut checked = 0;
    for line in VECTORS.lines() {
        if line.starts_with('#') {
            continue;
        }
        let f: Vec<&str> = line.split('\t').collect();
        let key = f[0];
        let n: usize = f[1].parse().expect("n");
        let want = f[2].trim_end_matches(['\r', '\n']);
        let mut c = Rc4::new(key.as_bytes()).expect("key");
        assert_eq!(hex(&c.apply(&ramp(n))), want, "key {key} n {n}");
        checked += 1;
    }
    assert_eq!(checked, 3);
}

#[test]
fn the_keystream_continues_across_calls_which_is_how_the_client_uses_it() {
    // `java Rc4Vec`: one cipher, `update("hello")` then `update("world")` gave
    // `d06fdb58fa` then `73aed194ee`; two fresh ciphers gave `d06fdb58fa` then `cf65c558f1`.
    let mut c = Rc4::new(b"p2pwire-test").expect("key");
    assert_eq!(hex(&c.apply(b"hello")), "d06fdb58fa");
    assert_eq!(hex(&c.apply(b"world")), "73aed194ee");
    let mut f1 = Rc4::new(b"p2pwire-test").expect("key");
    let mut f2 = Rc4::new(b"p2pwire-test").expect("key");
    assert_eq!(hex(&f1.apply(b"hello")), "d06fdb58fa");
    assert_eq!(hex(&f2.apply(b"world")), "cf65c558f1");
    assert_ne!("73aed194ee", "cf65c558f1", "the second packet is not independent");
}

#[test]
fn a_changed_key_changes_the_stream() {
    let mut a = Rc4::new(b"0123456789abcdef").expect("key");
    let mut b = Rc4::new(b"0123456789abcdee").expect("key");
    assert_ne!(a.apply(&ramp(32)), b.apply(&ramp(32)));
}

#[test]
fn the_prga_is_a_permutation_so_decryption_is_the_same_call() {
    let plain = ramp(512);
    let mut enc = Rc4::new(b"secret-key-here").expect("key");
    let ct = enc.apply(&plain);
    let mut dec = Rc4::new(b"secret-key-here").expect("key");
    assert_eq!(dec.apply(&ct), plain);
    assert_ne!(ct, plain);
}

#[test]
fn a_key_shorter_than_five_bytes_is_refused_because_the_jdk_refuses_it() {
    // `java Rc4Vec` threw `InvalidKeyException: Key length must be between 40 and 1024 bit`.
    assert!(Rc4::new(b"Key").is_err());
    assert!(Rc4::new(b"").is_err());
    assert!(Rc4::new(b"1234").is_err());
    assert!(Rc4::new(b"12345").is_ok());
}
