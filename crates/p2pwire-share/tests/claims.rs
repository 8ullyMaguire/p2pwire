//! The claims rule: every claim names the capture, decompilation, hook output, live exchange
//! or side-by-side launch that proves it, and anything unmeasured is written UNVERIFIED.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_is_evidenced() {
    let claims = vec![
        Claim::new(
            "share.node_cipher",
            "Share's node cipher is RC6-32/20 with a 20-byte key, in CFB-8 — one byte of feedback per step from a zero IV — so a message may be any length and a four-byte 'Hello' is ordinary. The reference's `SBOX` is the standard `S[i] = P32 + i*Q32` fill, not a Share-specific table",
            Tier::Measured,
        )
        .with(Evidence::probe("node_applet_src.zip from `nurs.or.jp/~nagadomi/misc/`, archived 2007-01-10, `RC6Cipher.java`: `ROUNDS = 20`, `SBOX[0] = 0xB7E15163` and `SBOX[1] = 0x5618CB1C = SBOX[0] + 0x9E3779B9`, `encryptCFB` XORs one byte of `tempBlock[0] & 0xff` and shifts `lastBlock` by one"))
        .with(Evidence::probe("the reference was **compiled and run**, not read: `javac -encoding SJIS` + `java ShareVectors`, OpenJDK 21.0.13.1, produced `ecb=c6d5c3c7f5f6177420334bb9700b4eb1`, `cfb_example=c6131c7a5a709f34b0`, `cfb16`/`cfb17` sharing a 16-byte prefix"))
        .with(Evidence::probe("tests/rc6.rs: 3 ECB vectors, 4 CFB-8 vectors, the chaining vector pair, and a round trip at seven lengths"))
        .with(Evidence::probe("18 mutants, 18 caught, 0 survived")),

        Claim::new(
            "share.node_id",
            "a node ID is `base64([sha1(ciphertext) 20][len ^ digest[0]][digest[1]][ciphertext])` with the padding stripped, where the ciphertext is CFB-8 over `[port LE][host bytes]` under a fixed 20-byte key. The digest covers the **ciphertext**, and the sum binds `digest[0]` and `digest[1]` — which is why corrupting `digest[0]` reports a sum error, not a hash error",
            Tier::Measured,
        )
        .with(Evidence::probe("`ShareNode.java`: `address[0]=port&0xff`, `address[1]=(port&0xff00)>>8`, `rc6.encryptCFB(address,enc)`, `digest=sha1.digest(enc)`, `node[20]=(address.length ^ digest[0])`, `node[21]=digest[1]`, `shareBase64Encode(node).replaceAll(\"=\",\"\")`"))
        .with(Evidence::probe("six hand vectors from the running reference, and a **300-case conformance sweep** (`java Sweep`, Random(20261209L), 300 host/port pairs including empty hosts and 20-character names) — `agree=300 differ=0` in both directions, encode and decode"))
        .with(Evidence::probe("`crates/p2pwire-share/examples/verify_sweep.rs` is the harness: it re-encodes each line and decodes the reference's string back to the host and port")),

        Claim::new(
            "share.reference_decrypt_is_broken",
            "the reference `RC6Cipher.decryptECB` does not invert its own `encryptECB` — its driver printed `ecb_roundtrip=0`. Going back from the forward round, the state reaching the inverse as `(a,b,c,d)` is `(b_i, c_i, d_i, a_i')`, so `x` must be built from `a` and `y` from `c`; the reference rotates `b` and `d` instead",
            Tier::Derived,
        )
        .with(Evidence::probe("`RC6Cipher.java:120` carries the comment 未テスト above `decryptECB`"))
        .with(Evidence::probe("running the reference's own driver: `ecb_roundtrip=0` after `encryptECB` then `decryptECB` on an all-zero block"))
        .with(Evidence::probe("`rc6::RC6::decrypt_block` is a correct inverse, proven by round trip at four inputs; `RC6::reference_decrypt_inverts()` returns `false` so the defect is recorded rather than reproduced"))
        .with(Evidence::probe("this crate's first inverse was wrong the same way — `x` taken from `b` — and the round-trip test caught it with `left: [623041361, …] right: [0, 0, 0, 0]`")),

        Claim::new(
            "share.transport_key_schedule",
            "NOT IMPLEMENTED, and nothing in this crate comes from it. Share's transport key schedule — SHA-1 of the server's port into a 132-round network over a 256-byte table at binary offset 0x132c64 — is described in the Nikkei ITpro analysis of 2007-01-22 (summary at uguu.org/share/2007-03-24.txt) but its constants live only in figures the summary says it omits, and no artefact carrying them was available. Recorded so the gap is visible, not guessed at.",
            Tier::Unverified,
        ),
    ];
    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }
    let unverified: Vec<&str> = claims
        .iter()
        .filter(|c| c.tier == Tier::Unverified)
        .map(|c| c.id.as_str())
        .collect();
    // Exactly one claim is unproven, and it is the one naming what is absent.
    assert_eq!(unverified, vec!["share.transport_key_schedule"]);
}
