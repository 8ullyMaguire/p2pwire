//! The claims rule: every claim names the capture, decompilation, hook output, live exchange
//! or side-by-side launch that proves it, and anything unmeasured is written UNVERIFIED.

use p2pwire_core::{Claim, Evidence, Tier};

#[test]
fn every_claim_is_evidenced() {
    let claims = vec![
        Claim::new(
            "filetopia.fastcrypt1",
            "FastCrypt1 is a byte-at-a-time stream cipher with ciphertext feedback: per byte, `k[j] = (byte)(1 + k[j] * 13)`, output is `in[i] ^ k[j]`, then `k[j] ^= prev` and `prev` becomes the ciphertext byte. `prev` starts at `(byte)(k[0] - keylen)`. `Encrypt1` and `Decrypt1` differ in exactly one instruction — which array feeds `prev`. Byte zero passes through untransformed",
            Tier::Measured,
        )
        .with(Evidence::probe("`filetopiaFX.zip` from filetopia.org (2025-03-29) carries `lib/FTCore.jar`; `javap -c org/filetopia/core/util/FastCrypt.class`, `Encrypt1` offsets 43-141 and `Decrypt1` offsets 43-138. Encrypt1 offset 116 loads `arg 4` (the output), Decrypt1 offset 116 loads `arg 0` (the input)"))
        .with(Evidence::probe("the client's own class **executed**, not merely read: `java Ks` (OpenJDK 21.0.13.1) printed the keystream at pw=a, ab, abc, freqhead, and two 20-byte ciphertexts for the same key. tests/fastcrypt.rs asserts all six strings verbatim"))
        .with(Evidence::probe("18 mutants, 18 caught, 0 survived — including `k*14`, the misreading this crate made first, which the measured vectors corrected"))

        .with(Evidence::probe("the pad's plaintext-independence is bounded, not asserted loosely: with a two-byte key, indices 1..=3 match a zero-run keystream and index 4 does not (`keylen + 2`). My first test claimed index 3 and failed `left: 254 right: 254`")),

        Claim::new(
            "filetopia.header",
            "every packet opens with four bytes `FastCrypt1([4, type, len_lo, len_hi], password, 4)` under the password `freqhead`. Types are 181 Text, 182 Request, 183 Group, 184 Buffer, 185 BufComp, 186 ReqSmall. `len` is little-endian and counts the body, not the header",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -c org/filetopia/core/network/Header.class`: `Header(int,int,String)` writes a literal 4 then `type`, `len & 0xff`, `len >>> 8 & 0xff` and calls `Encrypt1(.., 4)`; `decodeHeader(byte[],String)` sets `type = h[1] & 0xff` and `len = (h[2] & 0xff) | (h[3] & 0xff) << 8`. `Header(int,int)` passes the literal `freqhead`; `HEADER_LENGTH = 4`, `PROTOCOL_REVISION = 4` are `public static final`"))
        .with(Evidence::probe("the client executed: `java HdrVec` printed seven headers, e.g. `type=181 len=0 wire=049acb22` and `type=185 len=65535 wire=049634dd`, each decoded back to the same type and length inside Java"))
        .with(Evidence::probe("`tests/fixtures/filetopia_sweep.tsv`: 278 rows — all six types against thirteen boundary lengths, then 200 random `(type,len)` pairs under `Random(20261209L)` — produced by running `Sweep.java` against the client. tests/sweep.rs reproduces all 278 in both directions; committed so the claim is reproducible from this repository alone")),

        Claim::new(
            "filetopia.header_pad_is_constant",
            "under the default password the four-byte header's cipher is a **fixed XOR pad** `00 2f cb 22`, identical for every packet, because the key (8 bytes) is longer than the message (4) and the feedback never wraps. So Filetopia's header is effectively plaintext on the wire, and the revision byte is not even transformed",
            Tier::Measured,
        )
        .with(Evidence::probe("`keystream(\"freqhead\", 4)` from the executed client is `002fcb22`, and every one of the 278 sweep rows decodes as `04, type, len_lo, len_hi` XOR that pad"))
        .with(Evidence::probe("`tests/fastcrypt.rs::a_key_longer_than_the_message_never_wraps` asserts the pad, and `header.rs::the_first_byte_is_the_plaintext_revision_and_is_never_checked` asserts the clear revision byte"))
        .with(Evidence::probe("the feedback rule explains the bound rather than asserting it: `tests/fastcrypt.rs::the_pad_stops_being_plaintext_independent_at_keylen_plus_two`")),

        Claim::new(
            "filetopia.revision_is_written_and_never_checked",
            "`PROTOCOL_REVISION` is written as a literal 4 on every packet and never read back: `decodeHeader` assigns `type` from `h[1]` and `len` from `h[2..4]` and nothing from `h[0]`. A header whose byte 0 says 99 decodes normally",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -c`: `decodeHeader(byte[],String)` has no `baload` of index 0 — its only array reads are indices 1, 2 and 3 (bytecode offsets 22, 33, 40)"))
        .with(Evidence::probe("`tests/header.rs::the_first_byte_is_the_plaintext_revision_and_is_never_checked` mutates byte 0 to 99 and decodes successfully; `Header::checks_revision()` returns false so a caller cannot assume otherwise"))
        .with(Evidence::probe("the `Header` field `protocol` exists and `decodeHeader` never assigns it — asserted by `java HdrVec` printing `protocol=0` after decoding all seven vectors"))
        .with(Evidence::probe("UNVERIFIED: that the live service accepts a packet with a revision other than 4 — no Filetopia server was contacted; this is a property of the client's decoder only")),
    ];
    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }
}
