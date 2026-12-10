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

        Claim::new(
            "filetopia.base_table",
            "`Base` declares the whole protocol vocabulary as `public static final` integers: connection types 1,2,3,4,5,6,8,9,10,11,12,14,15,16 (no 7, no 13), server responses 100-109, 111, 150, 155, 159, 160, 168 and 569, failure codes 400/403/404/500, CoreVersion 0.7, BC_MAXREQSIZE 65536, BC_MAXBUFSIZE 131072, MAXQUEUEBLOCK 4096. The gaps are the client's, and are modelled as absent rather than filled",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -p -constants org/filetopia/core/network/Base.class` against `lib/FTCore.jar` — the values above are printed literally, including CoreVersion as the two-character-token string FX 0.7"))
        .with(Evidence::probe("tests/base.rs asserts every declared constant round-trips through its own discriminator (`as_u16` then `from_u16`), which is how two drifted values that a one-directional test would have missed were caught — SC_AUTH_FAILED and MAXQUEUEBLOCK"))
        .with(Evidence::probe("the gaps are asserted as gaps: `ConnectionType::from_u16(7)`, `(13)` and `ServerResponse::from_u16(110)` are `None`, so a later crate cannot silently adopt an invented number")),

        Claim::new(
            "filetopia.request_code_is_not_decimal",
            "`Base.codeRequest(n)` is not a name table — it is a divmod-100 two-character encoding of `48 + n/100` and `48 + n%100`. Because `n % 100` is never reduced to a digit, the second character spans 48..=147: colon, semicolon, letters, brace, and then the C1 control block 0x7f..=0x93. Only 100 of the 10000 values below 10000 encode as two digits, so the code is not ASCII for the other 9900",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -c`: `codeRequest` is `iconst_2 / newarray char`, then `bipush 48`, `iload_0`, `bipush 100`, `idiv`, `iadd` for slot 0 and the same with `irem` for slot 1 — no digit reduction anywhere; `decodeRequest` mirrors it with `charAt(0) - 48` times 100 plus `charAt(1) - 48`"))
        .with(Evidence::probe("the client executed: `java BaseVec` printed 27 vectors including codeRequest(99) as the two characters 0 and U+0093, and codeRequest(569) as 5u; the crate reproduces all 27 in tests/base.rs against fixture tests/fixtures/base_codes.tsv"))
        .with(Evidence::probe("all 10000 encodings are covered by one FNV-1a digest: `java BaseVec` printed `D 95690 d9a40ac7629dacdb` and tests/base.rs recomputes d9a40ac7629dacdb from the crate"))
        .with(Evidence::probe("the counts are asserted, not eyeballed: exactly 100 of 0..=9999 are two ASCII digits, and exactly 21 of 0..=99 land in 0x7f..=0x93"))
        .with(Evidence::probe("my first test failed twice here: it decoded the escaped fixture string (giving Ok(65525) for 99) and claimed 1000 two-digit values instead of 100")),

        Claim::new(
            "filetopia.request_code_decode",
            "`decodeRequest(s)` returns 0 for the empty string and throws StringIndexOutOfBoundsException for a one-character string. It round-trips with `codeRequest` for every `u16`",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -c` `decodeRequest`: `isEmpty` returns `iconst_0`; then `charAt(0)`, `bipush 48`, `isub`, `bipush 100`, `imul`, `charAt(1)`, `bipush 48`, `isub`, `iadd`"))
        .with(Evidence::probe("`java BaseVec` printed `EMPTY 0` and `SHORT java.lang.StringIndexOutOfBoundsException`"))
        .with(Evidence::probe("tests/base.rs: `decode_request` of the empty string is `Ok(0)`, of a one-character string is `Err(ShortCode { len: 1 })`, and the round trip is asserted over all 65536 values")),

        Claim::new(
            "filetopia.framing",
            "a packet is the four-byte header followed by exactly `len` body bytes — the length never counts the header. A buffer holding the header but not the whole body consumes nothing (`mark()` before the header, `reset()` when the body is short), so a segmented socket read can be retried. Every type except 186 ReqSmall arrives zlib-compressed",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -c P2PPacketReader.nextPacket`: `remaining() < 4` returns null at offsets 0-9; `ByteBuffer.mark()` at 10; `Header.decodeHeader` at 20; `remaining() < len` jumps to 138 and `ByteBuffer.reset()` is the last instruction; `new byte[len]` and `buf.get(body)` at 37-45; the type test `sipush 186` at 123-126 guards the `Zlib.decompress` return at 134-137"))
        .with(Evidence::probe("the client executed: `java -cp .:Naga.jar org.filetopia.core.network.FrameVec` drove the real P2PPacketReader with a null cipher. HAVE 0 through HAVE 8 each printed `null` with `pos=0`; HAVE 9 consumed the frame (`pos=9`) and only then threw NullPointerException. Which instruction throws is not settled — with neither a cipher nor a session key set, both `sKey.isEmpty()` (offset 65) and `cipher.update` (offset 82) would raise it — so the claim is only that the throw comes **after** `buf.get(body)` at offset 45, i.e. that framing completed"))
        .with(Evidence::probe("FrameVec TWO fed an 18-byte two-packet stream and printed `pos_after_first=9 remaining=9`: the reader stops at the first boundary and the length counts the body only"))
        .with(Evidence::probe("8 mutants, 8 caught, 0 survived — including `remaining() <= len` (a body one byte short accepted) and `total = header.len` (the length read as the whole packet)"))
        .with(Evidence::probe("UNVERIFIED: no Filetopia peer was contacted, so the rule is proved against the client's decoder only, and the body is neither decrypted nor inflated here, so body_is_compressed is a rule without its codec")),

        Claim::new(
            "filetopia.body_cipher",
            "a packet body is enciphered by `FastCrypt.Decrypt`, which is **not** `Decrypt1`: the loop starts at index 0 and there is no `out[0] = in[0]` passthrough, so byte 0 is transformed. Everything else is the same recurrence, which makes a body the header cipher shifted one byte with the passthrough removed",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -c FastCrypt.Decrypt`: `iconst_0 / istore 7` at offsets 53-54 against `Decrypt1`'s `iconst_1 / istore 7`, and the method returns at 131-133 with no `aload 4 / iconst_0 / aload_0 / iconst_0 / baload / bastore` sequence — the passthrough instructions are simply absent"))
        .with(Evidence::probe("the client executed: `java BodyVec` printed 28 vectors (three keys x nine lengths plus a zero input), which tests/body.rs reproduces verbatim from `tests/fixtures/body_vectors.tsv`"))
        .with(Evidence::probe("the two ciphers are pinned against each other in one assertion: `decrypt1` of sixteen zeros is `002fcb22be4922ee15be50bba7b6bb17` and `decrypt_body` of the same input is `2fcb22be4922ee15be50bba7b6bb1712` — same pad, shifted one byte, byte 0 transformed"))
        .with(Evidence::probe("my first version of that assertion compared against `002fcb22be4922ee15be95d6ed8c705d` and failed, because that is the `Encrypt1` **keystream**; `Decrypt1` differs from index 9 on since the two feed back different arrays"))
        .with(Evidence::probe("6 mutants, 6 caught, 0 survived — including the one this whole layout split exists for: making the body loop start at 1, and giving the body the header's passthrough"))
        .with(Evidence::probe("UNVERIFIED: no Filetopia peer was contacted. `Encrypt` is implemented as the byte-slice mirror of `Decrypt` and proved by round trip, not against the client's `ByteBuffer` overload")),

        Claim::new(
            "filetopia.zlib_is_zlib_but_the_client_compressor_is_lossy",
            "a body is a **zlib-wrapped** RFC 1950 stream (the client uses no-argument `Deflater`/`Inflater`), and `org.filetopia.core.util.Zlib` is lossy in both directions because it sizes the output buffer from the length handed in: `compress` allocates `new byte[in.length]`, so a stream longer than its plaintext is truncated (even a 64-byte stored block loses its adler trailer and will not inflate), and `decompress` allocates `CalcSize(compressed)`, so a plaintext that expands past it is cut — measured, 1000 'a' compresses to 17 bytes and the client's own decompressor returns **512**. This crate ships a correct codec instead, and proves the direction that matters: the client accepts streams this crate produces",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -c Zlib.class`: `new Deflater` / `new Inflater` with invokespecial on the no-argument constructors, so the zlib wrapper and not raw deflate; the crate asserts the CMF byte is 0x78"))
        .with(Evidence::probe("`java ZlibScan` over every input length 0..=2000 printed `first_ok_n=0 fails_total=275 of 2001` and output lengths equal to the input length for n=1..256 — the buffer is the input length"))
        .with(Evidence::probe("`java ZlibOne` printed `A1000 17 789c4b4c1c05a360140c770000f9d87af8` then `A1000_BACK 512`: the client cannot read back its own 1000-byte payload"))
        .with(Evidence::probe("`flate2` refuses the client's 64-byte stream with `incomplete deflate stream`, which is the truncation showing up as a format error rather than a short result"))
        .with(Evidence::probe("the other direction, measured: `examples/print_zlib.rs` emits four streams and `java ZlibCheck` (the client's own `Zlib.decompress`) read ramp64 64/64, ramp256 256/256 and empty 0/0 **in full**, truncating only a1000 to 512 — recorded per row in tests/fixtures/zlib_ours.tsv, whose FULL count tests/zlib.rs asserts"))
        .with(Evidence::probe("my first version of this test asserted the client's streams inflate cleanly; it failed, and the failure is the finding: every stream that client emits is cut short")),
        Claim::new(
            "filetopia.read_pipeline_composes",
            "the three layers compose in the client's order: frame four plus `len`, decrypt the body, then inflate unless the type is ReqSmall. `read` returns the plaintext body and the bytes consumed, and `Ok(None)` without consuming when the buffer is short at any layer",
            Tier::Derived,
        )
        .with(Evidence::probe("`javap -c P2PPacketReader.nextPacket` gives the order directly: `Header.decodeHeader` at 20, `buf.get(body)` at 45, the sKey/cipher branch at 61-99, the `sipush 186` test at 123 and `Zlib.decompress` at 134"))
        .with(Evidence::probe("tests/read.rs pins the order by breaking it: a Text body that is not a zlib stream must fail as `ReadError::Compressed`, and `the_body_cipher_is_applied_before_the_inflate_and_not_after` asserts the wire bytes after the header are not the deflate stream"))
        .with(Evidence::probe("5 tests over the composition, 48 in the crate, clippy 0"))
        .with(Evidence::probe("UNVERIFIED as a whole path for THESE free functions: `frame::read` composes the legacy FastCrypt cipher, not the RC4 the client runs, so this function's own chain has never been exercised end to end. The crate's live path is `Session::read`/`Session::write`, wired to the stateful RC4, and `filetopia.the_clients_own_reader_reads_frames_this_crate_writes` proves that one against the client's own `P2PPacketReader`")),

        Claim::new(
            "filetopia.body_cipher_is_rc4",
            "the body cipher a live connection runs is RC4 from `Cipher.getInstance(\"RC4\")` with a `SecretKeySpec`, initialised once and never re-initialised per packet, so the keystream continues across packets. This crate implements RC4 with carried state and refuses keys under five bytes, the JDK provider's own floor",
            Tier::Measured,
        )
        .with(Evidence::probe("`P2PListener$Peer.class` carries the string literals `RC4` and `javax/crypto/spec/SecretKeySpec`; `P2PPacketReader.nextPacket` calls `Cipher.update` at offset 82 and contains no `Cipher.init`, and both reader and writer call `cipher.getOutputSize` before the `sKey.isEmpty()` branch, which is why the FastCrypt path is unreachable"))
        .with(Evidence::probe("statefulness measured, not assumed: `java Rc4Vec` printed `stream1=d06fdb58fa stream2=73aed194ee` from one cipher and `fresh1=d06fdb58fa fresh2=cf65c558f1` from two, so the second packet's ciphertext depends on the first"))
        .with(Evidence::probe("three 32-byte vectors under keys p2pwire-test, 0123456789abcdef and freqhead from `java Rc4Vec2` reproduced exactly by tests/rc4.rs from tests/fixtures/rc4_vectors.tsv"))
        .with(Evidence::probe("`java Rc4Vec` threw `InvalidKeyException: Key length must be between 40 and 1024 bit` for the three-byte key `Key`, which is why `Rc4::new` refuses under five bytes"))
        .with(Evidence::probe("5 mutants, 5 caught, 0 survived — including `each call restarts the stream`, the error this type exists to prevent"))
        .with(Evidence::probe("UNVERIFIED: the key a live listener feeds to `SecretKeySpec`. `P2PListener$Peer` derives it from a received value and nothing here shows how, so this proves the cipher and the wiring, not that a real peer would accept the crate. RC4 **is** the wiring: `Session::tx`/`rx` apply it across packets, while `frame::read`/`frame::frame` remain the legacy FastCrypt composition that `filetopia.read_pipeline_composes` describes")),
        Claim::new(
            "filetopia.the_clients_own_reader_reads_frames_this_crate_writes",
            "interoperability, measured: the client's own `P2PPacketReader.nextPacket`, given an RC4 `Cipher` built from the same key and its `sKey` set to the empty string so it takes the `cipher.update` branch, read two consecutive packets produced by this crate's `Session` and returned both plaintexts — which also proves the two implementations agree that the keystream carries across packets",
            Tier::Measured,
        )
        .with(Evidence::probe("`examples/print_session.rs` emitted two `ReqSmall` packets under key 0123456789abcdef; `java ReadSession` printed `R one wire=26 got=hello from the session` and `R two wire=30 got=second packet, same stream`"))
        .with(Evidence::probe("the two packets cannot be read out of order or independently: `ReadSession` feeds them to one reader in sequence, and this crate's own `the_second_packet_does_not_restart_the_keystream` shows the same plaintext yields different bytes as the second packet"))
        .with(Evidence::probe("`java ReadSession` printed `sKey set to empty`, which is what routes the client past the unreachable `FastCrypt` branch into `cipher.update`"))
        .with(Evidence::probe("55 tests, clippy 0, and 5/5 mutants on `session.rs` including `new_with swaps the directions`, which survived until a test pinned the argument order against a separately constructed stream"))
        .with(Evidence::probe("UNVERIFIED: the key. This test supplies its own; the client derives one from a value `P2PListener$Peer` receives, and nothing here shows how — so this proves the format and the cipher, not that a real peer would accept the crate"))
        .with(Evidence::probe("UNVERIFIED: compressed bodies in a live session. The end-to-end used `ReqSmall` to keep the client's lossy `Zlib` out of the path; a deflated packet was never handed to it")),
        Claim::new(
            "filetopia.the_key_is_the_first_eight_characters_of_an_address",
            "a connection's two RC4 keys are the first eight characters of the two address strings: `P2PListener$Peer.<init>` builds `ownIP + \"..ft..\"` and `peerIP + \"..ft..\"`, cuts each with `substring(0, 8)`, and gives the first to `Cipher.init(ENCRYPT_MODE)` and the second to `DECRYPT_MODE`. The suffix never survives the cut, so it contributes nothing. Two consequences follow directly: for any peer addressed `192.168.*` both directions key on the same eight bytes `192.168.`, and an address shorter than eight characters cannot key a connection at all because `substring(0, 8)` throws",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -p -c 'P2PListener$Peer.class'`: `ldc #30 // String ..ft..` twice, `bipush 8` then `String.substring:(II)`, then two `SecretKeySpec` constructions with `ldc #42 // String RC4` and two `Cipher.getInstance(\"RC4\")`/`Cipher.init` pairs at offsets 279-306"))
        .with(Evidence::probe("`java ReadDerived` cut the same strings itself — `own=10.0.0.9 send=10.0.0.9 recv=10.0.0.5` — and its `P2PPacketReader` returned `R derived got=keyed by the addresses` for a packet `Session::for_peer(\"10.0.0.5\", \"10.0.0.9\")` wrote, so the derivation is confirmed by the client accepting a frame keyed from it"))
        .with(Evidence::probe("6 tests over the derivation including the degenerate 192.168. case and the short-address refusal; 4/4 mutants caught — seven characters, nine characters, swapped directions, and accepting a short address"))
        .with(Evidence::probe("the **connecting** side derives it the same way: `P2PConnection.setDefaultCiphers` logs OwnIP = %s then Destination host = %s while reading `aload_2` first, builds arg2 + ..ft.. into the key handed to `Cipher.init(ENCRYPT_MODE)` at offset 130 and arg1 + ..ft.. into the one for `DECRYPT_MODE` at 144, so both ends encrypt with their own address and decrypt with the peer address, agreeing without negotiating anything"))
        .with(Evidence::probe("UNVERIFIED: what `Status.FOwnIP` holds for a host behind NAT, and whether a multi-byte hostname (which `cut` counts in chars) can occur — neither was observed")),
        Claim::new(
            "filetopia.interop_is_both_ways",
            "the crate reads the client's own writer output as well as the client reading the crate's: two consecutive packets from the real `P2PPacketWriter`, its RC4 stream keyed on the writing end's address, decode to their plaintexts through `Session::for_peer` on the other side — the reverse of `filetopia.the_clients_own_reader_reads_frames_this_crate_writes`",
            Tier::Measured,
        )
        .with(Evidence::probe("`java WriteForCrate` printed `enc=10.0.0.9 dec=10.0.0.5` and wrote two `ReqSmall` packets, committed verbatim in tests/fixtures/client_written.tsv"))
        .with(Evidence::probe("`the_crate_reads_what_the_real_writer_wrote` decodes them to `written by the client` and `and a second packet` through `Session::for_peer` on 10.0.0.5, one session, in order — so the stream carries across the client's packets exactly as this crate assumes"))
        .with(Evidence::probe("`the_two_ends_agree_because_each_writes_with_its_own_address` asserts a session's send key equals its peer's receive key in both directions, which is what makes the derivation work without any exchange"))
        .with(Evidence::probe("UNVERIFIED: still `ReqSmall`, so the client's lossy `Zlib` is out of the path; and no live socket was opened — two implementations agree on bytes, no peer accepted a connection")),
        Claim::new(
            "filetopia.the_writer_never_compresses",
            "`P2PPacketWriter.write` hardcodes compression **off**: it stores `Boolean.valueOf(true)` into a local at offset 22, branches on that local to pass the buffer through unchanged, and stamps the header with `sipush 186` — so `setCompression` writes a field that `write` never reads, the `Zlib.compress` call at offset 57 is unreachable, and the `sipush 182` branch is dead. Every packet the client sends is type 186, uncompressed. Compression exists only on its **receiving** side",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -p -c P2PPacketWriter.class`: `iconst_1` / `Boolean.valueOf` / `astore 5` at 22-26, `aload 5` / `booleanValue` / `ifeq 47` at 28-33, `Zlib.compress` at 57 inside the not-taken branch, and `aload 5` / `booleanValue` / `ifeq 118` / `sipush 186` / `sipush 182` at 104-121"))
        .with(Evidence::probe("measured both ways: `java WriteCompressed` with `setCompression(TRUE)` and a 1000-byte `a` body produced `wire=1004 type=186` with the body unchanged, and the earlier `setCompression(FALSE)` run also produced 186 — the flag makes no difference"))
        .with(Evidence::probe("consequence for this crate: the reverse compressed direction cannot be measured against the client's writer, because it cannot produce one. That is a property of the client, recorded, not a gap in the crate")),

        Claim::new(
            "filetopia.the_client_inflates_a_deflated_packet_this_crate_writes",
            "the client's reader inflates a deflated body this crate wrote: a `Group` packet of 26 bytes on the wire decoded to its full 120-byte plaintext through `P2PPacketReader`, so this crate's `deflate` is readable by the client's `Zlib.decompress` within its `CalcSize` window, which is the last direction of interop that had been untested",
            Tier::Measured,
        )
        .with(Evidence::probe("`examples/print_compressed.rs` wrote the packet; `java ReadCompressed` printed `R group type=183 on_wire=26 got=120 first=nnnnnnnn`, committed as tests/fixtures/compressed_group.tsv"))
        .with(Evidence::probe("`the_client_inflated_a_deflated_packet_this_crate_wrote` reproduces the 120 bytes from the committed fixture without Java, so the claim is checkable from the repo alone"))
        .with(Evidence::probe("UNVERIFIED: the body was 120 bytes, far inside the client's `CalcSize` window; a larger plaintext would still be cut by its buffer, so this proves the format and not a size")),
        Claim::new(
            "filetopia.the_connect_greeting_is_a_bare_nickname",
            "a Filetopia connection opens with the connecting end's **nickname as raw UTF-8** — no Header, no length, no cipher: `P2PConnection.connectionOpened` writes `(getNick() + ConnSufix).getBytes(UTF-8)` straight to the socket, and `ConnSufix` is assigned the empty string in the constructor. The listener recognises it by state alone: `P2PListener$Peer.packetReceived` checks `peerID == null` and, when it is, does `new String(data, UTF-8).trim()` into `setPeerId` and returns without touching the packet layer. So the first bytes on the wire are a string that is not a packet, and only subsequent chunks are framed",
            Tier::Measured,
        )
        .with(Evidence::probe("`javap -p -c P2PConnection.connectionOpened`: `getNick` then `getfield ConnSufix` then `StringBuilder.append` then `String.getBytes(UTF-8)` then `NIOSocket.write([B)Z` at offsets 12-73, before any `Header` is built"))
        .with(Evidence::probe("`javap -p -c P2PConnection.<init>(String)`: `ldc // String` with an empty constant at offset 39-41 assigns `ConnSufix = \"\"`"))
        .with(Evidence::probe("`javap -p -c 'P2PListener$Peer.packetReceived'`: `getfield peerID` / `ifnonnull 30` at 0-4, then `new String(data, UTF-8)` / `String.trim` / `setPeerId` and a bare `return` at 29 — the packet path below offset 30 is never reached for the first chunk"))
        .with(Evidence::probe("the encoding is checked against the client's own: `java NickVec` printed `ünicode c3bc6e69636f6465`, `日本語 e697a5e69cace8aa9e`, `a-nickname-16chr 612d6e69636b6e616d652d3136636872`, all reproduced by `greeting` from tests/fixtures/nick_bytes.tsv"))
        .with(Evidence::probe("7 tests, 3/3 mutants caught — no trim, empty accepted, lossy UTF-8 accepted"))
        .with(Evidence::probe("UNVERIFIED: no socket was opened. This is read from bytecode plus an encoding comparison, so it says what the client would send first, not that it accepted a greeting from this crate")),
        Claim::new(
            "filetopia.the_greeting_is_one_sided_and_unverified",
            "the listener never answers: `P2PListener$Peer.setPeerId` stores the claimed name, takes the address and port from the socket, attaches the peer and marks the connection connected, then returns — it writes nothing, builds no `Header`, and never calls `connectionOpened`. So a Filetopia conversation opens with one string travelling one way. The name is also unverified: `Contacts.isIgnored` is consulted on the `peerID` **field** before assignment, so it sees `null`, and a peer can present any nickname it likes, including one it is blocked under",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/fixtures/peer_setpeerid.txt is the verbatim `javap -p -c` disassembly of the method, committed because the claim is about an **absence** and an absence is only checkable against the artefact"))
        .with(Evidence::probe("`the_listener_never_writes_anything_in_setpeerid` asserts the body contains no `NIOSocket.write`, `Socket.write`, `getBytes`, `Cipher`, `Header`, `P2PPacketWriter` or `connectionOpened`, and `it_records_the_name_...` asserts the last instruction is `183: return` after `setPeer` and `ConnectionManager.setConnected`"))
        .with(Evidence::probe("`the_identity_is_whatever_the_peer_claimed` asserts `isIgnored` appears at offset 29 and `putfield peerID` at 47, i.e. the check runs before the name is stored"))
        .with(Evidence::probe("the gate is proved able to fail: injecting a `NIOSocket.write` line into the fixture, and removing the `isIgnored` call, were both caught (2/2) — so the assertions read the artefact and are not tautologies"))
        .with(Evidence::probe("UNVERIFIED: no socket opened, so this is what the code does, not a live session confirming nothing arrives back")),
        Claim::new(
            "filetopia.the_string_channel_is_a_three_byte_prefix",
            "after the greeting a connection carries two kinds of chunk, distinguished by a three-byte prefix rather than a type field: `ConnectionManager.isStringData(byte[])` copies `data[0..3]`, decodes it as UTF-8 and returns whether it equals `STR`. Anything else goes to the framed reader. Two properties follow from the bytecode: `System.arraycopy` with length 3 **throws** for a chunk shorter than three bytes, so short data is an error in the client rather than a `false`; and because the test looks at three bytes on the same stream, a framed packet whose first three bytes were `53 54 52` would be swallowed as a message — Filetopia's own header starts with the revision `04`, so the two do not collide in practice",
            Tier::Measured,
        )
        .with(Evidence::probe("tests/fixtures-cited bytecode: `javap -p -c ConnectionManager.isStringData` shows `iconst_3` / `newarray byte` / `System.arraycopy(...,0,3)` at 0-9, `new String(b, \"UTF-8\")` at 12-22 and `String.equals(\"STR\")` at 26-32"))
        .with(Evidence::probe("6 tests in tests/strmsg.rs: the tag bytes, an offset-zero-only match (so `TESThello` and `  STRhello` are not messages), the short-chunk error, a round trip including unicode, and a real packet from this crate's own writer that is correctly not a message"))
        .with(Evidence::probe("4/4 mutants caught through scripts/mutate.py: the tag matched at any offset, a short chunk not being an error, `build` omitting the tag, and `parse` not skipping it"))
        .with(Evidence::probe("UNVERIFIED: what the listener does with the text — `packetReceived` decodes the whole chunk (tag included) and trims it before handing it on, but the consumer was not read, so the message vocabulary is unknown")),
    ];
    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }
}
