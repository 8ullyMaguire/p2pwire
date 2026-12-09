# Protocol roadmap

> **Rewritten 2026-12-08 twice, both times because a measurement beat an opinion.**
> First pass ordered crates by how interesting each protocol is. Second pass read
> the registry and dropped anything already covered. Third pass is the owner's
> scope decision: **every protocol in the census gets a crate**, including the ones
> with existing Rust implementations — a second implementation is how a wire format
> gets tested against something other than itself. `docs/PROTOCOLS.md` is the
> census; this file is the scope of each crate.

---

## Ledger — the only state list

The loops reads this table. Prose sections below carry the reasoning; this table
carries the state. A crate that shipped moves to `### Done` with its commit and one
line of gate output.

### Open

| # | step | gate |
| --- | --- | --- |
| 2 | one crate per remaining census protocol — **Winny** response body (transport `eef45b2`, query body `d3025e8`/`419f438`, filename field `85d0e85`, mask `989b2b8`, hash text `eec1f4d`, bucket `0cbe528`, cache block `5638e9d`, tag 11 `d803091`, rendezvous `b49a262`, hash verdict `26159bb`, broadcast `2af278e`, text `2898e6c`, handshake `7efd6c7`, self-introduction `e4cfe06`, referral `9cb8697`, bbs port `c1232bc`, control `e85abe0`, upload block `f868c96`, indirect request `326eeff`), **Share (P2P)**, **WinMX PNP**, **Filetopia**, **Perfect Dark**. The Winny **body** work is complete: all twenty dispatcher tags have a module, so what remains for Winny is a live oracle, not a body. APPN struck: `docs/PROTOCOLS.md` excludes it as SNA peer networking. DarkMX struck: not in the census. **Share is staged, not blocked**: the handshake bytes are pinned from eEye's "Inside Share" deck and recorded in `docs/PROTOCOLS.md`, but its RC6 variant's block size is 4 bytes (not standard RC6's 16), and the round count and schedule constants are absent from every accessible source — building on a guess would not interoperate. **Filetopia is unblocked, not done**: `filetopiaFX.zip` from filetopia.org (2025-03-29) carries `lib/FTCore.jar`, whose `org/filetopia/core/network/` holds `Header.class`, `P2PConnection.class` and `ConnectionManager.class` — the **real client**, a stronger artefact than Winny's reimplementation. Found and not yet gated, so **not** claimed: `P2PPacketReader.nextPacket` reads the 4-byte header then exactly `len` body bytes; a buffer that cannot hold the whole body is `mark()`ed and `reset()` so a partial read **returns null without consuming**; the body is decrypted (a `javax.crypto.Cipher`, or `FastCrypt.Decrypt` under a session key) and then **zlib-inflated for every type except 186 (ReqSmall)**, which is the one uncompressed channel. Header and `Base` are gated (`df5edd3`, `750485b`); the framing layer is the next step. **WinMX's protocol has never been published**, in the community's own words (`winmxworld.com` "the primary networking protocol has never been published"), so it needs a capture, not a search. **Perfect Dark has no artefact, and the search is now recorded as a negative**: the `perfect-dark` repositories are decompilations of the N64 game, a name collision, and the 2026-12-09 acquisition pass (wayback CDX on perfectdark.biz → 3 URLs, none a client; archiveapp; atwiki pages/28; benri-tool install page naming `perfect_dark_1.23.zip` with hashes but no link; direct path guesses; CDX on the filename) found no host serving it. See the PROTOCOLS row for the exact trail so it is not walked twice | each crate carries its own `tests/claims.rs` and a suite that runs its claims rule |
| 3 | body-parsing for the crates that frame only — **partly done**: gnutella QueryHit/Push/Bye (`f0cb678`), G2 LNI/PUSH (`7533e5a`), and G2 **Q2 + QH2** (`d05b4b1`), **KHL** (`8267b4c`), **HAW** (`d2fd8de`), **CRAWL** (`f8898dd`) and **PI/PO** (`78dac69`) are implemented and mutated; **DISC** closed at `6a95816`: the request is a bare five-byte `DIS` and the answer is a KHL with `/YOURIP`; the four `DISCA`/`DISCH`/`DISCL`/`DISCR` constants are declared in `G2Packet.h` and constructed nowhere in the trunk, so they are recorded as absent rather than guessed. **gnutella's handshake** closes at `ee9e545` (start line, RFC 822 header block, the 0.4 fallback, comma-joined duplicates, case-insensitive lookup). Still open: **QHT**, whose handler `OnCommonQueryHash` is called at `G2Neighbour.cpp:411` but defined in no file the public trunk carries — unimplementable from this artefact without guessing its body. **Framing correction (`78dac69`)**: `WritePacket` never omits the length field, so every packet the crate emitted with an empty body was one byte short; four of its own tests had asserted that defect | a live exchange or captured message set for the descriptors each crate's `tests/claims.rs` still lists as Unverified |


### Done

| # | step | commit | gate output |
| --- | --- | --- | --- |
| 1 | `p2pwire-bittorrent` — canonical bencode codec | `5a1ffc6` | `test result: ok. 24 passed` (rules) + `8 passed` (oracle vs librqbit) + `1 passed` (claims); clippy 0 warnings; 9/9 mutants caught |
| 2 | `p2pwire-bittorrent` — peer wire handshake + message framing | `70e26d2` | `test result: ok. 19 passed` (wire); crate total `73 passed, 0 failed`; clippy 0 warnings; 8/8 mutants caught (incl. keep-alive type byte, length excluding type byte, reserved-bit offsets) |
| 3 | `p2pwire-bittorrent` — BEP 10 extension protocol + BEP 9 `ut_metadata` | `e028a38` | crate total `95 passed, 0 failed`; clippy 0 warnings; 13/14 mutants caught — the two round-1 survivors were fixed by replacing `Option` with a typed `AssembleError` |
| 4 | `p2pwire-dc` — NMDC codec + `$Lock`/`$Key` handshake | `0a8169b` | `cargo test -p p2pwire-dc` -> `22 passed, 0 failed`; `$Lock` keys match ncdc's `nmdc_lock2key` on 8 pinned locks; clippy 0 warnings; 10/10 mutants caught |
| 5 | `p2pwire-dc` — ADC line protocol | `2f1876f` | `cargo test -p p2pwire-dc` -> `51 passed, 0 failed`; all 8 routing kinds round-trip; clippy 0 warnings; 10/10 mutants caught |
| 6 | `p2pwire-soulseek` — framings, login, peer negotiation, zlib search responses | `2ab3346` | `cargo test -p p2pwire-soulseek` -> `45 passed, 0 failed`; the spec's login byte stream reproduces exactly; 6 CPython zlib streams decode incl. 2 dynamic-Huffman; clippy 0 warnings; 11/11 mutants caught |
| 7 | `p2pwire-gnutella` — 23-byte descriptor header, Ping/Pong/Query, GGEP block | `f1fab5c` | `cargo test -p p2pwire-gnutella` -> `31 passed, 0 failed`; clippy 0 warnings; 12/12 mutants caught |
| 8 | `p2pwire-gnutella2` — control-byte framing, nested packets, three-block hub handshake | `a375922` | `cargo test -p p2pwire-gnutella2` -> `39 passed, 0 failed`; clippy 0 warnings; 14/14 mutants caught; Shareaza's `0x48 0x10 'T' 'O'` vector parses |
| 9 | `p2pwire-tox` — NaCl `crypto_box` from its primitives, DHT packet framing, packed nodes, LAN discovery | `d8f3e54` | `cargo test -p p2pwire-tox` -> `30 passed, 0 failed`; clippy 0 warnings; 19/20 mutants caught (survivor provably equivalent: `& 0x7f` on a 2-or-10 family); seal reproduces libsodium 1.0.22 `0eb45bb6…581b` byte for byte |
| 10 | `p2pwire-hypercore` — `compact-encoding` varints and the 12 replication wire messages | `d3e7931` | `cargo test -p p2pwire-hypercore` -> `35 passed, 0 failed`; clippy 0 warnings; 20/20 mutants caught; every vector is `hypercore@11`'s own encoder output, and the oracle caught a real bug (bitfield count is words, not bytes) |
| 11 | `p2pwire-blocks` — chunk arithmetic extracted from eD2K **and** BitTorrent, with both wired through it | `5cecd07` | `cargo test -p p2pwire-blocks` -> `21 passed, 0 failed`; ed2k `37 passed` and bittorrent `95 passed` **unchanged after the move**; clippy 0 on all three; 7/8 mutants caught, survivor (`size == 0` branch) provably equivalent because `u64::div_ceil(0, n) == 0` |
| 12 | `p2pwire-bittorrent` — the real-`.torrent` witness: a torrent this project did not write, hashed and compared to the value an independent tracker publishes | `c7f0d66` | `cargo test -p p2pwire-bittorrent --test real_torrent_witness -- --ignored` -> `3 passed, 0 failed`; our `ca3dfd05c8d0012216581ded3a9c916c8a47c94e` equals LinuxTracker's printed `Info hash` for the real 3,188,850,688-byte CachyOS torrent; default run shows `3 ignored` (not a silent pass); witness proven able to fail by flipping one hex digit; crate total 95 passed |
| 13 | `p2pwire-gnutella` — QueryHit, Push and Bye bodies from the draft's byte-offset tables | `f0cb678` | `cargo test -p p2pwire-gnutella` -> `48 passed, 0 failed` (was 31); clippy 0; 13/13 mutants caught; two of those mutants exposed defective tests of mine (a vacuous short-payload test and a missing `None` vs `Some(empty)` control), both fixed |
| 20 | `p2pwire-nntp` — RFC 3977 framing, responses, multi-line blocks | `929be29` | `cargo test -p p2pwire-nntp` -> `25 passed, 0 failed`; clippy 0; 17/17 mutants (16 caught + 1 provably equivalent: the terminator strip at `len-2` keeps the dot that `unstuff` drops as line-initial). Two failures found real design errors: inferring single-line-vs-multi-line from lookahead returned `None` for a LISTGROUP block whose first line was a bare article number, and the pipelining extent was unreportable. Both fixed by an explicit `Shape` parameter and `Response::consumed` |
| 21 | `p2pwire-i2p` — I2NP header in its three formats, type table, SHA-256 checksum, TunnelData/TunnelGateway | `dafcd43` | `cargo test -p p2pwire-i2p` -> `19 passed, 0 failed`; clippy 0; 17/17 mutants caught. Two real gaps found: the format-mismatch refusal was never exercised, and a TunnelGateway shorter than its declared length slipped through a `<` comparison. The three formats disagree on the expiration UNIT (8-byte milliseconds vs 4-byte seconds), which is refused in both directions rather than silently converted |
| 22 | `p2pwire-gnunet` — ECRS CHK encoding: tree arithmetic, content hash keys, GNUnet's own key derivation, AEAD block encryption | `462a606` | `cargo test -p p2pwire-gnunet` -> `15 passed, 0 failed`; clippy 0; 18/18 mutants (17 caught + 1 provably equivalent). Vectors pinned from `chk_oracle.c`, a transcription of GNUnet's own `fs_tree.c`/`crypto_hkdf.c`/`crypto_symmetric.c` compiled against libsodium - it caught two real errors: I packed 64-byte child queries where GNUnet packs whole 128-byte `ContentHashKey` structs, and I had asserted 8 MiB was depth 1 when the loop makes it 2. Also: the derivation is not RFC 5869 (HMAC-SHA512 extract, HMAC-SHA256 expand) |
| 23 | `p2pwire-retroshare` — `RsItem` 8-byte framing, the packed type word, primitive encodings, progressive serialiser matching | `24f9753` | `cargo test -p p2pwire-retroshare` -> `14 passed, 0 failed`; clippy 0; 16/16 mutants caught after one gap closed (a string whose 16-bit length prefix overruns the buffer). The size field counts the 8-byte header, which `setRsItemHeader(data, tlvsize, id, tlvsize)` states outright and `deserialise`'s bounds check depends on |
| 24 | `p2pwire-ares` — 3-byte `<len u16 LE><cmd u8>` framing, the two disagreeing length conventions, the command vocabulary | `2209858` | `cargo test -p p2pwire-ares` -> `11 passed, 0 failed`; clippy 0; 15/15 mutants. `send_back` declares the payload length when `encrypted_out` is set but `payload+2` otherwise, because two check bytes sit between the command and the ciphertext - so the mode is a parameter, and a 13-byte encrypted payload is indistinguishable from a 15-byte plaintext one by length alone |
| 25 | `p2pwire-ipv8` — Tribler’s overlay framing: the 22-byte community prefix, message id at 22, body at 23, the varlenH auth block and uint64 dist stamp, the tail signature | `34df809` | `cargo test -p p2pwire-ipv8` -> `11 passed, 0 failed`; clippy 0; 14/14 mutants. Every integer is big-endian (`serialization.py` builds every packer from a `>` format string), and the prefix is compared rather than parsed, so a packet for another community is foreign rather than malformed |
| 26 | `p2pwire-webtorrent` — the WebSocket tracker protocol: JSON announce/scrape, the WebRTC offer/answer relay, 20-character binary ids | `a9fa71d` | `cargo test -p p2pwire-webtorrent` -> `11 passed, 0 failed`; clippy 0; 15/15 mutants. `info_hash` is 20 **characters** of raw bytes, not hex - the server checks `params.info_hash.length !== 20` on a JS string - so the crate counts characters, and the first implementation that counted UTF-8 bytes failed at `left: 40 right: 20` |
| 27 | `p2pwire-openft` — the 4-byte `<len u16 BE><cmd u16 BE>` header, bit-15 stream flag, the 36-command vocabulary. Source recovered from Debian (`gift-openft` 0.2.1.6): the original `openft.sourceforge.net/spec.html` has **no** Wayback snapshot and `github.com/giFT/openft` 404s | `a293c3d` | `cargo test -p p2pwire-openft` -> `9 passed, 0 failed`; clippy 0; 18/18 mutants. `len` excludes the header, `FT_PACKET_MAX` is **65279** not 65535, and bit 15 is a stream flag so the command is the low 15 bits |
| 28 | `p2pwire-fasttrack` — the K/P/R markers, the `in_xinu mod 3` four-byte header permutation, the flag-selected body prefixes. **Unblocks a protocol previously parked**: MLDonkey (`src/networks/fasttrack/`, 4,486 lines) is a readable implementation; the earlier “no reachable source” note was a search failure | `62fd4df` | `cargo test -p p2pwire-fasttrack` -> `12 passed, 0 failed`; clippy 0; 17/17 mutants. The four header bytes are permuted 3 ways by a counter seeded at `0x51` and advanced by `in_xinu ^= !(size + msg_type)` — a fixed-order reader works for a few packets then misreads everything |
| 29 | `p2pwire-overnet` — the `0xE3` UDP envelope, the opcode space, 23-byte peer records and the fixed-layout bodies. Overnet has no spec; MLDonkey's `donkeyProtoOvernet.ml` is the artefact (`udp_send` writes `buf_int8 227`, the receiver refuses `len < 2 \|\| pbuf.[0] <> 227` and dispatches on `pbuf.[1]`) | `be09815` | `cargo test -p p2pwire-overnet` -> `21 passed, 0 failed` (wire) + `1 passed` (claims); clippy 0; 14/14 mutants caught. The peer count is a **u16 LE for opcode 11 and a single byte for opcode 15**; a peer is 23 bytes but `get_peer` reads 22 and hardcodes `kind = 3`, so this crate preserves the received byte; 18 datagrams are byte-identical to a second Python transcription of the same source. **No live Overnet peer exists** — every layout is DERIVED, wire truth is UNVERIFIED, and opcodes 17/19 (emule tag lists) are preserved as `TagBodiesUnsupported` rather than parsed |
| 30 | `p2pwire-winny` — the transport: the six-byte plaintext preamble, RC4 under the four-byte seed, and the `<u32 LE length><payload>` framing. Winny was recorded as having zero implementations anywhere; the artefact is `loadletter/Winny-p2p` revision 0.1, a C++ reimplementation of 2.x (6.6/7.0/7.1), functions `mf_CHost_0160`/`0060`/`0070`/`0150`/`0120` in `71/CHost.cpp` | `eef45b2` | `cargo test -p p2pwire-winny` -> `12 passed, 0 failed` (framing) + `1 passed` (claims); clippy 0; 13/14 mutants caught and the survivor is provably equivalent (when `keylen == 0` the seed byte is 0, so that arm only avoids a modulo by zero). RC4 pinned against the `Key`/`Plaintext` known answer `bbf316e8d940af0ad3`. The key length comes from `strlen`, so **a seed containing 0x00 is truncated at that byte** — two seeds differing only past the first zero are the same key. Tier is DERIVED from a reimplementation its own readme calls approximate; wire truth is UNVERIFIED and message bodies are not implemented |
| 31 | `p2pwire-winny` — the query body: lead byte, four flags, a 32-bit word, a `len+2` filename, eleven bytes, a byte-counted host list, a `u16`-counted key list with two `'^'`-masked addresses and a 16-byte hash per record. Cited to `CQuery::mf_CQuery_0080`, a **wire** deserialiser — not `CKey.h`'s `//fr` memory offsets | `d3025e8` | `cargo test -p p2pwire-winny` -> `8 passed` (query body) + `12 passed` (framing) + `1 passed` (claims); clippy 0; **12/12 mutants caught** (the eleven-byte-cap mutant first survived, because the fixture's field was only five bytes — a hand-built record declaring 15 now covers it). Cross-check: a second transcription of the same function decodes the crate's 123-byte body, consumes all 123 bytes, and agrees on every field. DERIVED; no node contacted |
| 32 | `p2pwire-winny` — the query body reconciled with the **writer**, `mf_CQuery_0070`: tag byte is 13, `m_flg_unk12 > 4` records are dropped, a relayed record is a zero second address at the same twelve bytes, and the artefact's writer and reader disagree by two bytes on the top-level filename | `419f438` | `cargo test -p p2pwire-winny` -> `12 passed` (query body) + `12 passed` (framing) + `1 passed` (claims); clippy 0; **17/17 mutants caught**. Writer cross-check: 123 crate bytes = the transcribed writer's 121 plus two zeros at offset 24, first 24 and last 97 bytes identical. **The artefact cannot round-trip its own query body** — `0070` writes the filename as `len`, `0080` reads `len+2`; the crate writes the reader's form and a test asserts both resume offsets. DERIVED |
| 33 | `p2pwire-winny` — the obfuscated filename field: `[sum: u16 LE][rc4(name)][00]` and the bare `[rc4(name)][00]`, keyed by the low byte of the plaintext byte-sum. The cipher class `CRC4` is plain RC4 (known answer `bbf316e8d940af0ad3`), reused from the transport rather than reimplemented | `85d0e85` | `cargo test -p p2pwire-winny` -> `10 passed` (filename) + `12 passed` (query body) + `12 passed` (framing) + `1 passed` (claims); clippy 0; **10/10 mutants caught**. Cross-check: six vectors incl. non-ASCII and empty, identical to a second implementation of `CRC4`+`mf_CKey_0280`. Findings: the bare form is undecodable (key is the plaintext sum it does not carry); a name summing to zero cannot round-trip because a `00 00` prefix means "plaintext" to the artefact's own decoder; a failed check yields `'@'`. DERIVED |
| 34 | `p2pwire-winny` — the address mask corrected: `def.h:43`'s `ny_addrcrypter` leaves `b1` plain and XORs `b2..b4` with 94, so the **last** three octets are masked and the first travels clear. `m_id` was masked at the wrong end, and the fixture and the transcription agreed with the wrong reading because one author wrote all three | `989b2b8` | `cargo test -p p2pwire-winny` -> 35 tests, clippy 0; **18/18 mutants** including masking the first octet too and masking all four; writer cross-check re-run on the corrected fixture, 123 = 121 + two documented bytes |
| 35 | `p2pwire-winny` — the hash's text form (32 lowercase hex, `sprintf("%02x")` per byte) and the `'%'` reference `mf_CKey_0040` keys on (33 bytes). Cross-checked by **compiling the artefact's own two functions** verbatim, not by rewriting them | `eec1f4d` | `cargo test -p p2pwire-winny` -> `6 passed` (hash reference) + 34 others, clippy 0; **10/10 mutants**. The compiled C also shows `ny_aschash2binhash`'s `sscanf("%2x")`+`break` leaving the destination's tail stale (`00010f10` then twelve `0xAA`), and `1X` parsing as `0x01`; the crate refuses malformed text and the claim records the divergence |
| 36 | `p2pwire-winny` — the query bucket `mf_CMainControl_0590`, which decides which keys a search is compared against: `'%'` references use the first two hash bytes, everything else the first usable byte pair folded and packed high byte first. Also the hash's text form and the `'%'` reference (32 lowercase hex, 33 bytes) | `0cbe528` | `cargo test -p p2pwire-winny` -> `6 passed` (bucket) + `6 passed` (hash reference) + 35 others, clippy 0. Cross-check by **compiling the artefact's functions verbatim**: 65,545 of 65,545 non-`'%'` inputs agree byte for byte. Findings: the Shift-JIS ideographic-space skip **never fires** (signed-char guard, compiled `81 40` -> `8140`, not a skip); the 257 short-`'%'` inputs are incomparable because the reference reads uninitialised memory (its answer changed between runs) |
| 37 | `p2pwire-winny` — the key cache block `mf_CKey_0110`: 64-byte header, the name as 256 bytes or 241+11+word+256, then one availability byte per block. Bytes 60 and 62 carry the same field; the cipher's last stage is keyed by twelve **plaintext** bytes at offset 20, so a reader deciphers the tail first | `5638e9d` | `cargo test -p p2pwire-winny` -> `6 passed` (cache block) + 47 others, clippy 0; **11/11 mutants** (two first-run survivors were equivalent, not holes, and were replaced). Cross-check: a transcription of the writer reproduces both forms byte for byte, 323 and 578 bytes, all three cipher stages. **Stage two is 44 bytes** — I had it reaching the end, which double-encrypts the tail; the round-trip test caught it |
| 38 | `p2pwire-winny` — tag 11, the key announce: 33 bytes, three words packed at offsets 1/5/9, a 16-byte hash at 13, a word at 29. The first Winny body whose **writer and reader are both in the trunk**, so the offsets are evidence | `d803091` | `cargo test -p p2pwire-winny` -> `5 passed` (key announce) + 53 others, clippy 0; **9/9 mutants**. Cross-check: `scratch/keyannounce_check.c` compiles the writer verbatim and is byte-identical. Findings: the **dispatcher guards 32 bytes while the writer emits 33**, so the last word is read past the guard — invisible to a round-trip; my first transcription was wrong twice (char\* for int\*, and `*((int*)p+1` binding as `(*(int*)p)+1`), which is why compiling beats transcribing |
| 39 | `p2pwire-winny` — tags 22/23, the address rendezvous: one 9-byte message both directions, guarded at 8 because `local_03` **includes the tag**; the address travels **unmasked** | `b49a262` | `cargo test -p p2pwire-winny` -> `6 passed` (rendezvous) + 58 others, clippy 0; **8/8 mutants**. Cross-check: `scratch/rendezvous_check.c` compiles both writers -> identical, bodies equal. CORRECTED the tag-11 claim from this: the guard admits a 31-byte body, one short of the word at body 28 |
| 40 | `p2pwire-winny` — tags 24/26/27, the hash verdict: 21 bytes (hash + word) under three tags; tag 24 **guards 17 while reading a word at body 16** — three bytes past what it admitted, the tag-11 defect made unambiguous | `26159bb` | `cargo test -p p2pwire-winny` -> `7 passed` (hash verdict) + 64 others, clippy 0; **8/8 mutants** (one survived until a non-boolean word was *encoded*, not just parsed). Cross-check: `scratch/hashverdict_check.c` compiles the tag-24 branch verbatim -> `1b3c…3c01000000` identical |
| 41 | `p2pwire-winny` — tags 12/15, the query broadcast: 277 bytes, two names and a word, where the writer strides by 256 but puts the word at body 272 — so **the second name has sixteen usable bytes**. Both branches have **no length guard at all** — the only two in the dispatcher | `2af278e` | `cargo test -p p2pwire-winny` -> `6 passed` (broadcast) + 71 others, clippy 0; **9/9 mutants**. Cross-check: `scratch/querybroadcast_check.c` compiles the writer verbatim — all 18 written bytes match, and the 259 that differ are all `0xEE`, the artefact's **uninitialised buffer put on the wire** |
| 42 | `p2pwire-winny` — tag 17, the text body: the writer sends **the tag and the text and no NUL** (`strlen+1` bytes), and the receiver supplies the terminator at `gbuf+local_03`, one byte past what its guard checked | `2898e6c` | `cargo test -p p2pwire-winny` -> `7 passed` (text) + 77 others, clippy 0; **8/8 mutants**. Cross-check: `scratch/text_check.c` compiles the writer verbatim -> `len=6 hex=1168656c6c6f`, identical, and reproduces the terminator written at index 128 with 129 untouched. **My first version appended a terminator and the compiled check refused it** |
| 43 | `p2pwire-winny` — the **opening handshake**: a bare `'a'`, then tag 0 (version 12710 + banner) **RC4 under `98789asj`**, tag 1 (float32 linespeed), tag 2 (four flag bytes) | `7efd6c7` | `cargo test -p p2pwire-winny` -> `8 passed` (handshake) + 84 others, clippy 0; **10/10 mutants**. Cross-check: `scratch/handshake_check.c` compiles both directions — ciphertext `005f9c51…5d` identical, fresh instance decrypts to 12710 + the banner. Findings: the banner `sprintf` **overflows its field by two bytes**; `CRC4`'s index state is per-instance (a `static` transcription decrypted to `-205027907`) |
| 44 | `p2pwire-winny` — tag 3, the self-introduction: address, port, DDNS name, three cluster words. The name's length is the **low byte of an `int`**, so a 256-byte name writes `0` and the receiver parses the name as cluster words; the guard is two bytes short of the fixed prefix | `e4cfe06` | `cargo test -p p2pwire-winny` -> `7 passed` (self-introduction) + 92 others, clippy 0; **10/10 mutants**. Cross-check: `scratch/selfintro_check.c` -> 37 bytes identical, and `name256: length_byte=0 body_len=276` |
| 45 | `p2pwire-winny` — tag 4, the node referral: up to 30 per message; address, two ports, a one-byte BBS flag, then the linespeed at **body 13 — unaligned** (a decoder reading 16 gets `83887360` instead of `384000`), three cluster lengths at 17 | `9cb8697` | `cargo test -p p2pwire-winny` -> `8 passed` (referral) + 99 others, clippy 0; **10/10 mutants**. Cross-check: `scratch/referral_check.c` -> 31 bytes identical, `word_at_13=384000 word_at_16=83887360`. One mutant recorded as **provably equivalent** (LE `u32 as u8` is `body[12]`) |
| 46 | `p2pwire-winny` — tag 5, the BBS port announcement: 5 bytes, and the message that sets `m_flgIsBBSNode_8` at the receiver, **promoting the link**. Guard admits a 3-byte body for a 4-byte read (the tag-11/24 shortfall at a third site); no port bound, unlike tag 4 | `c1232bc` | `cargo test -p p2pwire-winny` -> `4 passed` (bbsport) + 107 others, clippy 0; **7/7 mutants**. Cross-check: `scratch/bbsport_check.c` -> `len=5 hex=05401f0000` identical |
| 47 | `p2pwire-winny` — the one-byte control messages, and **the proof of the length arithmetic**: tag 16's guard is `local_03 != 1` against a one-byte writer, so `local_03` includes the tag and every `< N` guard admits a body of N-1. That is why tags 11/24/5/4 are "one byte short" | `e85abe0` | `cargo test -p p2pwire-winny` -> `5 passed` (control) + 111 others, clippy 0; **9/9 mutants**. Tag 31 is written at `:6160` and `local_04==31` occurs **nowhere** — sent with no reader, recorded absent |
| 48 | `p2pwire-winny` — tag 21, the data block: `[work][block][md5 16][payload]`, n+25 on the wire; the digest covers the **plaintext** while the wire carries RC4 ciphertext, and the receiver's cache stores `[digest][ciphertext]` at `block*0x10010+320`. Guard `local_03 < 9` admits **no tail**, then the handler computes `arg_4 - 16` → **negative length** | `f868c96` | `cargo test -p p2pwire-winny` -> `7 passed` (uploadblock) + 116 others, clippy 0; **12/12 mutants**. Cross-check: `scratch/uploadblock_check.c` -> `wire=65 body=64` identical |
| 49 | `p2pwire-winny` — tag 25, the indirect request: `[masked addr][port][hash 16][name]`, **masking** its address where tags 22/23 do not, and sending the name **without a terminator** (`strlen+25`). Plus tags 10/16, one request split by `m_flg_IsJoiningBBSCluster_`. **The dispatcher's twenty tags are now all implemented** | `326eeff` | `cargo test -p p2pwire-winny` -> `7 passed` (indirectrequest) + `7` (control) + 118 others = **132**, clippy 0; tag 25 **12/12**, control **14/14 mutants**. Cross-check: `scratch/indirectrequest_check.c` -> `len=33` identical. A false-positive tag 38 corrected |
| 50 | `p2pwire-share` — **a blocked protocol unblocked**: the node cipher is RC6-32/20 in **CFB-8**, so the "four-byte block where RC6 has sixteen" was the mode, not a variant. Its `SBOX` is the standard `P32 + i*Q32` fill. Crate ships the cipher, CFB-8 and the node-ID form; 300-case sweep against the **compiled and run** reference | `7a6d74c` | `cargo test -p p2pwire-share` -> **15 passed**, clippy 0; **18/18 mutants**. Oracle: `javac -encoding SJIS` + `java ShareVectors`/`Sweep` (OpenJDK 21.0.13.1) -> `agree=300 differ=0`, fixture committed. Reference's own `decryptECB` does not invert (`ecb_roundtrip=0`) — recorded, not reproduced. **Share's transport key schedule remains absent** |
| 51 | `p2pwire-filetopia` — **a "closed source, no wire document" protocol opened by executing the client**. Filetopia ships as Java: `javap -c` gives FastCrypt1 and the header layout, and because the classes are `public static` the client is also the oracle. The header is `FastCrypt1([4, type, len_lo, len_hi], "freqhead", 4)` with types 181–186; under an 8-byte key a 4-byte message means the pad **never wraps**, so every header is XORed with the same constant `00 2f cb 22` and byte 0 travels in the clear — the revision is written on every packet and checked on none | `df5edd3` + `f7fb16e` | `cargo test -p p2pwire-filetopia` -> **15 passed**, clippy 0; **18/18 mutants** (one designed mutant proved equivalent and was replaced). Oracle: `java HdrVec`/`Ks`/`Sweep` on OpenJDK 21.0.13.1 -> **278/278 headers agree**, fixture committed. Bodies, handshake and connection state are **not** done |
| 52 | `p2pwire-filetopia` — the `Base` constant table and the request code. **`codeRequest` is not decimal**: it is `48 + n/100` and `48 + n%100`, and since `n%100` is never reduced to a digit the second character runs into the **C1 control block** (`0x7f..=0x93`) — only 100 of the first 10000 values are two ASCII digits, which is why `SR_QUIT` 569 is `"5u"`. `decodeRequest` returns **0** for the empty string and throws on one character. Table gaps are the client's: no `CT_7`, no `CT_13`, no `SR_110` | `750485b` | `cargo test -p p2pwire-filetopia` -> **21 passed**, clippy 0; **13/13 mutants** on this module (one designed mutant proved equivalent). Oracle: 27 escaped vectors + an FNV-1a digest over **all 10000** encodings from `java BaseVec` -> `d9a40ac7629dacdb` reproduced
| 53 | `p2pwire-filetopia` — **framing**. A packet is the 4-byte header plus exactly `len` body bytes; a buffer holding the header but not the whole body consumes **nothing** (`mark()`/`reset()`), so a segmented socket read can be retried — the property a naive reader gets wrong and loses a stream to. Also established: every type **except 186 ReqSmall** arrives zlib-compressed, and `BC_MAXREQSIZE` 65536 is one byte larger than the u16 field that must carry it, so the client's own maximum request cannot be framed | `92916f5` | `cargo test -p p2pwire-filetopia` -> **27 passed**, clippy 0; **8/8 mutants**. Oracle: `java -cp .:Naga.jar org.filetopia.core.network.FrameVec` drove the real `P2PPacketReader` with a null cipher -> HAVE 0..8 all `null`/`pos=0`, HAVE 9 `pos=9` then NPE inside the cipher (framing completed, crypto did not); TWO -> `pos_after_first=9 remaining=9`. Body crypto and zlib are **not** implemented |
| 54 | `p2pwire-filetopia` — **the body cipher is not the header cipher.** `FastCrypt.Decrypt` starts its loop at index 0 and has **no `out[0] = in[0]` passthrough**, so byte 0 is transformed; the pad is otherwise the header pad shifted one byte. Reusing `Decrypt1` on a body would corrupt every packet's first byte and silently shift the rest | `d6d8071` | `cargo test -p p2pwire-filetopia` -> **32 passed**, clippy 0; **6/6 mutants** (including "make the body loop start at 1" and "give the body the header passthrough", the two ways this goes wrong). Oracle: `java BodyVec` -> 28 vectors reproduced; the two ciphers pinned in one assertion (`002fcb22be4922ee15be50bba7b6bb17` vs `2fcb22be4922ee15be50bba7b6bb1712`). Body zlib still not implemented |
| 55 | `p2pwire-filetopia` — **the body codec, and a client defect it forced into the open.** Bodies are zlib-wrapped RFC 1950 (no-arg `Deflater`/`Inflater`, CMF `0x78`). Filetopia's own `Zlib` sizes both buffers from the length it is handed, so it is lossy **both ways**: `compress` allocates `new byte[in.length]` and every stream it emits is truncated (a 64-byte stored block loses its adler trailer and will not inflate at all), while `decompress` allocates `CalcSize(compressed)` — 1000 `'a'` compresses to 17 bytes and the client reads back **512**. The crate ships a correct codec and proves the direction that matters: the client's decoder accepts its streams in full (64/64, 256/256, 0/0), truncating only where its own buffer is too small | `49cf49e` | `cargo test -p p2pwire-filetopia` -> **38 passed**, clippy 0; **4/4 mutants** on the codec (raw-deflate substitution, dropped adler, prefix-on-truncation). Oracle: `java ZlibScan` 0..=2000 -> `fails_total=275 of 2001`, output length == input length; `java ZlibOne` -> `A1000_BACK 512`; `java ZlibCheck /tmp/ours.tsv` -> `ramp64 FULL 64/64`, `ramp256 FULL 256/256`, `a1000 TRUNCATED 512/1000`, `empty FULL 0/0` |
| 56 | `p2pwire-filetopia` — **the read pipeline composes, and it is the wrong cipher.** `read()` frames, decrypts and inflates in the client's order, proven by breaking the order in tests (a Text body that is not zlib must fail as `Compressed`; the wire bytes must not be the deflate stream). **But the body cipher a live connection uses is RC4** — `P2PListener$Peer` builds a `SecretKeySpec` and the class carries the literal `RC4`, and both `P2PPacketReader` and `P2PPacketWriter` call `cipher.getOutputSize` **before** the `sKey.isEmpty()` branch, so the `FastCrypt.Decrypt` path is unreachable without a Cipher. The FastCrypt body cipher is the legacy path | `797ae1f` | `cargo test -p p2pwire-filetopia` -> **43 passed**, clippy 0. The end-to-end against the client's own writer/reader **FAILED and is not claimed**: both threw `NullPointerException: this.m_cipher is null` / `this.cipher is null`, which is what exposed the unreachable branch. `javap -c P2PListener$Peer` -> `// String RC4`. Next: RC4 over `SecretKeySpec`, and decide whether it is stateful across packets, which decides whether per-packet decryption is even correct |
| 57 | `p2pwire-filetopia` — **RC4 with carried state, and the crop of claims that had gone missing.** The live body cipher is RC4 (`Cipher.getInstance(\"RC4\")` + `SecretKeySpec`), initialised once and never re-init'd per packet, so the **keystream continues across packets** — measured, not assumed: one cipher gave `stream1=d06fdb58fa stream2=73aed194ee` while two fresh ones gave `fresh1=d06fdb58fa fresh2=cf65c558f1`. The crate ships an `Rc4` that carries state and refuses keys under five bytes (the JDK's own floor: `InvalidKeyException: Key length must be between 40 and 1024 bit`). Separately: two claims committed in `797ae1f` had **silently not landed** — the patch anchor did not match and the write did nothing — so they are added here | `9d9f671` | `cargo test -p p2pwire-filetopia` -> **48 passed**, clippy 0; **5/5 mutants**. Oracle: `java Rc4Vec`/`Rc4Vec2` (OpenJDK 21.0.13.1) -> three 32-byte vectors reproduced exactly, plus the continuity pair. **RC4 is not yet wired into `frame`/`read`**, so no end-to-end has passed and interop is not claimed |
| 58 | `p2pwire-filetopia` — **a session, and the first packet the real client read.** `Session` holds one RC4 stream per direction, deflates on the way out when the type says compressed, inflates on the way in, and consumes neither bytes nor keystream when the buffer holds only part of a packet. Interop is now **measured**: the client's own `P2PPacketReader`, given an RC4 `Cipher` on the same key with `sKey` set empty to reach the `cipher.update` branch, read two consecutive packets this crate wrote and returned both plaintexts | `5230db7` | `cargo test -p p2pwire-filetopia` -> **55 passed**, clippy 0; **5/5 mutants** on `session.rs`. Oracle: `java ReadSession` -> `sKey set to empty`, `R one wire=26 got=hello from the session`, `R two wire=30 got=second packet, same stream`. **UNVERIFIED**: the key (this test supplies its own; a real one is derived from a value the client receives) and compressed bodies (the end-to-end used `ReqSmall` so the client's lossy `Zlib` stayed out of the path) |
| 59 | `p2pwire-filetopia` — **the key is the first eight characters of an IP address.** `P2PListener$Peer.<init>` builds `ownIP + \"..ft..\"` and `peerIP + \"..ft..\"`, cuts each with `substring(0, 8)`, and feeds the first to `Cipher.init(ENCRYPT_MODE)` and the second to `DECRYPT_MODE` — so the `..ft..` suffix never survives the cut and contributes nothing, two peers in `192.168.0.0/16` key **both directions on the same eight bytes**, and an address under eight characters cannot key a connection because `substring(0, 8)` throws. `Session::for_peer(own, peer)` reproduces it, and the client read a frame keyed from it | `c6ddbd5` | `cargo test -p p2pwire-filetopia` -> **61 passed**, clippy 0; **4/4 mutants**. Oracle: `java ReadDerived` -> `own=10.0.0.9 send=10.0.0.9 recv=10.0.0.5`, `R derived got=keyed by the addresses`. **UNVERIFIED**: this is the *listener's* derivation — `P2PConnection` has its own `setCiphers`/`setDefaultCiphers` and was not read, so the connecting side may key differently |
| 60 | `p2pwire-filetopia` — **interop in both directions, and the connecting side keys the same way.** The listener and the connector reach the same eight bytes by the same rule — encrypt with your own address, decrypt with the peer's — so no key is exchanged and there is nothing to negotiate. `P2PConnection.setDefaultCiphers` was the open half: its log string reads `OwnIP = %s` off `aload_2` and `Destination host = %s` off `aload_1`, and `arg2 + ..ft..` is the key handed to `ENCRYPT_MODE` at offset 130, `arg1 + ..ft..` the one for `DECRYPT_MODE` at 144. The missing direction of interop is now measured too: two packets from the client's own `P2PPacketWriter` decode through `Session::for_peer` on the other side | `01940ee` | `cargo test -p p2pwire-filetopia` -> **63 passed**, clippy 0. Oracle: `java WriteForCrate` -> `enc=10.0.0.9 dec=10.0.0.5` plus two packets, committed as tests/fixtures/client_written.tsv and decoded to `written by the client` / `and a second packet`. **UNVERIFIED**: still `ReqSmall` (the client's lossy `Zlib` stays out of the path), and no live socket — two implementations agreeing on bytes, not a peer accepting a connection |
| 61 | `p2pwire-filetopia` — **the client inflates what this crate deflates, and its writer never compresses.** A `Group` packet of 26 bytes on the wire decoded to its full 120-byte plaintext through the client's `P2PPacketReader`, closing the last interop direction. The other way is **impossible on their side**, and the reason is a defect: `P2PPacketWriter.write` stores `Boolean.valueOf(true)` into a local at offset 22 and branches on *that*, so `setCompression` sets a field `write` never reads, the `Zlib.compress` at offset 57 is unreachable and the `sipush 182` branch is dead. Every packet the client sends is type 186, uncompressed; compression lives only on its receiving side | `2bdbe70` | `cargo test -p p2pwire-filetopia` -> **64 passed**, clippy 0. Oracle: `java ReadCompressed` -> `R group type=183 on_wire=26 got=120 first=nnnnnnnn`; `java WriteCompressed` with `setCompression(TRUE)` -> `wire=1004 type=186` with the body unchanged. **UNVERIFIED**: 120 bytes is far inside the client's `CalcSize` window, so size is untested beyond it |
| 62 | `p2pwire-filetopia` — **the connect greeting is a bare nickname.** No header, no length, no cipher: `connectionOpened` writes `(getNick() + ConnSufix).getBytes(UTF-8)` straight to the socket and `ConnSufix` is `\"\"`, so the first bytes on a Filetopia connection are the nickname alone. The listener recognises it by **state**, not content — `packetReceived` checks `peerID == null`, does `new String(data, UTF-8).trim()` into `setPeerId`, and returns before the packet layer. Then, and only then, the framed reader applies | `4555350` | `cargo test -p p2pwire-filetopia` -> **71 passed**, clippy 0; **3/3 mutants**. Oracle: `java NickVec` -> `ünicode c3bc6e69636f6465`, `日本語 e697a5e69cace8aa9e`, `a-nickname-16chr 612d...`, all reproduced. **UNVERIFIED**: no socket opened — bytecode plus encoding comparison, so it says what the client would send first, not that it accepted one |
| 63 | `p2pwire-filetopia` — **the greeting is one-sided, and the name is unverified.** `setPeerId` stores the claimed nickname, takes `ip`/`port` from the socket, attaches the peer, calls `setConnected`, and returns — no write, no `Header`, no `connectionOpened`. A Filetopia conversation therefore opens with one string going one way. Worse, `Contacts.isIgnored` reads the `peerID` **field before assignment**, so it sees `null`: a peer may present any nickname, including one it is blocked under, and the block never fires. Committed as fixture + assertions, since the claim is about an absence | `eca9eef` | `cargo test -p p2pwire-filetopia` -> **75 passed**, clippy 0. Gate can fail: injecting a `NIOSocket.write` into the disassembly and deleting the `isIgnored` call were both caught (2/2). **UNVERIFIED**: no socket opened — this is what the code does, not a live session confirming nothing arrives back |
| 64 | `p2pwire-fopnu` — **the evidence trail now resolves, and the open-steps list was wrong.** The crate has had claims all along: **seven** of them, validated at `tests/published.rs:220`, so the note repeated for several turns that fopnu "has no `claims.rs`" was a filename observation mistaken for a gap — the convention is a file per crate, not a name. What *was* broken is that `src/lib.rs` pointed at `evidence/kdf-proof.json` and `tools/verify_kdf_proof.py`, neither of which exists, and six doc comments cited unredacted `captures/*.jsonl` without saying they are deliberately private. Fixed: citations now name the redacted `fixtures/` copies the tests actually read, and a path check fails the build if a backticked `captures/`, `evidence/`, `tools/` or `fixtures/` path resolves to neither a committed file nor an entry in a `PRIVATE` table that must give a reason and must itself be cited | `3bfb4e7` | `cargo test -p p2pwire-fopnu` -> **42 passed** (was 40), clippy 0. Gate proved able to fail: pointing a citation at `fixtures/kdf-9.jsonl`, and deleting one `PRIVATE` entry, were both caught (2/2). **UNVERIFIED**: nothing here re-measures the captures — it makes the existing citations honest, not the measurements newer |
| 65 | `p2pwire-fixtures` — **the citation rule, workspace-wide, in one place.** The fopnu-local check from `3bfb4e7` only watched one crate, so the same rot could sit in any of the other 28. It now lives once, in `crates/p2pwire-fixtures/tests/cited_paths.rs`, and walks every crate's `src/` and `tests/`; the local copy was **deleted** rather than kept, because two tables of private paths would drift. Its scope is stated rather than implied: it covers citations in **prose**, since a path in `include_str!` is already checked by the compiler and a runtime `join` is not seen at all — what rots is the citation a human wrote to justify a claim | `29570d3` | `cargo test -p p2pwire-fixtures` -> **12 passed** (was 9), clippy 0; `p2pwire-fopnu` back to **40** after its duplicate left. Gate proved able to fail twice: a `fixtures/does-not-exist.jsonl` citation added to **`p2pwire-fopnu/search.rs`** was caught by the fixtures crate, and deleting one `PRIVATE` entry surfaced the citation it was hiding (`p2pwire-fopnu/cipher.rs: captures/frame-3.jsonl`) |
| 66 | `scripts/mutate.py` — **the mutation gates leave the shell history and become runnable.** 88 gates had been recorded by hand across many turns, each one depending on a Python block that died with the session; twice this repository saw a mutation silently not apply and read as green. The runner makes three things impossible: a pattern that does not match **exits nonzero** (`SKIP` is a failure, not a pass), the source is restored **from git** rather than from an in-memory copy, and it refuses to start when the files it mutates are dirty, so it cannot eat uncommitted work. Specs are JSON under `scripts/mutants/`, one per module | `9b8f8c9` | `python3 scripts/mutate.py filetopia` -> **16 caught, 0 survived, 0 skipped of 16**, exit 0, tree clean afterwards. Harness proved able to fail: a spec whose pattern does not occur -> `exit 1`, `0 caught, 0 survived, 1 skipped`; a mutant that changes only a comment -> `exit 1`, `0 caught, 1 survived`. Ported so far: filetopia's rc4, keys, session, handshake; the remaining ~72 gates still live outside the repo |
| 67 | `p2pwire-filetopia` — **the string channel is a three-byte prefix.** After the greeting a chunk is either a packet or a message, and `ConnectionManager.isStringData` decides by copying `data[0..3]` and asking whether it equals `STR` — no type field, no length, just a prefix on the same stream. `arraycopy(.., 3)` **throws** below three bytes, so short data is an error in the client rather than a `false`. This is the first module whose mutants were authored as a **spec** rather than run by hand, and the harness refused the first attempt because the source was uncommitted — the guard working | `e229cad` | `cargo test -p p2pwire-filetopia` -> **81 passed**, clippy 0 (three clippy warnings in the new tests fixed, one pre-existing `assert_eq!(.., true)` in `returning.rs` too). `python3 scripts/mutate.py filetopia-strmsg` -> **4 caught, 0 survived, 0 skipped of 4**. Total in-repo mutants now **20 across 5 specs**, all passing |
| 68 | `scripts/mutants/` — **winny's gates enter the repo, and one runner covers both crates.** Two modules ported, twelve mutants: tag 5 (`bbsport`) and the hash verdict triple (`hashverdict`, tags 24/26/27). The value is not the count but that `python3 scripts/mutate.py all` is now a single command over **32 mutants in 7 specs across 2 crates**, run in 6.6 s, so the gate can be repeated by anyone. Each port also re-validated a claim that had only been asserted in prose: the big-endian pair, the wrong-offset pair, the tag-24 acceptance and the off-by-one guard are all caught, which means the existing winny tests are load-bearing rather than decorative | `036ce2c` | `python3 scripts/mutate.py all` -> **32 caught, 0 survived, 0 skipped of 32**. Notable catches: `tag 24 is refused` (so a test does exercise `TAG_ASK`), `a nineteen-byte body is accepted`, `the dispatcher floor is off by one`. Remaining to port: ~56 mutants' worth of behaviour over the other 15 winny modules and the rest of the workspace — mechanical, and now cheap |
| 69 | `p2pwire-winny` — **a mutation caught a test that was missing, not a bug in the code.** Porting tags 10/16/31 (`control`) and the filename field (`filename`) took the harness to **45 mutants over 9 specs and 2 crates**, and one survived: `the zero-prefix branch does not re-encipher`. Branch A — `stored == 0`, where the decoder decides the field is already plaintext and **enciphers it** — had no test at all. That is the deliberately-reproduced defect, so it was the one branch nobody had pinned. A test now asserts both halves: the result is not the plaintext, and it is exactly the plaintext enciphered under its own low checksum byte. Writing it also corrected my own reading — `decode` subtracts a NUL terminator the encoder appends, so a hand-built field needs it or the body comes back short | `3555dac` | `python3 scripts/mutate.py all` -> **45 caught, 0 survived, 0 skipped of 45** (was 32). `cargo test -p p2pwire-winny` -> **133 passed** (was 132), clippy 0. Caught by the new tests: `tag 16 parses as tag 10`, `tag 31 parses instead of reporting no reader`, `the cluster gate sits on the wrong tag`, `the checksum is a bitwise or`, `the cipher key is the sum's high byte`, `the bare unkeyed form is accepted` |
| 19 | `p2pwire-ipfs` — Bitswap 1.0-1.2 framing, wantlist, block payloads | `8cf695e` | `cargo test -p p2pwire-ipfs` -> `21 passed, 0 failed`; clippy 0; 15/15 mutants caught after five gaps closed (decode-side message cap, varint overflow, the `full` flag written-but-not-read, multi-block preservation, DontHave's cancel bit); both size limits are MUSTs and are refused on encode and decode |
| 18 | `p2pwire-freenet` — FCPv2 message syntax and the payload handshake | `dfe8355` | `cargo test -p p2pwire-freenet` -> `26 passed, 0 failed`; clippy 0; 14/14 mutants caught after three gaps closed (the payload cap needed a variant assertion, a pipelined payload, and an explicitly empty payload); message names extracted from `fred`'s own `FCPMessage.create()` |
| 17 | `p2pwire-opennap` — packet framing, the type index, the login sequence | `92bb945` | `cargo test -p p2pwire-opennap` -> `20 passed, 0 failed`; clippy 0; 16/16 mutants caught after five gaps closed (declared-length cap, space collapsing, type 316, unknown types, the login port); the password digest is recorded UNVERIFIED because its documentation is gone (HTTP 410) |
| 16 | `p2pwire-syncthing` — BEP v1 framing, the device ID transform, a live oracle | `1c05e9a` | `cargo test -p p2pwire-syncthing` -> `24 passed, 0 failed, 1 ignored`; the ignored live test (`-- --ignored` -> `1 passed`) generates a real cert, hashes the DER independently and matches `syncthing device-id`; clippy 0; 18/20 mutants caught, the two survivors provably equivalent (the Luhn direction cannot change an odd-length block's check character: 0/20,000 differ at length 13, 1,945/2,000 at length 12) |
| 15 | `p2pwire-bittorrent` — BEP 52 v2: the 16 KiB-block merkle tree, the `file tree` walker, `piece layers`, and the v2 info hash | `c6f41e2` | `cargo test -p p2pwire-bittorrent --test v2_merkle_and_tree` -> `20 passed` and `--test v2_claims` -> `2 passed`; crate total `117 passed, 0 failed, 3 ignored`; clippy 0; 20/20 mutants caught after four gaps were closed; roots reproduce `bep_0052_torrent_creator.py`'s own output (`a3442ce8…0107`, `07bc3b09…59df`, infohash `d19736c7…5895`) from the reference's committed 621-byte torrent |
| 14 | `p2pwire-gnutella2` — typed LNI and PUSH bodies, with Shareaza's `Packet.h` settling the byte order | `7533e5a` | `cargo test -p p2pwire-gnutella2` -> `60 passed, 0 failed` (was 39); clippy 0; 14/14 mutants caught; `WriteShortBE`/`WriteLongBE` proven to be conditional swaps, so every LNI field is little-endian |

A step is done because its gate ran and printed, not because it merged. Quote the
command and its output line in the commit.

---

## shipped — `p2pwire-ed3k` (foundation)

The [ed3k specification](https://github.com/ed3k-protocol/ed3k-spec) is a draft
(alpha) and **this is the first independent implementation of it anywhere**.

What is implemented, all pinned to the spec's own test vectors:

* **`hash`** — `H(ctx, data)` in BLAKE3 derive-key mode, plus the truncated and
  extended forms (§0).
* **`identity`** — node ID from the Ed25519 key (§6.1), the routing ID that fixes
  the top 21 bits from CRC32C of the masked address and the rest from the key
  (§6.3), and the eD2K user hash that makes ed3k visible from eD2K source records
  (§14.2).
* **`obfs`** — the `quic-obfs` datagram: 8-byte salt, masked `magic ‖ kp ‖ pad ‖
  body`, four kinds, per-direction keystream (§4.3). All five whole-datagram
  vectors reproduce byte for byte, including the `DATA` rule that masks only the
  header, padding and first 64 QUIC bytes.
* **`tree`** — the BLAKE3 file tree (§12.4): block chaining values positioned at
  their chunk counter inside the file, the parent function, and the proof a
  downloader walks back to the root. Every documented proof, plus *every range of
  every block count from 1 to 7*, round-trips to the root.

Not implemented yet: the protobuf messages and framing (§5), Kad targets and
routing (§10), NAT traversal (§9), the transfer state machine (§12). The crate's
`tests/claims.rs` marks those `Tier::Unverified` so the file cannot imply
completeness.

**Publication.** The spec asks that implementations not be published before
review through GitHub issues. This crate is therefore built and tested but not
published, and its manifest says `publish = false`. The owner has directed that no
review issue be filed, so the crate stays local until that changes.

---

## shipped — `p2pwire-fopnu`

Closed-source client, no protocol documentation. Recovered by measurement: debugger
traces for the key derivation, live capture for framing and search, disassembly for
record layout. 3,654 captured KDF calls reproduce exactly; search frames parse and
re-emit byte for byte.

**Known gap, honestly:** the origin of the 16-byte session seed is not established
— the producing code sits inside a 160,217-byte function the decompiler refuses,
and the path to it is two indirect calls, so the callee never appears as a named
target. Marked `UNVERIFIED`. It does not block the library: the KDF and framing are
what a peer needs, and both are measured.

---

## shipped — `p2pwire-ed2k`

What is implemented, and against what evidence:

* **`hash`** — the two-level MD4 file hash and the part hashes. **The rules are
  both counter-intuitive and both were wrong in the first draft of this crate:**
  * a file has `size / 9_728_000 + 1` parts — naively `ceil`, but an exact
    multiple of the part size gets an **empty trailing part**;
  * a file of **one part is hashed once**: its file hash *is* the part hash, not
    `MD4(part hash)`.

  Six vectors are pinned in `tests/against_rhash.rs`, produced by **`rhash -E`** —
  a separate implementation, not this one. An implementation checked only against
  itself proves self-consistency, not correctness. The `+ 1` is also aMule's own
  line, `m_iPartCount = fileSize / PARTSIZE + 1`.
* **`userhash`** — the 16-byte user hash and the ed3k-derived form (§14.2), where
  bytes 5 and 14 keep eMule's markers and two check bytes make the announcement
  recognisable. It is a **hint**, not proof: 1 in 65,536 ordinary hashes passes the
  check by accident, so a false hit costs one unanswered handshake and the client
  falls back to plain eD2K.
* **`link`** — `ed2k://` file, server and serverlist links, including the
  unencoded-`|`-in-name case some clients emit.
* **`frame`** — opcode byte plus a little-endian length that counts the payload and
  **not** the 5-byte header.

**Cross-checked, not just tested.** `p2pwire-ed3k` derives the user hash from a
node ID and `p2pwire-ed2k` implements it as eD2K sees it; a separate suite
(`crates/p2pwire-ed3k/tests/ed2k_cross_check.rs`) asserts the two agree byte for
byte and that each crate recognises what the other produces. This is why eD2K came
before BitTorrent: §14 gave it a real cross-check consumer.

Not implemented, and marked `Tier::Unverified` in `tests/claims.rs`: the message
bodies, the server protocol's states, Kad, and eMule's RC4 CryptLayer. The crate is
a foundation, not a client.

---

## planned — `p2pwire-dc`

No NMDC crate and no ADC crate exist, on a live network, with both protocols
publicly specified.

* **NMDC** — the original, pipe-delimited `$Key Value|` form.
* **ADC** — the newer `B`-prefixed format with its own escaping rules.

One crate, **two roles**: a hub speaks the same protocol from the other side, so the
crate models both directions rather than a client half with a hub-shaped hole.

---

### Why BitTorrent is next, and the consumer that already exists

`p2pwire-ed2k` shipped (`3742e01`) with `p2pwire-ed3k` cross-checking its user hash byte
for byte — the workspace now has a precedent for how a second implementation is tested:
against a *different* implementation, never against itself.

The BitTorrent client already running in the estate is the Spacedrive fork's transport
layer, which gates `librqbit` behind a Cargo feature (`swarm = ["dep:librqbit"]`,
`default = []`). That fork is the target consumer for this crate's strict half, because
`librqbit` is the *client* and this is the layer beneath it.

---

## next — `p2pwire-bittorrent`

The strict, spec-shaped half: canonical bencode (shortest varints, sorted dictionary
keys, duplicate-key rejection, and a decoder that accepts any valid encoding while
an encoder writes only canonical), metainfo with **both** v1 SHA-1 and v2 SHA-256
info hashes per BEP 52, the peer wire handshake, the extension protocol (BEP 10) and
`ut_metadata` (BEP 9).

`librqbit` exists and is better as a *client*. This crate targets the layer beneath
it, where strictness is the deliverable and where two implementations of BEP 52
currently disagree.

---

## planned — `p2pwire-soulseek`

The message codec as a standalone artifact: length-prefixed messages with a 4-byte
code and a typed body, the login/peer/branch message families. `soulseek-rs-lib`
exists as a client library; a codec-only crate can be diffed against it, which for a
reverse-engineered protocol is the only test there is.

---

## planned — `p2pwire-gnutella`, `p2pwire-gnutella2`

Servent framing, descriptor set, query/query-hit, push. Two distinct protocols, not
one: G2 has its own framing and descriptors. The `gnutella 1.0.0` crate is WIP; a
second implementation is the test of its framing.

Interest here is the **overlay** rather than the transfer: flooding with a TTL, no
seeding, no hashing.

---

## planned — the Japanese networks, and WinMX

`p2pwire-winny`, `p2pwire-perfectdark`, `p2pwire-share`, `p2pwire-winmx`.

Zero implementations exist anywhere, in any language, for the modern ones. **WinMX
has no crate of any kind, not even a parser.** Highest knowledge value, lowest user
count: these exist because nobody else will write them.

Perfect Dark is architecturally unlike everything else here — peers exchange
encrypted shared storage rather than transferring files directly.

---

## planned — the rest

| crate | what is worth having |
| --- | --- |
| `p2pwire-syncthing` | Block Exchange Protocol: publicly and completely specified, and no protocol crate exists (`syncthing 0.6.0` only drives the REST API) |
| `p2pwire-tribler` | BitTorrent plus onion routing and a torrent-discovery overlay |
| `p2pwire-retroshare` | friend-to-friend topology, not swarm |
| `p2pwire-ares` | MANOLITO |
| `p2pwire-filetopia` | |
| `p2pwire-ipfs` | the wire layer beneath `ipfs-api`, as a testable unit |
| `p2pwire-hypercore` | the replication protocol, next to the mature `hypercore` crate |
| `p2pwire-tox` | `tox_packet` exists; a codec-only crate is diffable against it |
| `p2pwire-freenet` | Freenet/Hyphanet's wire layer |
| `p2pwire-i2p` | I2PTunnel/SAM as a protocol unit |
| `p2pwire-gnunet` | the FS subsystem's wire layer, next to the FFI bindings |
| `p2pwire-nntp` | yEnc, NZB and the article format, which is store-and-forward rather than p2p |

---

## Cross-protocol modules

* **`p2pwire-core`** — evidence tiers and claim validation, hex encoding and
  dumping, address classification.
* **Piece scheduling and verification** — eD2K, ed3k and BitTorrent all verify
  fixed-size blocks against a hash; `p2pwire-blocks` becomes worth extracting when
  the second of them lands, not before. (ed3k and BitTorrent now both exist, so
  this is the next candidate after `p2pwire-ed2k`.)
* **Overlay routing** — ed3k uses Kademlia; `kademlia-dht` and
  `kademlia_routing_table` already exist, so a `p2pwire-kad` crate must justify
  itself against them.

The rule: extract shared code when the **second** consumer appears, from two real
implementations, never in advance of one. A shared crate invented before its second
user is a guess with a version number.