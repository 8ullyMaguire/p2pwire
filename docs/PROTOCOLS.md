# Protocol census

Every file-sharing protocol this workspace will cover, with two measurements per
protocol:

* **is it alive** — a network still has users and a client that still works;
* **is there already a Rust crate** — which decides whether adopting is possible,
  not whether we build.

Measurement date: 2026-12-08. Crate data from the crates.io API
(`/api/v1/crates?q=<protocol>`), download counts included; re-run the query before
trusting the numbers. Liveness is a judgement from client release activity and is
marked where it was not verified.

**Scope decision (owner, 2026-12-08): every protocol on this list gets a crate**,
including the ones with existing Rust implementations. The "existing crate" column
therefore records *interoperability targets and prior art*, not a reason to skip.
A second implementation is how a wire format gets tested against something other
than itself, and several existing crates are client-first libraries whose protocol
layer cannot be used on its own.

---

## Status

| protocol | network | existing Rust crate | crate here |
| --- | --- | --- | --- |
| **ed3k** | draft (alpha spec) | **none** — this is the first implementation anywhere | **`p2pwire-ed3k` — foundation shipped**: identity, routing IDs, obfs datagrams, hash tree, against the spec's own vectors |
| **Fopnu** | alive | **none** | **`p2pwire-fopnu` — shipped** |
| **eD2K / eDonkey2000** | alive; eMule maintained, aMule active | `ed2k 1.0.1` is the hash function only; `shaul-ed2k` parses links and wraps a download engine | **`p2pwire-ed2k` — foundation shipped**: hash, part hashes, user hash, links, framing; bodies/Kad/obfuscation UNVERIFIED |
| **Direct Connect (NMDC + ADC)** | alive; DC++ ecosystem | **none** | **`p2pwire-dc` — shipped** (NMDC `$Lock`/`$Key`, ADC lines) |
| **BitTorrent** | alive, large | `librqbit` 248k dl, `librqbit-peer-protocol` 260k, `bendy` 1.06M, `bittorrent-primitives`, `torrust-bencode`, `bip_dht`, `dht` | **`p2pwire-bittorrent` — shipped**: bencode, peer wire, BEP 10/9, BEP 52 v2, the real-torrent witness; **`p2pwire-webtorrent`** for the WS tracker |
| **Soulseek** | alive | `soulseek-rs-lib 21.0.0`, `soulseek-proto 0.4.1`, `soulseek-client` | **`p2pwire-soulseek` — shipped** |
| **Gnutella (0.4/0.6)** | legacy | `gnutella 1.0.0` (WIP, 3.3k dl) | **`p2pwire-gnutella` — shipped** (header, Ping/Pong/Query, GGEP, QueryHit/Push/Bye) |
| **Gnutella2** | small; Shareaza lineage | **none** | **`p2pwire-gnutella2` — shipped** (framing, hub handshake, LNI/PUSH; other bodies open) |
| **RetroShare** | alive, small | **none** | **`p2pwire-retroshare` — shipped** (`RsItem` framing, type word, serialiser) |
| **Ares / MANOLITO** | thin | **none** | **`p2pwire-ares` — shipped** (3-byte framing, both length conventions) |
| **WinMX PNP** | thin | **none** — no crate of any kind, not even a parser | open — no specification exists |
| **Perfect Dark** | alive in Japan | **none** | open — **no artefact**. Probed 2026-12-08: the only "Perfect Dark" code on GitLab/GitHub is a decompilation of the **Nintendo 64 game**, a name collision. **Fetched 2026-12-09, all dead ends, in this order**: `web.archive.org/cdx` for `perfectdark.biz` (matchType=domain) returns **three** URLs — `/`, `/favicon.ico`, `/robots.txt` — so the client was never archived there; `archiveapp.org/perfect-dark` links only to a tag page; `w.atwiki.jp/botubotubotubotu/pages/28.html` (its "download" page) yields no outbound link at 5013 bytes; `perfectdark.benri-tool.net/init/install.html` names `perfect_dark_1.23.zip` and lists its MD5/SHA1 in a `<td>`, with **no href at all**; direct guesses at `/`, `/dl/`, `/file/` paths return nothing, and CDX for `*perfect_dark_1.23.zip` is empty. The client exists and the filename is known — what is missing is any host serving it |
| **Winny** | legacy, historically important | **none** | **`p2pwire-winny` — transport shipped**: preamble, RC4, length framing; bodies open. Artefact is `loadletter/Winny-p2p`, a reimplementation |
| **Share (P2P)** | legacy, Japanese | **none** | **`p2pwire-share` — shipped** (node cipher: RC6-32/20 in CFB-8, and the node-ID form; 15 tests, 300-case sweep against the reference). Transport key schedule still absent — see below |
| **Filetopia** | thin | **`p2pwire-filetopia` — header + cipher shipped** | closed source but **not undocumented**: the client is Java, so `lib/FTCore.jar` in `filetopiaFX.zip` is readable *and executable*. FastCrypt1 and the four-byte header are implemented and conformance-tested against 278 headers from the client itself |
| **Syncthing BEP** | alive, large | **none for the protocol**; `syncthing 0.6.0` talks to its REST API | **`p2pwire-syncthing` — shipped** (BEP v1 framing, device ID, live oracle) |
| **Tribler** | alive | **none** | **`p2pwire-ipv8` — shipped** (overlay packets, community prefix, auth headers) |
| **GNUnet FS** | alive | FFI bindings only (`gnunet`, `gnunet-sys`) | **`p2pwire-gnunet` — shipped** (ECRS CHK tree, key derivation, AEAD) |
| **IPFS** | alive, large | `ipfs-api` 418k dl, and libp2p itself | **`p2pwire-ipfs` — shipped** (Bitswap 1.0-1.2) |
| **Hypercore** | alive | `hypercore 0.17`, `hypercore-protocol`, `hypercore_handshake` | **`p2pwire-hypercore` — shipped** |
| **Tox** | alive | `tox`, `tox_packet`, `tox_crypto` | **`p2pwire-tox` — shipped** |
| **Freenet / Hyphanet** | alive | `freenet 0.2.174`, `freenet-scaffold`, `freenet-crypto` | **`p2pwire-freenet` — shipped** (FCPv2) |
| **I2P** | alive | `i2p_client` 41k dl | **`p2pwire-i2p` — shipped** (I2NP headers, all three formats) |
| **NNTP / Usenet** | alive (store-and-forward) | `nntp`, `nzb-nntp`, `yencoding`, `pesto-poster` | **`p2pwire-nntp` — shipped** (RFC 3977 framing) |

## Share EX2 — what the accessible artefact pins, and the one gap

**The cipher gap is closed for the node cipher.** The blocker recorded here was that eEye's
deck says RC6 while showing a four-byte block where standard RC6 has sixteen. The answer is
the **mode**: `node_applet_src.zip` (archived from `nurs.or.jp/~nagadomi/misc/`, 2007-01-10)
contains `RC6Cipher.java` and `ShareNode.java`, which are **CFB-8** — one byte of feedback per
step — so a message may be any length and a four-byte "Hello" is four bytes of truncated
keystream. The same source shows its `SBOX` literal is the standard `S[i] = P32 + i*Q32` fill,
not a Share-specific table, and that a 20-byte key is mixed into it exactly as RC6 defines.

Compiled and run (OpenJDK 21), the reference produced every vector `p2pwire-share` tests
against, including a 300-case sweep of node IDs that the crate reproduces in both directions.
The reference's own `decryptECB` is marked 未テスト and does not invert — recorded, not
reproduced.

**What is still absent** is the *transport* key schedule: SHA-1 of the server's port into a
132-round network over a 256-byte table at binary offset `0x132c64`. The Nikkei analysis is
paywalled and, per its own summary, the figures carrying the constants are images.

---

From `ss2007_01.pdf` (eEye, "Inside Share"), pages 13-31. Everything here is a
quoted byte layout from that deck, not an inference:

* **First key.** `K = SHA-1(wPort)`, where the API call shown is
  `CryptHashData(hHash, (UCHAR *)&wPort, 2, 0)` — the port as a **2-byte WORD**,
  producing a 20-byte key.
* **Hello.** The server sends **4 bytes**, RC6-encrypted, which decrypt to the
  hardcoded immediate `02 00 00 00`. A 4-byte ciphertext for a 4-byte plaintext
  is the reason the block size can be read off the wire.
* **Server public key.** A WORD `0x0084` (132) follows the Hello, then 132 bytes.
  The deck is explicit that "there is no key header": the client prepends one.
  The synthesized 16-byte header is
  `06 02 00 00 00 A4 00 00 52 53 41 31 00 04 00 00`
  (`PUBLICKEYSTRUC` bType/bVersion/reserved/aiKeyAlg=CALG_RSA_KEYX, then
  `RSAPUBKEY` magic `RSA1`, bitlen `0x0400`), making a 148-byte blob —
  `CryptImportKey(hProv, ServerRSAKey, 0x94, 0, 0, &hKey)`.
* **Key evolution, per packet.** Take the **last 16 bytes of the raw packet
  before decryption** as `NewKey` with `n = 16` (or `n` = the packet length when
  shorter); shift key bytes 16..32 left by `n`; copy `NewKey` into 16..16+n. So
  the RC6 key is 32 bytes and a key can never be reused for two packets.
* **Second-stage key.** The client sends WORD `0x0080`, then 0x80 bytes: a random
  20-byte key RSA-encrypted with the server's public key and then encrypted again
  under the *first-stage* key, which does not evolve for this message.
* **Node info.** First 4 bytes are a CRC-32 of the Share image; a mismatch makes
  the peer disconnect. Then wide-character field names and values
  (`f4 01` = 500 for a transfer rate).
* **Cluster info.** One size byte (total cluster bytes / 2), wide-character names
  separated by NUL, terminator `61 00 00 00`.
* **Mode switches.** Start request `ff 05 06`; command-loop entry `01 05 06`.
* **Commands.** Nine. Command 0: an 8-byte size field then `n` bytes with `n` the
  WORD at offset 1. Commands 2/3/4: a 9-byte size field, `r*6` bytes of node info
  (`r` the WORD at offset 0, each node 4 bytes of IP then 2 of port), then `n`
  bytes with `n` the WORD at offset 4. Commands 5/6/7/8 carry no payload.

**The gap: the cipher's parameters.** The deck says "RC6" and shows a 4-byte
block, whereas the RC6 AES submission has a 128-bit (16-byte) block, so Share
uses a variant. Neither the word size, the round count, nor the key-schedule
constants appear in any accessible source — the Nikkei article that carries them
is paywalled and its figures are images. A crate built on a guess at those three
numbers would not interoperate, so `p2pwire-share` is **not** started until an
artefact pins them. Everything above is staged for that step.

## Not a file-sharing protocol, not covered

APPN (SNA peer networking); WebRTC and libp2p (substrates other protocols run on —
a crate wrapping either adds nothing); Soribada (defunct, no documentation survives).

OpenNap, Overnet and FastTrack were listed here as "networks whose clients are
gone" and that reason was wrong: the clients are gone, but the protocols are
implementable from source, and all three now ship (`p2pwire-opennap`,
`p2pwire-overnet`, `p2pwire-fasttrack`). "Nobody runs it" is not "we cannot
describe it".

---

## What each existing crate means for ours

The second column specifies the job rather than vetoing it:

* **`librqbit`** owns BitTorrent as a *client*. Its peer-protocol crate exists, but
  the metainfo and bencode layers are spread across `bendy` and
  `bittorrent-primitives`, and none implement BEP 52's dual v1/v2 hash with strict
  canonical encoding. `p2pwire-bittorrent` is worth building as the strict,
  spec-shaped half a client like `librqbit` could adopt.
* **`soulseek-rs-lib`** is a working client library. A crate that exposes the
  message codec alone is a different artifact — and two independent
  implementations of a reverse-engineered protocol can be diffed against each
  other, which is the only test such a protocol can have.
* **`gnutella`** is one WIP crate; a second implementation is the test of its
  framing.
* **GNUnet, Freenet, Tox, I2P**: the mature implementations are prior art. Our
  crates target the wire format as a separate, testable unit.

The rule that survives the scope change: **adopt what exists where it is better
than ours; build where a standalone protocol layer is missing, or where being
second is the test.** The census is how that is decided from evidence rather than
taste.

---

## Order

1. **`p2pwire-ed3k`** — started 2026-12-08, foundation shipped. Written here and
   not published, per the spec's review request.
2. **`p2pwire-ed2k`** — shipped: hash, part hashes, user hash, links, framing,
   cross-checked against `rhash -E` and against `p2pwire-ed3k`'s §14 derivation.
3. **`p2pwire-bittorrent`** — the strict half: canonical bencode, dual v1/v2
   hashes, the peer handshake, `ut_metadata`.
4. **`p2pwire-dc`** — two public protocols, no crate, live network, two roles.
5. **`p2pwire-soulseek`** — message codec as a standalone, diffable artifact.
6. **`p2pwire-gnutella`** and **`p2pwire-gnutella2`** — overlay-shaped, and a
   second implementation of a WIP framing.
7. **The Japanese networks** (`winny`, `perfectdark`, `share`) and **WinMX** —
   zero implementations exist anywhere.
8. **Syncthing BEP, Tribler, RetroShare, Ares, Filetopia.**
9. **IPFS, Hypercore, Tox, Freenet, I2P, GNUnet, NNTP** — the wire layer of each,
   as a testable unit next to the mature implementations.