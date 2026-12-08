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
| **Direct Connect (NMDC + ADC)** | alive; DC++ ecosystem | **none** | planned |
| **BitTorrent** | alive, large | `librqbit` 248k dl, `librqbit-peer-protocol` 260k, `bendy` 1.06M, `bittorrent-primitives`, `torrust-bencode`, `bip_dht`, `dht` | planned |
| **Soulseek** | alive | `soulseek-rs-lib 21.0.0`, `soulseek-proto 0.4.1`, `soulseek-client` | planned |
| **Gnutella (0.4/0.6)** | legacy | `gnutella 1.0.0` (WIP, 3.3k dl) | planned |
| **Gnutella2** | small; Shareaza lineage | **none** | planned |
| **RetroShare** | alive, small | **none** | planned |
| **Ares / MANOLITO** | thin | **none** | planned |
| **WinMX PNP** | thin | **none** — no crate of any kind, not even a parser | planned |
| **Perfect Dark** | alive in Japan | **none** | planned |
| **Winny** | legacy, historically important | **none** | planned |
| **Share (P2P)** | legacy, Japanese | **none** | planned |
| **Filetopia** | thin | **none** | planned |
| **Syncthing BEP** | alive, large | **none for the protocol**; `syncthing 0.6.0` talks to its REST API | planned |
| **Tribler** | alive | **none** | planned |
| **GNUnet FS** | alive | FFI bindings only (`gnunet`, `gnunet-sys`) | planned |
| **IPFS** | alive, large | `ipfs-api` 418k dl, and libp2p itself | planned |
| **Hypercore** | alive | `hypercore 0.17`, `hypercore-protocol`, `hypercore_handshake` | planned |
| **Tox** | alive | `tox`, `tox_packet`, `tox_crypto` | planned |
| **Freenet / Hyphanet** | alive | `freenet 0.2.174`, `freenet-scaffold`, `freenet-crypto` | planned |
| **I2P** | alive | `i2p_client` 41k dl | planned |
| **NNTP / Usenet** | alive (store-and-forward) | `nntp`, `nzb-nntp`, `yencoding`, `pesto-poster` | planned |

## Not a file-sharing protocol, not covered

APPN (SNA peer networking); WebRTC and libp2p (substrates other protocols run on —
a crate wrapping either adds nothing); OpenNap, Overnet, FastTrack (networks whose
clients are gone); Soribada (defunct, no documentation survives).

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
