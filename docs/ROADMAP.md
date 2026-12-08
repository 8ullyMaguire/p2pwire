# Protocol roadmap

> **Rewritten 2026-12-08 twice, both times because a measurement beat an opinion.**
> First pass ordered crates by how interesting each protocol is. Second pass read
> the registry and dropped anything already covered. Third pass is the owner's
> scope decision: **every protocol in the census gets a crate**, including the ones
> with existing Rust implementations — a second implementation is how a wire format
> gets tested against something other than itself. `docs/PROTOCOLS.md` is the
> census; this file is the scope of each crate.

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

## next — `p2pwire-ed2k`

**The largest gap in the census.** A live network (eMule maintained, aMule active)
with no interoperable Rust crate: `ed2k 1.0.1` is the hash function only, and
`shaul-ed2k` parses links and wraps a download engine. Neither implements the wire.

Sources: eMule's public C++ sources, community documentation, and captures against
a live client — the method that produced `p2pwire-fopnu`.

Contents: the TCP message format (opcode + size) and client-to-client messages; the
**server** protocol (servers are a role, not a peer); the obfuscated handshake (RC4
with the client hash — RC4 appears nowhere else here, so it lives in this crate);
the eD2K hash (MD4-based tree hash over 9,728,000-byte parts) and `ed2k://` links.

This crate also has a consumer immediately: `p2pwire-ed3k`'s §14 forces a client to
interoperate with eD2K, so the eD2K hash and user-hash derivation must agree across
the two crates. That cross-check is a real test for both.

---

## planned — `p2pwire-dc`

No NMDC crate and no ADC crate exist, on a live network, with both protocols
publicly specified.

* **NMDC** — the original, pipe-delimited `$Key Value|` form.
* **ADC** — the newer `B`-prefixed format with its own escaping rules.

One crate, **two roles**: a hub speaks the same protocol from the other side, so the
crate models both directions rather than a client half with a hub-shaped hole.

---

## planned — `p2pwire-bittorrent`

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
