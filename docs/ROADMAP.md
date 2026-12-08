# Protocol roadmap

> **Corrected 2026-12-08 after a registry census.** This order was first written
> from memory and it put BitTorrent first. The census (`docs/PROTOCOLS.md`) found
> that `librqbit` already owns BitTorrent on crates.io and `soulseek-rs-lib` owns
> Soulseek, while **eD2K and Direct Connect have no protocol crate at all**. Those
> two moved to the front; BitTorrent and Soulseek were dropped. The census is the
> source of truth for ordering; this file explains the scope of each crate.

A crate is worth building when the answer to *"does one already exist"* is no,
and the answer is checked against the registry rather than assumed. That is the
same rule this workspace applies to protocol components, turned on itself.

---

## shipped — `p2pwire-fopnu`

Closed-source client, no protocol documentation. Recovered by measurement:
debugger traces for the key derivation, live packet capture for framing and
search, disassembly for record layout. 3,654 captured KDF calls reproduce
exactly; search frames parse and re-emit byte for byte.

**Known gaps, honestly:** the origin of the 16-byte session seed is not
established — the producing code sits inside a 160,217-byte function the
decompiler refuses, and the path to it is two indirect calls, so the callee never
appears as a named target. Marked `UNVERIFIED` in the crate. This does not block
the library: the KDF and framing are what a peer needs, and both are measured.

---

## next — `p2pwire-ed2k`

**The largest gap in the census.** A live network (eMule maintained, aMule
active) with no interoperable Rust crate: `ed2k 1.0.1` is the hash function only,
and `shaul-ed2k` parses links and wraps a download engine. Neither implements the
wire.

Sources: eMule's public C++ sources, community protocol documentation, and our
own captures against a live client — the method that produced `p2pwire-fopnu`.

Contents:

* the eD2K TCP message format (opcode + size) and the client-to-client messages;
* the **server** protocol — servers are a role, not a peer, and the crate has to
  model that;
* the obfuscated handshake: RC4 with the client hash. RC4 appears nowhere else in
  this workspace, so it lives in this crate and not in `core`;
* the eD2K hash — an MD4-based tree hash over 9,728,000-byte parts — and the
  `ed2k://` link format.

Tests will follow the Fopnu pattern: a captured corpus that must reproduce
exactly, plus fixtures the parser must reject.

---

## planned — `p2pwire-dc`

**Second-largest gap**: no NMDC crate and no ADC crate exist, on a live network,
with both protocols publicly specified.

* **NMDC** — the original, pipe-delimited `$Key Value|` form.
* **ADC** — the newer `B`-prefixed message format with its own escaping rules.

One crate, **two roles**: a hub speaks the same protocol from the other side of
the connection, so the crate must model both directions rather than a client half
with a hub-shaped hole in it.

---

## planned — `p2pwire-ed3k`

The [ed3k specification](https://github.com/ed3k-protocol/ed3k-spec) is a **draft
(alpha)**: protobuf over obfuscated QUIC (ALPN `ed3k/1`), zstd, Ed25519 identity
with a BLAKE3 node ID, 256 KiB BLAKE3-verified blocks, Kademlia over QUIC,
required NAT traversal, explicit eD2K coexistence.

Its own text asks that implementations not be published before review through
GitHub issues. **The crate therefore will not be published until that review
happens.** The spec is public domain, so the work can be written and tested here
first; the publish step waits, and the review issue gets opened early rather than
at the end.

This is the only crate that can be *first*: for every other protocol here,
something already exists somewhere in the world.

---

## planned — `p2pwire-gnutella`

One thin WIP crate exists (`gnutella 1.0.0`, 3.3k downloads, described by its
author as WIP). The right move is to contribute to it or supersede it with a
reason — not to start a competing third.

If built here: servent framing, descriptor set, query/query-hit, push. Its
interest is the **overlay**, not the transfer: flooding with a TTL, no seeding,
no hashing.

---

## planned — the Japanese networks

`p2pwire-winny`, `p2pwire-perfectdark`, `p2pwire-share`.

Zero implementations exist anywhere, in any language, for the modern ones —
WinMX is the only protocol in the census with *no* crate of any kind, not even a
parser. Highest knowledge value, lowest user count: these are the crates that
exist because nobody else will write them.

Perfect Dark is architecturally unlike everything else here — peers exchange
encrypted shared storage rather than transferring files directly — which is
exactly the kind of design worth having a readable implementation of.

---

## planned — `p2pwire-syncthing`

Syncthing's **Block Exchange Protocol** is publicly and completely specified, and
no protocol crate exists (`syncthing 0.6.0` controls the REST API; it does not
speak BEP). File *sync* rather than media sharing, but the spec quality makes it
the cheapest crate on this list.

---

## dropped — `p2pwire-bittorrent`

**Dropped 2026-12-08.** `librqbit` (248k downloads) ships the client and
`librqbit-peer-protocol` (260k) ships the wire; `bendy` (1.06M) owns bencode,
`bittorrent-primitives` and `torrust-bencode` cover the primitives, and `bip_dht`
and `dht` cover the DHT. There is no gap to fill. If a BitTorrent-shaped need
appears, depend on `librqbit`.

## dropped — `p2pwire-soulseek`

**Dropped 2026-12-08.** `soulseek-rs-lib 21.0.0` and `soulseek-proto` exist and
are maintained. Contribute or adopt; do not duplicate.

---

## Cross-protocol modules

* **`p2pwire-core`** — evidence tiers and claim validation, hex encoding and
  dumping, address classification.
* **Piece scheduling and verification** — eD2K and ed3k both verify fixed-size
  blocks against a hash; a `p2pwire-blocks` crate becomes worth extracting when
  the second one exists, not before.
* **Overlay routing** — ed3k uses Kademlia; `kademlia-dht` and
  `kademlia_routing_table` already exist on crates.io, so a `p2pwire-kad` crate
  would have to justify itself against them.

The rule: extract shared code when the **second** consumer appears, from two real
implementations, never in advance of one. A shared crate invented before its
second user is a guess with a version number.
