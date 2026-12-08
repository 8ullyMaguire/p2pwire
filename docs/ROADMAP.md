# Protocol roadmap

What each protocol crate will contain, where its knowledge will come from, and
what is already known. Status values: `shipped`, `next`, `planned`, `research`.

The ordering is deliberate: protocols whose knowledge is already public go
**after** the ones where that knowledge is scarce, because a public protocol can
be implemented from a spec by anyone, while a private one cannot be implemented
at all without this work.

---

## shipped — `p2pwire-fopnu`

Closed-source client, no protocol documentation. Recovered by measurement:
debugger traces for the key derivation, live packet capture for framing and
search, disassembly for record layout. 3,654 captured KDF calls reproduce
exactly; search frames parse and re-emit byte for byte.

**Known gaps, honestly:** the origin of the 16-byte session seed is not
established (the producing code sits inside a 160,217-byte function the
decompiler refuses, and the path to it is two indirect calls, so the callee
never appears as a named target). Marked `UNVERIFIED` in the crate. This does
not block the library: the KDF and framing are what a peer needs, and both are
measured.

---

## next — `p2pwire-bittorrent`

Sources, in order of authority: BEP 3 (the protocol), BEP 10 (extension
protocol), BEP 52 (v2 / BitTorrent-v2), BEP 9 (metadata exchange), BEP 19
(web seeds for reference).

Contents:

* bencode: encoder and a **strict** decoder — canonical integer encoding, sorted
  dictionary keys on encode, duplicate-key rejection on decode. Duplicate keys
  are how torrent fingerprinting and some client bugs work; a permissive decoder
  hides them.
* metainfo: `info_hash` v1 (SHA-1 over the info dictionary) and v2 (SHA-256 over
  the canonical info dictionary), piece layer, file tree for v2.
* handshake and message framing for the peer wire protocol.
* the extension protocol handshake and `ut_metadata`.

Why here and not first: the knowledge is entirely public and well documented.
The value added is the strictness — canonical encoding, duplicate keys, v1/v2
dual hash, which is where independent implementations diverge and where
interoperability bugs live.

---

## planned — `p2pwire-ed2k`

eDonkey2000 / eMule. The wire is partially documented (eMule's own sources are
public; the protocol has community documentation), but much of the real behaviour
lives in those sources and in packet captures.

Contents: the eD2K TCP message format (opcodes, sizes), the eD2K **server**
protocol, the client-to-client protocol, the obfuscated connection handshake
(RC4 with the client hash), and the eD2K link format (`ed2k://|file|...`).

Note: eD2K's obfuscation uses RC4, which is why an `rc4` module belongs in this
crate and not in `core` — it is not used by any other protocol in the workspace.

---

## planned — `p2pwire-ed3k`

The [ed3k specification](https://github.com/ed3k-protocol/ed3k-spec) is a **draft
(alpha)** for an eD2K successor: protobuf messages over obfuscated QUIC
(ALPN `ed3k/1`), zstd compression, Ed25519 identity with a BLAKE3 node ID,
256 KiB BLAKE3-verified blocks, Kademlia over QUIC, required NAT traversal, and
explicit eD2K coexistence.

Its own text asks that implementations not be published before review through
GitHub issues. **This crate therefore will not be published until that review
happens.** The spec is public domain, so the work can be written and tested here
first; the publish step waits.

This is the one protocol on the list where a crate can be *ahead* of the spec by
being the first independent implementation, which is also why the spec author
wants to see it before it ships.

---

## planned — `p2pwire-gnutella`

Gnutella: the original unstructured overlay. Fully public (the 0.4 and 0.6
protocol drafts are long-standing), and its interest here is that the network
model — ping/pong, query/query-hit, push — is different from everything else in
the workspace: no seeding, no hashing, flooding with TTL.

Contents: the servent message framing, descriptor set, and the query hit
structure. Predominantly an exercise in the *overlay* rather than in file
transfer, which is why it comes after the transfer protocols.

---

## planned — `p2pwire-dc`

Direct Connect / ADC. Two protocols live here and both are public and stable:

* **NMDC** — the original, pipe-delimited, `$Key Value|` style.
* **ADC** — the newer, `B`-prefixed message format with its own escaping rules.

Direct Connect has one genuinely interesting property for a library: the hub is
a separate role from the client, so the crate has to model both directions of
the same protocol.

---

## planned — `p2pwire-soulseek`

Soulseek (the SoulseekQt network). Implementation knowledge comes from the
public reverse-engineering efforts (the `soulseek` and `aioslsk` projects) rather
than from an official spec — there is none. It is on the list because it is
still one of the largest music-sharing networks in operation, and its message
format (length-prefixed with a 4-byte code, then a typed body) is a useful
contrast to the byte-offset framing used by Fopnu and eD2K.

Because the knowledge here is derived rather than primary, the crate's claims
will lean on `Tier::Derived` with a named upstream artifact, and it will be
marked as such in its README.

---

## Cross-protocol modules

Things more than one protocol needs, and where they live:

* **`p2pwire-core`** — evidence tiers and claim validation, hex encoding and
  dumping, address classification (public/private).
* **Piece scheduling and verification** — BitTorrent and ed3k both verify
  fixed-size blocks against a hash; the shared shape belongs in a `p2pwire-blocks`
  crate once the second one exists, not before.
* **Overlay routing** — ed3k uses Kademlia; a `p2pwire-kad` crate is worth
  extracting when it has two consumers, not one.

The rule: extract shared code when the **second** consumer appears, from the two
real implementations, never in advance of one. A shared crate invented before
its second user is a guess with a version number.
