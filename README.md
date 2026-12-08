# p2pwire

Interoperable pieces of peer-to-peer file-sharing protocols, as Rust crates.

[![crates](https://img.shields.io/badge/crates-p2pwire--core%20%7C%20p2pwire--fixtures%20%7C%20p2pwire--fopnu-blue)](#crates)
[![license](https://img.shields.io/badge/license-AGPL--3.0--or--later-blue)](LICENSE)
[![tests](https://img.shields.io/badge/tests-61%20passing-brightgreen)](crates/p2pwire-fopnu/tests/published.rs)

p2pwire is a workspace of small, independently usable crates built from
**measurement**: packet captures, disassembly, debugger traces and live exchanges
against real clients. It exists so that the next person writing a BitTorrent,
eD2K, Fopnu, Gnutella, DC++ or Soulseek client does not have to start from a
blank page, a stale wiki, and a packet analiser.

The workspace is not a client. It is the layer under a client: framing, key
derivation, query encoding, file metadata, and the parts of a protocol that are
tedious to re-derive and easy to get subtly wrong.

## The rule that governs every crate

> Every claim names the capture, decompilation, hook output, live exchange or
> side-by-side launch that proves it. Anything unmeasured is written
> `UNVERIFIED`.

This is enforced, not aspirational. `p2pwire-core` exposes

```rust
Claim::new("fopnu.cipher", "the record cipher is AES-128-CTR", Tier::Measured)
    .with(Evidence::probe("spawn-prove: nid=904 NID_aes_128_ctr key_len=16"))
```

and `Claim::validate()` rejects a `Measured` or `Derived` claim that names no
artifact, and rejects an `Unverified` claim that pretends to name one. Retracted
claims are kept, marked `Tier::Retracted`, with the measurement that killed them
— deleting a wrong claim loses the information that it was ever believed, which
is the most expensive part of a protocol reverse-engineering effort.

Each protocol crate ships a test that runs this rule over its own claims, so the
crate cannot drift away from its evidence without going red.

## Crates

| crate | what it is | state |
| --- | --- | --- |
| `p2pwire-core` | evidence tiers, claim validation, hex helpers | usable |
| `p2pwire-fixtures` | capture redaction (RFC 5737 addresses, printable-run masking) | usable |
| `p2pwire-fopnu` | Fopnu v1.68 datagram format, recovered by measurement | usable |

Planned, in this order: `p2pwire-ed2k`, `p2pwire-dc`, `p2pwire-ed3k`,
`p2pwire-gnutella`, then the Japanese networks (Winny, Perfect Dark, Share) and
Syncthing's BEP.

The order comes from a **registry census**, not from a wish list:
[docs/PROTOCOLS.md](docs/PROTOCOLS.md) lists every file-sharing protocol that
exists, whether its network is still alive, and whether a Rust crate already
covers it. Two protocols I had planned to build — BitTorrent and Soulseek — turned
out to be owned by `librqbit` and `soulseek-rs-lib`, so they were dropped. What is
left is the gap: eD2K and Direct Connect have **no protocol crate at all**.
[docs/ROADMAP.md](docs/ROADMAP.md) has each crate's scope and sources.

Contributions follow one rule and a fixtures policy; see
[CONTRIBUTING.md](CONTRIBUTING.md).

## Why Fopnu first

Fopnu is a closed-source, actively developed client with no public protocol
documentation. Everything in `p2pwire-fopnu` was recovered by running the real
Linux binary under a debugger, capturing its UDP traffic, and reading the
disassembly. It is the hardest case in the workspace, and the one where a
library is worth the most: nobody can look it up.

The crate contains:

* **`cipher`** — the per-direction key derivation (`SHA3-256(input)[0:16] XOR
  SHA3-256(input)[16:32]`, stateless) and the AES-128-CTR record cipher.
* **`frame`** — the datagram layout: 4-byte cleartext nonce, one opaque cipher
  byte, then the body.
* **`search`** — the search frame, both extension forms (`a3` and `a4`), with the
  measured marker, counters, foot and tail.
* **`fileinfo`**, **`response`**, **`classify`**, **`template`**, **`transfer`** —
  file metadata records, result strings, datagram classification, the marker
  template matcher, and the transfer piece schedule.

All of it is checked against 3,654 captured KDF calls that must reproduce
exactly, and against a synthetic search corpus generated from the measured
layout — the real queries are two people's search terms and are not published.

## What is deliberately not here

* **Identities, addresses, file names, user names.** Captures are redacted by
  `p2pwire-fixtures` before they enter this repository: IPv4 literals are
  rewritten into the RFC 5737 documentation ranges with their ports preserved,
  and printable runs inside plaintext buffers are masked. Key material is never
  masked, because a 16-byte key legitimately contains printable bytes and
  overwriting them destroys the record.
* **Credentials and private keys.** No token, seed, or identity file is
  published.
* **Claims we could not measure.** They are written `UNVERIFIED` in the source
  and carry no evidence, which `validate()` enforces.

## Using a crate

```toml
[dependencies]
p2pwire-fopnu = "0.1"
```

**License note:** these crates are AGPL-3.0-or-later. That is a deliberate
choice: the protocol knowledge here was recovered by measurement, and the AGPL
keeps improvements to that recovery open. If you need a different license for a
compatible product, open an issue — the goal is interoperability, not restriction.

```rust
use p2pwire_fopnu::cipher::derive_key_from_bytes;
use p2pwire_fopnu::frame::Datagram;

let key = derive_key_from_bytes(&input);      // 20-byte input -> 16-byte key
let dg = Datagram::parse(&packet).unwrap();
let plaintext = dg.open(&key);
```

## The redaction tool

`p2pwire-fixtures` ships a `redact` binary, so a capture can be made publishable
without a second tool:

```
cargo run -p p2pwire-fixtures --bin redact -- capture.jsonl public.jsonl
```

It reports how many addresses and name runs it rewrote. A capture with names in
it that reports zero name runs is a bug in the redactor, not a clean capture —
that exact bug (a doubled quote in the field name, which made every field lookup
fail silently) is pinned by a regression test.

## Building

```
cargo test
```

Rust 1.85 or newer. No unsafe code, no network access in tests.

## License

AGPL-3.0-or-later. See `LICENSE`.
