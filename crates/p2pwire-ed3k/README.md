# p2pwire-ed3k

ed3k wire version 1, implemented from the specification — the first independent
implementation of the protocol anywhere.

**Not published.** The spec (draft alpha) asks that implementations not be
published before review through GitHub issues. `publish = false` in the manifest
enforces that; `cargo publish` refuses with
`` `package.publish` must be set to `true` ``.

Spec: <https://github.com/ed3k-protocol/ed3k-spec> (public domain).

## What is implemented

| module | spec | what it does |
| --- | --- | --- |
| `hash` | §0 | `H(ctx, data)` = BLAKE3 derive-key mode, plus the 128-bit truncation and the extended output |
| `identity` | §6.1, §6.3, §14.2 | node ID from the Ed25519 key; routing ID (top 21 bits from CRC32C of the masked address, low 107 from the key); the derived eD2K user hash |
| `obfs` | §4.3 | the `quic-obfs` datagram: `salt(8) ‖ mask(magic ‖ kp ‖ pad ‖ body)`, four kinds, per-direction keystream, the partial mask `DATA` uses |
| `tree` | §12.4 | the BLAKE3 file tree: block chaining values at their file chunk counter, `parent`, and the proof walk back to the root |

Not implemented: protobuf framing (§5), Kad (§10), NAT traversal (§9), the
transfer state machine (§12). `tests/claims.rs` marks those `Tier::Unverified`.

## Evidence

The crate is checked against the spec's own vectors (`tests/vectors-v1.md`,
1,915 lines), not against a reading of the prose:

* all four routing-ID rows of §6.3, including the IPv6 mask;
* the spec's worked routing ID `5a3cef4479e97358c9d31741900a90ae`;
* all three obfuscation keystreams, plus **five whole datagrams** — `HANDSHAKE`,
  both `FRAGMENT`s, `DATA` and `PROBE` — reproduced byte for byte;
* the `DATA` partial-mask rule: 71 of 87 bytes masked, the last 16 the packet's own;
* the five-block tree, the six- and seven-block variants with their carried-up
  tails, and every documented proof;
* **every range of every block count from 1 to 7** walks back to the root, and a
  corrupted sibling or chaining value does not.

38 unit tests plus the evidence-rule test.

## Mutation check

Eighteen mutations were run against the suite while it was written; each one that
survived exposed a test that could not tell two behaviours apart, and was fixed by
adding the case that distinguishes them. Examples: an OR-splice instead of a mask
in the routing-ID byte, which needed a key whose low bits are not a superset of the
CRC's; the IPv6 byte masks, which needed an address with the relevant bits set.

Two functions were **deleted** rather than tested (`root_of_cvs` and a level helper)
once it was clear nothing called them — dead code with tests is not coverage.
