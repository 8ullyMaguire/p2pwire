# Protocol census

Every file-sharing protocol I could find, with two measurements per protocol:

* **is it alive** — does a network still have users, and is there a client that
  still works;
* **is there already a Rust crate** — because a crate that exists is a crate we
  should adopt, not rebuild.

The second column changes the plan more than the first. A protocol with a good
crate is not a project; it is a dependency.

Measurement date: 2026-12-08. The crate data is from the crates.io API
(`/api/v1/crates?q=<protocol>`), download counts included; re-run the query
before trusting the numbers. Liveness is a judgement from client release
activity and is marked where I did not verify it.

---

## The gap: alive, and nothing on crates.io

These are the reason the workspace exists. Ranked by how much a library is worth.

| protocol | network | existing Rust crate | notes |
| --- | --- | --- | --- |
| **eD2K / eDonkey2000** | alive; eMule still maintained, aMule active | **none for the wire.** `ed2k 1.0.1` (5.9k dl) is *the hash function only*; `shaul-ed2k` (104 dl) parses links and downloads — it wraps an engine, it is not a protocol crate | The largest gap in the entire census. A widely-used network with ~20 years of history and no interoperable Rust implementation of its messages. |
| **Direct Connect (NMDC + ADC)** | alive; DC++ ecosystem, many hubs | **none.** No NMDC crate, no ADC crate | Two protocols in one crate, a public ADC spec, and a hub role that is distinct from the client role. |
| **RetroShare** | alive; small but maintained | **none** | Friend-to-friend, not swarm. Different topology from everything else here. |
| **Gnutella2 (G2)** | small; Shareaza lineage | **none** | Distinct from Gnutella — different framing, different descriptors. |
| **Ares / MANOLITO** | thin, but clients still run | **none** | |
| **WinMX PNP** | thin | **none** — the only protocol in the census with *zero* crates of any kind, not even a parser | |
| **Perfect Dark** | alive in Japan | **none** | Encrypted shared storage between peers, no direct peer-to-peer transfer — architecturally unlike anything else here. |
| **Winny** | legacy, historically important | **none** | The network that produced the first big P2P worm epidemic; its design is studied and implemented almost nowhere. |
| **Share (P2P)** | legacy, Japanese | **none** | Winny's successor, with a hash-based cluster model. |
| **Filetopia** | thin | **none** | |
| **Syncthing BEP** | alive, large | **none for the protocol.** `syncthing 0.6.0` (8.9k dl) is a *controller for the Syncthing REST API*, not an implementation of Block Exchange Protocol | File sync rather than media sharing, but the spec is public and complete, which makes it cheap. |
| **Tribler** | alive | **none** | BitTorrent plus onion routing and a torrent-discovery overlay. |
| **GNUnet FS** | alive | **bindings only** — `gnunet 0.0.15`, `gnunet-sys`, all FFI to the C library | A pure-Rust implementation would be a different project; the bindings exist and are the right thing to use. |

## Covered: a crate already exists

| protocol | crate | verdict |
| --- | --- | --- |
| **BitTorrent** | `librqbit 9.1.0` (248k dl), `librqbit-peer-protocol` (260k), `bittorrent-primitives` (65k), `bendy` (1.06M dl), `torrust-bencode` (53k), `bip_dht`, `dht` | **Saturated. Do not build `p2pwire-bittorrent`.** My earlier roadmap put this first; that was wrong. This workspace's own rule — look for the one that exists before building one — applies to us. |
| **Soulseek** | `soulseek-rs-lib 21.0.0`, `soulseek-proto 0.4.1`, `soulseek-client 0.4.0` | Covered. Contribute or adopt; do not duplicate. |
| **IPFS** | `ipfs-api` (418k dl), and libp2p itself | Covered. IPFS is a client of libp2p, not a protocol to reimplement. |
| **Hypercore** | `hypercore 0.17`, `hypercore-protocol 0.8.0`, `hypercore_handshake` | Covered. |
| **Tox** | `tox`, `tox_packet`, `tox_crypto` | Covered. |
| **Freenet / Hyphanet** | `freenet 0.2.174` (32k dl), `freenet-scaffold`, `freenet-crypto` | Covered — and actively developed. |
| **NNTP / Usenet** | `nntp`, `nzb-nntp`, `yencoding`, `pesto-poster` | Covered (Usenet is store-and-forward, not p2p, anyway). |
| **I2P** | `i2p_client` (41k dl), `i2p` | Covered — transport, not a file-sharing protocol. |
| **Gnutella (0.4/0.6)** | `gnutella 1.0.0` (3.3k dl, described by its author as WIP) | One thin crate. Contribute to it or supersede it; do not start a third. |

## Rejected: not what this workspace is for

| protocol | why not |
| --- | --- |
| APPN | SNA peer networking, not file sharing. |
| OpenNap, Overnet, FastTrack | Effectively dead networks; the clients that used them are gone. |
| WebRTC, libp2p | Transports and substrates, not file-sharing protocols. A `p2pwire` crate wrapping either would add nothing. |
| Soribada | Defunct, and no protocol documentation survives. |

---

## What this means for the order

The previous roadmap ordered crates by "how interesting the protocol is". That
was wrong in one place and unmeasured everywhere.

The order that follows from the table above:

1. **`p2pwire-ed2k`** — the largest gap, on a live network, with a public
   reference implementation (eMule) to measure against. Nothing to adopt.
2. **`p2pwire-dc`** — two public protocols, no crate, live network.
3. **`p2pwire-ed3k`** — written here, published only after the spec's review
   request is honoured. This one can be *first*, which no other crate can claim.
4. **`p2pwire-gnutella`** — contribute to the existing WIP crate rather than
   starting a competing one.
5. **The Japanese networks** (`p2pwire-winny`, `p2pwire-perfectdark`,
   `p2pwire-share`) — zero code exists anywhere, in any language, for the modern
   ones. Highest knowledge value, lowest user count.
6. **`p2pwire-syncthing`** — cheap, public spec, no protocol crate.
7. ~~`p2pwire-bittorrent`~~ — **dropped.** `librqbit` owns this. If a
   BitTorrent-shaped need appears, depend on it.
8. ~~`p2pwire-soulseek`~~ — **dropped.** `soulseek-rs-lib` owns this.

The rule the census enforces: a protocol gets a crate only when the answer to
"does one already exist" is *no*, and the answer is checked against the registry
rather than assumed.
