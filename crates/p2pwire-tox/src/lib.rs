//! Tox: NaCl `crypto_box` over a DHT, with a plaintext framing layer on top.
//!
//! The pieces this crate implements, all pinned to the TokTok spec
//! (`github.com/TokTok/spec`, `spec.md`) and cross-checked against libsodium 1.0.22 —
//! which is not merely a convenient library but the one the spec names by function:
//! `crypto_box_keypair`, `crypto_scalarmult_base`, `crypto_box_beforenm`,
//! `crypto_box_afternm`.
//!
//! # The one place the spec and the reference implementation disagree
//!
//! **Nonce increment.** The spec says: "A nonce is incremented by interpreting it as a
//! Big Endian number and adding 1." libsodium's `sodium_increment` does the *opposite* —
//! it is little-endian, incrementing byte 0 first. c-toxcore does not call it; it has its
//! own `increment_nonce_number`, which walks `for (i = NONCEBYTES; i != 0; --i)` and so
//! carries from byte 23 backwards, i.e. big-endian, matching the spec.
//!
//! So `increment` here is big-endian, following the spec and c-toxcore, and **not**
//! `sodium_increment`. The two disagree on every nonce that has a carry, which is why
//! `tests/against_libsodium.rs` pins both behaviours side by side and labels the libsodium
//! one as the thing this crate must not do.
//!
//! # What is a packet
//!
//! A Protocol Packet is one packet-kind byte and a payload. DHT packets are
//! `[32-byte sender public key][24-byte nonce][ciphertext]`, and the ciphertext is the
//! NaCl `crypto_box` of `[payload][8-byte request id]`.

pub mod crypto;

pub use crypto::{CombinedKey, KeyPair, Nonce, PublicKey, SecretKey, ToxError};

/// Packet kinds, exhaustively from the spec's own table.
pub mod kind {
    pub const PING_REQUEST: u8 = 0x00;
    pub const PING_RESPONSE: u8 = 0x01;
    pub const NODES_REQUEST: u8 = 0x02;
    pub const NODES_RESPONSE: u8 = 0x04;
    pub const COOKIE_REQUEST: u8 = 0x18;
    pub const COOKIE_RESPONSE: u8 = 0x19;
    pub const CRYPTO_HANDSHAKE: u8 = 0x1a;
    pub const CRYPTO_DATA: u8 = 0x1b;
    pub const DHT_REQUEST: u8 = 0x20;
    pub const LAN_DISCOVERY: u8 = 0x21;
    pub const ONION_REQUEST_0: u8 = 0x80;
    pub const ONION_REQUEST_1: u8 = 0x81;
    pub const ONION_REQUEST_2: u8 = 0x82;
    pub const ANNOUNCE_REQUEST: u8 = 0x83;
    pub const ANNOUNCE_RESPONSE: u8 = 0x84;
    pub const ONION_DATA_REQUEST: u8 = 0x85;
    pub const ONION_DATA_RESPONSE: u8 = 0x86;
    pub const ONION_RESPONSE_3: u8 = 0x8c;
    pub const ONION_RESPONSE_2: u8 = 0x8d;
    pub const ONION_RESPONSE_1: u8 = 0x8e;
    pub const BOOTSTRAP_INFO: u8 = 0xf0;

    /// The spec's table, for a test that checks nothing was invented or forgotten.
    pub const ALL: &[(u8, &str)] = &[
        (PING_REQUEST, "Ping Request"),
        (PING_RESPONSE, "Ping Response"),
        (NODES_REQUEST, "Nodes Request"),
        (NODES_RESPONSE, "Nodes Response"),
        (COOKIE_REQUEST, "Cookie Request"),
        (COOKIE_RESPONSE, "Cookie Response"),
        (CRYPTO_HANDSHAKE, "Crypto Handshake"),
        (CRYPTO_DATA, "Crypto Data"),
        (DHT_REQUEST, "DHT Request"),
        (LAN_DISCOVERY, "LAN Discovery"),
        (ONION_REQUEST_0, "Onion Request 0"),
        (ONION_REQUEST_1, "Onion Request 1"),
        (ONION_REQUEST_2, "Onion Request 2"),
        (ANNOUNCE_REQUEST, "Announce Request"),
        (ANNOUNCE_RESPONSE, "Announce Response"),
        (ONION_DATA_REQUEST, "Onion Data Request"),
        (ONION_DATA_RESPONSE, "Onion Data Response"),
        (ONION_RESPONSE_3, "Onion Response 3"),
        (ONION_RESPONSE_2, "Onion Response 2"),
        (ONION_RESPONSE_1, "Onion Response 1"),
        (BOOTSTRAP_INFO, "Bootstrap Info"),
    ];
}

/// Transport protocols: the spec's single bit, 0 for UDP and 1 for TCP.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Udp,
    Tcp,
}

impl Transport {
    /// The bit, as it sits in the packed node's first byte.
    pub fn bit(self) -> u8 {
        match self {
            Transport::Udp => 0,
            Transport::Tcp => 1,
        }
    }

    /// The spec's "IP Type" values, which are the address family plus 128 for TCP.
    pub fn ip_type(self, v6: bool) -> u8 {
        let family = if v6 { 10 } else { 2 };
        family | (self.bit() << 7)
    }
}

/// A host address, IPv4 or IPv6.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostAddress {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl HostAddress {
    /// The address family number the spec uses: 2 for IPv4, 10 for IPv6.
    pub fn family(&self) -> u8 {
        match self {
            HostAddress::V4(_) => 2,
            HostAddress::V6(_) => 10,
        }
    }

    /// The address bytes.
    pub fn bytes(&self) -> &[u8] {
        match self {
            HostAddress::V4(b) => b,
            HostAddress::V6(b) => b,
        }
    }
}

/// A node's contact information: transport, address, port and DHT public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeInfo {
    pub transport: Transport,
    pub address: HostAddress,
    pub port: u16,
    pub public_key: [u8; 32],
}

impl NodeInfo {
    /// The packed node format's length: 1 + 4|16 + 2 + 32.
    pub fn packed_len(&self) -> usize {
        1 + self.address.bytes().len() + 2 + 32
    }

    /// Encode in packed node format.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.packed_len());
        // The first byte is the transport bit with the address family in the low 7 bits.
        out.push((self.transport.bit() << 7) | (self.address.family() & 0x7f));
        out.extend_from_slice(self.address.bytes());
        out.extend_from_slice(&self.port.to_be_bytes());
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Decode one packed node from the front of `buf`, returning it and the bytes used.
    pub fn parse(buf: &[u8]) -> Result<(NodeInfo, usize), ToxError> {
        let Some(&ip_type) = buf.first() else {
            return Err(ToxError::Truncated);
        };
        let transport = if ip_type & 0x80 != 0 {
            Transport::Tcp
        } else {
            Transport::Udp
        };
        // Only the low 7 bits are the family; the transport bit is not part of it.
        let family = ip_type & 0x7f;
        let (address, addr_len) = match family {
            2 => {
                let Some(b) = buf.get(1..5) else {
                    return Err(ToxError::Truncated);
                };
                let mut a = [0u8; 4];
                a.copy_from_slice(b);
                (HostAddress::V4(a), 4)
            }
            10 => {
                let Some(b) = buf.get(1..17) else {
                    return Err(ToxError::Truncated);
                };
                let mut a = [0u8; 16];
                a.copy_from_slice(b);
                (HostAddress::V6(a), 16)
            }
            other => return Err(ToxError::BadAddressFamily(other)),
        };
        let port_at = 1 + addr_len;
        let Some(p) = buf.get(port_at..port_at + 2) else {
            return Err(ToxError::Truncated);
        };
        let port = u16::from_be_bytes([p[0], p[1]]);
        let key_at = port_at + 2;
        let Some(k) = buf.get(key_at..key_at + 32) else {
            return Err(ToxError::Truncated);
        };
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(k);
        Ok((
            NodeInfo {
                transport,
                address,
                port,
                public_key,
            },
            key_at + 32,
        ))
    }

    /// Decode a run of packed nodes, as a Nodes Response carries.
    pub fn parse_all(buf: &[u8]) -> Result<Vec<NodeInfo>, ToxError> {
        let mut out = Vec::new();
        let mut at = 0;
        while at < buf.len() {
            let (n, used) = NodeInfo::parse(&buf[at..])?;
            out.push(n);
            at += used;
        }
        Ok(out)
    }
}

/// A Protocol Packet: one kind byte and a payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Packet {
    pub kind: u8,
    pub payload: Vec<u8>,
}

impl Packet {
    pub fn new(kind: u8, payload: Vec<u8>) -> Packet {
        Packet { kind, payload }
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.payload.len());
        out.push(self.kind);
        out.extend_from_slice(&self.payload);
        out
    }

    /// Parse one packet. There is no length field at this layer: the transport's datagram
    /// or stream framing supplies the boundary.
    pub fn parse(buf: &[u8]) -> Result<Packet, ToxError> {
        let Some((&kind, payload)) = buf.split_first() else {
            return Err(ToxError::Truncated);
        };
        Ok(Packet {
            kind,
            payload: payload.to_vec(),
        })
    }
}

/// An encrypted DHT packet: sender key, nonce, ciphertext.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DhtPacket {
    pub sender_key: [u8; 32],
    pub nonce: [u8; 24],
    /// The ciphertext, which is the plaintext plus NaCl's 16-byte MAC.
    pub ciphertext: Vec<u8>,
}

impl DhtPacket {
    /// The header is 32 + 24 = 56 bytes, and the ciphertext is at least the 16-byte MAC.
    pub const HEADER: usize = 32 + 24;
    /// The MAC's length, which is the minimum ciphertext.
    pub const MAC: usize = 16;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEADER + self.ciphertext.len());
        out.extend_from_slice(&self.sender_key);
        out.extend_from_slice(&self.nonce);
        out.extend_from_slice(&self.ciphertext);
        out
    }

    pub fn parse(buf: &[u8]) -> Result<DhtPacket, ToxError> {
        if buf.len() < Self::HEADER + Self::MAC {
            return Err(ToxError::Truncated);
        }
        let mut sender_key = [0u8; 32];
        sender_key.copy_from_slice(&buf[0..32]);
        let mut nonce = [0u8; 24];
        nonce.copy_from_slice(&buf[32..56]);
        Ok(DhtPacket {
            sender_key,
            nonce,
            ciphertext: buf[Self::HEADER..].to_vec(),
        })
    }
}

/// An RPC payload: the service's payload, then an 8-byte big-endian request id.
///
/// The request id goes **last**, which is unusual and easy to get wrong: the spec's table
/// lists the payload first and the id second.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rpc {
    pub payload: Vec<u8>,
    pub request_id: u64,
}

impl Rpc {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(self.payload.len() + 8);
        out.extend_from_slice(&self.payload);
        out.extend_from_slice(&self.request_id.to_be_bytes());
        out
    }

    pub fn parse(buf: &[u8]) -> Result<Rpc, ToxError> {
        if buf.len() < 8 {
            return Err(ToxError::Truncated);
        }
        let split = buf.len() - 8;
        let mut id = [0u8; 8];
        id.copy_from_slice(&buf[split..]);
        Ok(Rpc {
            payload: buf[..split].to_vec(),
            request_id: u64::from_be_bytes(id),
        })
    }
}

/// The one-byte ping discriminator.
///
/// Its whole reason to exist: the DHT uses the same symmetric key in both directions, so
/// without it an encrypted Ping Request would *be* a valid encrypted Ping Response and a
/// peer could reflect a request back at its sender without decrypting anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PingFlag {
    Request,
    Response,
}

impl PingFlag {
    pub fn byte(self) -> u8 {
        match self {
            PingFlag::Request => 0x00,
            PingFlag::Response => 0x01,
        }
    }

    pub fn parse(b: u8) -> Result<PingFlag, ToxError> {
        match b {
            0x00 => Ok(PingFlag::Request),
            0x01 => Ok(PingFlag::Response),
            other => Err(ToxError::BadPingFlag(other)),
        }
    }
}

/// A Nodes Response body: a count and up to four packed nodes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodesResponse {
    /// The wire carries the count as one byte, and the spec caps it at 4.
    pub count: u8,
    pub nodes: Vec<NodeInfo>,
}

/// The maximum nodes a Nodes Response may carry.
pub const MAX_NODES: usize = 4;

impl NodesResponse {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(1 + self.nodes.len() * 39);
        out.push(self.count);
        for n in &self.nodes {
            out.extend_from_slice(&n.encode());
        }
        out
    }

    /// Parse, insisting that the declared count matches what was actually present.
    ///
    /// The spec gives the count its own byte and then the nodes; a reader that trusts the
    /// count over the bytes (or the reverse) either drops nodes or reads past the end.
    pub fn parse(buf: &[u8]) -> Result<NodesResponse, ToxError> {
        let Some(&count) = buf.first() else {
            return Err(ToxError::Truncated);
        };
        if count as usize > MAX_NODES {
            return Err(ToxError::TooManyNodes(count as usize));
        }
        let nodes = NodeInfo::parse_all(&buf[1..])?;
        if nodes.len() != count as usize {
            return Err(ToxError::NodeCountMismatch {
                declared: count as usize,
                found: nodes.len(),
            });
        }
        Ok(NodesResponse { count, nodes })
    }
}

/// A DHT Bootstrap Info request is 78 bytes total and only the first matters.
///
/// The spec: "The request is simply a packet of length 78 bytes where the first byte is
/// 0xf0. The other bytes are ignored." So a request with trailing garbage is still a valid
/// request, but one that is the wrong length is not.
pub const BOOTSTRAP_REQUEST_LEN: usize = 78;

impl Packet {
    /// Whether this packet is a well-formed Bootstrap Info request.
    pub fn is_bootstrap_request(&self) -> bool {
        self.kind == kind::BOOTSTRAP_INFO && 1 + self.payload.len() == BOOTSTRAP_REQUEST_LEN
    }
}

/// A Bootstrap Info response: a 4-byte version and a 256-byte message of the day.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BootstrapInfo {
    pub version: u32,
    pub motd: [u8; 256],
}

impl BootstrapInfo {
    pub const LEN: usize = 4 + 256;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::LEN);
        out.extend_from_slice(&self.version.to_be_bytes());
        out.extend_from_slice(&self.motd);
        out
    }

    pub fn parse(buf: &[u8]) -> Result<BootstrapInfo, ToxError> {
        if buf.len() < Self::LEN {
            return Err(ToxError::Truncated);
        }
        let mut motd = [0u8; 256];
        motd.copy_from_slice(&buf[4..Self::LEN]);
        Ok(BootstrapInfo {
            version: u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]]),
            motd,
        })
    }
}

/// A LAN Discovery packet: the kind byte 33 and the sender's DHT public key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LanDiscovery {
    pub public_key: [u8; 32],
}

impl LanDiscovery {
    /// The spec's `uint8_t (33)` — the value 33, not the kind constant.
    pub const TYPE_BYTE: u8 = 33;

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(33);
        out.push(Self::TYPE_BYTE);
        out.extend_from_slice(&self.public_key);
        out
    }

    /// Parse a LAN Discovery datagram.
    ///
    /// Note the type byte is 33 here, **not** [`kind::LAN_DISCOVERY`] (0x21 = 33 — the same
    /// number in decimal, which is exactly the kind of coincidence that produces a bug when
    /// someone "corrects" one of them).
    pub fn parse(buf: &[u8]) -> Result<LanDiscovery, ToxError> {
        let Some((&first, rest)) = buf.split_first() else {
            return Err(ToxError::Truncated);
        };
        if first != Self::TYPE_BYTE {
            return Err(ToxError::BadLanDiscoveryType(first));
        }
        if rest.len() < 32 {
            return Err(ToxError::Truncated);
        }
        let mut public_key = [0u8; 32];
        public_key.copy_from_slice(&rest[..32]);
        Ok(LanDiscovery { public_key })
    }
}
