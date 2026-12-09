//! §8.2's address rules and §8.3's dial order.
//!
//! The centre of this module is §8.2.7's table, and the spec says why it exists: a
//! "library's global unicast test, e.g. Go's `IsGlobalUnicast`, is **too loose**: it accepts
//! `::81.2.3.4`, `4000::1` and `fec0::1`". Measured against Go over an 86-address corpus,
//! the two answers differ on 39 of them — so this is not a tidiness rule, it is the
//! difference between a routing table of dialable peers and one holding addresses nobody
//! can reach (and, for `240.0.0.0/4`, addresses that are not unicast at all).
//!
//! Two arithmetic traps live in the table and both are pinned by fixtures:
//!
//! * `2001:10::/28` is **not** a `/32` word compare. The prefix keeps 28 bits, so the
//!   second group ranges `0x0010..=0x001f`: `2001:000f:…` is OUTSIDE and `2001:0011::1` is
//!   INSIDE. Written as a `/32` match it would refuse the wrong half.
//! * `2000::/3` is a gate, not a list: everything outside it is out, including `4000::1`
//!   and the `1fff:` range.

/// An endpoint on the wire is 6 bytes (§5.4 field 4) or 18 (field 5).
pub const EP4_LEN: usize = 6;
/// See [`EP4_LEN`].
pub const EP6_LEN: usize = 18;

/// §8.2.6: abuse limits count per IPv4 address.
pub const V4_COUNT_PREFIX: u8 = 32;
/// §8.2.6: and per IPv6 `/64`.
pub const V6_COUNT_PREFIX: u8 = 64;
/// §8.2.6: "a private address in a named network counts as IPv4 /32 or IPv6 /128".
pub const PRIVATE_HOST_PREFIX: u8 = 128;

/// §8.3: "IPv6 first, IPv4 250 ms *(initial)* later".
pub const V4_DIAL_DELAY_MS: u64 = 250;

/// Which address family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Family {
    /// IPv4.
    V4,
    /// IPv6.
    V6,
}

/// A violated rule when an endpoint will not parse. §8.2.7: "Not acceptable: an 18-byte wire
/// endpoint holding an IPv4-mapped address, and an endpoint with port 0."
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndpointError {
    /// Not 6 or 18 bytes.
    Length(usize),
    /// An 18-byte endpoint whose address is IPv4-mapped.
    MappedV4,
    /// Port 0.
    PortZero,
}

/// An address, family-tagged, in network byte order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Addr {
    /// Four bytes.
    V4([u8; 4]),
    /// Sixteen bytes.
    V6([u8; 16]),
}

/// An address and a port, as a record carries it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    /// Where.
    pub addr: Addr,
    /// On which port.
    pub port: u16,
}

/// §8.2.7's IPv4 exclusions, in the spec's order and notation.
pub const V4_EXCLUDED: &[([u8; 4], u8)] = &[
    ([0, 0, 0, 0], 8),       // "This network"
    ([10, 0, 0, 0], 8),      // private
    ([100, 64, 0, 0], 10),   // CGNAT: "neither private nor global unicast" (§8.2.8)
    ([127, 0, 0, 0], 8),     // loopback
    ([169, 254, 0, 0], 16),  // link-local
    ([172, 16, 0, 0], 12),   // private
    ([192, 0, 0, 0], 24),    // IETF protocol assignments
    ([192, 0, 2, 0], 24),    // TEST-NET-1
    ([192, 168, 0, 0], 16),  // private
    ([198, 18, 0, 0], 15),   // benchmarking
    ([192, 88, 99, 0], 24),  // 6to4 relay anycast
    ([198, 51, 100, 0], 24), // TEST-NET-2
    ([203, 0, 113, 0], 24),  // TEST-NET-3
    ([224, 0, 0, 0], 4),     // multicast
    ([240, 0, 0, 0], 4),     // reserved, "not unicast at all"
];

/// §8.2.7's IPv6 exclusions: Teredo, ORCHIDv2, ORCHIDv1, 6to4, documentation, and `3fff::/20`.
pub const V6_EXCLUDED: &[([u8; 16], u8)] = &[
    ([0x20, 0x01, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 32), // 2001::/32 Teredo
    (
        [0x20, 0x01, 0x00, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        48,
    ), // 2001:2::/48
    (
        [0x20, 0x01, 0x00, 0x10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        28,
    ), // 2001:10::/28
    ([0x20, 0x02, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 16), // 2002::/16 6to4
    (
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
        32,
    ), // 2001:db8::/32
    ([0x3f, 0xff, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 20), // 3fff::/20
];

/// §8.2.7: "the address MUST be inside `2000::/3`".
pub const V6_GLOBAL: ([u8; 16], u8) = ([0x20, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 3);

/// §8.2.8's private ranges, which are "acceptable ... only in a named network ... and for a
/// peer found in the local network".
pub const V4_PRIVATE: &[([u8; 4], u8)] = &[
    ([10, 0, 0, 0], 8),
    ([172, 16, 0, 0], 12),
    ([192, 168, 0, 0], 16),
    ([169, 254, 0, 0], 16),
    ([127, 0, 0, 0], 8),
];

/// §8.2.8's IPv6 private ranges: `::1`, `fe80::/10` and `fc00::/7`.
pub const V6_PRIVATE: &[([u8; 16], u8)] = &[
    ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1], 128),
    ([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 10),
    ([0xfc, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], 7),
];

/// §8.2.7: `::ffff:0:0/96` is IPv4-mapped.
pub const V4_MAPPED: ([u8; 16], u8) = ([0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0], 96);

/// Whether `addr` is inside `net/len`. Whole bytes first, then the partial byte, so a `/28`
/// is a `/28` and not a `/32`.
pub fn prefix_match(addr: &[u8], net: &[u8], len: u8) -> bool {
    if addr.len() != net.len() || (len as usize) > addr.len() * 8 {
        return false;
    }
    let full = (len / 8) as usize;
    if addr[..full] != net[..full] {
        return false;
    }
    let rem = len % 8;
    if rem == 0 {
        return true;
    }
    let mask = (0xffu8 << (8 - rem)) & 0xff;
    (addr[full] & mask) == (net[full] & mask)
}

impl Addr {
    /// Which family this is.
    pub fn family(&self) -> Family {
        match self {
            Addr::V4(_) => Family::V4,
            Addr::V6(_) => Family::V6,
        }
    }

    /// §8.2.7: "A source address a socket reports as IPv4-mapped is treated as the IPv4
    /// address it holds." Returns the IPv4 address when this is `::ffff:a.b.c.d`, else
    /// `None`.
    pub fn mapped_v4(&self) -> Option<[u8; 4]> {
        match self {
            Addr::V4(a) => Some(*a),
            Addr::V6(a) => {
                if prefix_match(a, &V4_MAPPED.0, V4_MAPPED.1) {
                    Some([a[12], a[13], a[14], a[15]])
                } else {
                    None
                }
            }
        }
    }

    /// §8.2.7's verdict, without the private-address carve-out of §8.2.8 (which is
    /// [`Endpoint::acceptable`]'s job).
    pub fn is_global_unicast(&self) -> bool {
        match self {
            Addr::V4(a) => !V4_EXCLUDED
                .iter()
                .any(|(net, len)| prefix_match(a, net, *len)),
            Addr::V6(a) => {
                prefix_match(a, &V6_GLOBAL.0, V6_GLOBAL.1)
                    && !V6_EXCLUDED
                        .iter()
                        .any(|(net, len)| prefix_match(a, net, *len))
            }
        }
    }

    /// §8.2.8's private list.
    pub fn is_private(&self) -> bool {
        match self {
            Addr::V4(a) => V4_PRIVATE
                .iter()
                .any(|(net, len)| prefix_match(a, net, *len)),
            Addr::V6(a) => V6_PRIVATE
                .iter()
                .any(|(net, len)| prefix_match(a, net, *len)),
        }
    }

    /// §8.2.6: the unit abuse limits count over — an IPv4 address, or an IPv6 `/64`.
    pub fn count_key(&self) -> Vec<u8> {
        match self {
            Addr::V4(a) => a.to_vec(),
            Addr::V6(a) => a[..(V6_COUNT_PREFIX as usize) / 8].to_vec(),
        }
    }

    /// §8.2.6: in a named network a private address "counts as IPv4 /32 or IPv6 /128", so its
    /// whole address is the key — two hosts in one `/64` are then told apart.
    pub fn host_key(&self) -> Vec<u8> {
        match self {
            Addr::V4(a) => a.to_vec(),
            Addr::V6(a) => a[..(PRIVATE_HOST_PREFIX as usize) / 8].to_vec(),
        }
    }
}

impl Endpoint {
    /// Parse an endpoint from its wire bytes (§5.4's 6 or 18), applying §8.2.7's two
    /// refusals: an 18-byte endpoint holding an IPv4-mapped address, and port 0.
    pub fn parse(ep: &[u8]) -> Result<Endpoint, EndpointError> {
        let (addr, port) = match ep.len() {
            EP4_LEN => (Addr::V4([ep[0], ep[1], ep[2], ep[3]]), [ep[4], ep[5]]),
            EP6_LEN => {
                let mut a = [0u8; 16];
                a.copy_from_slice(&ep[..16]);
                let addr = Addr::V6(a);
                // One mechanism, deliberately: `mapped_v4` is the test, so a mutant on the
                // prefix cannot be masked by a second copy of the same condition.
                if addr.mapped_v4().is_some() {
                    return Err(EndpointError::MappedV4);
                }
                (addr, [ep[16], ep[17]])
            }
            other => return Err(EndpointError::Length(other)),
        };
        let port = u16::from_be_bytes(port);
        if port == 0 {
            return Err(EndpointError::PortZero);
        }
        Ok(Endpoint { addr, port })
    }

    /// Whether a record may carry this endpoint.
    ///
    /// §8.2.7 refuses anything not global unicast; §8.2.8 then allows a **private** address
    /// back in, but "only in a named network (`net_id` not empty, §4.3; §6.3), and for a peer
    /// found in the local network". On the public network it "is never inserted into a
    /// routing table, stored in a record or handed out".
    pub fn acceptable(&self, named_network: bool, lan_found: bool) -> bool {
        if self.port == 0 {
            return false;
        }
        if self.addr.is_private() {
            return named_network || lan_found;
        }
        self.addr.is_global_unicast()
    }
}

/// §8.2.5: an advertised endpoint's address is trusted in the family a connection arrived on;
/// a differing port, and the other family, are "claimed until dialled".
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Trust {
    /// Trusted for routing.
    Observed,
    /// A claim until dialled.
    Claimed,
}

/// §8.2.5, as two verdicts: the address's and the port's.
pub fn endpoint_trust(
    advertised: &Endpoint,
    conn_family: Family,
    conn_addr: &Addr,
    conn_port: u16,
) -> (Trust, Trust) {
    if advertised.addr.family() != conn_family {
        return (Trust::Claimed, Trust::Claimed);
    }
    // The address is observed whatever it says: "in the family a connection arrived on, an
    // advertised endpoint's address is observed, thus trusted for routing".
    let addr = Trust::Observed;
    let port = if advertised.port == conn_port && advertised.addr == *conn_addr {
        Trust::Observed
    } else {
        Trust::Claimed
    };
    (addr, port)
}

/// §8.2.4: "A single-stack node inserts only contacts of its own family into its routing
/// table." `own` is `None` for a node with public addresses in both families.
pub fn insertable(own: Option<Family>, contact: Family) -> bool {
    match own {
        None => true,
        Some(f) => f == contact,
    }
}

/// §8.2.3: which families a request asks to be answered with (`KadRequest.want`): "bit 0
/// IPv4 contacts, bit 1 IPv6 contacts; 0 = no contacts".
pub const WANT_V4: u32 = 1 << 0;
/// The IPv6 want bit.
pub const WANT_V6: u32 = 1 << 1;

/// Which families `want` asks for. `want = 0` "asks for records only: no contacts returned".
pub fn wanted_families(want: u32) -> (bool, bool) {
    (want & WANT_V4 != 0, want & WANT_V6 != 0)
}

/// §8.3's dial order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DialPlan {
    /// The family dialled at once.
    pub first: Family,
    /// The family dialled later, and after how many milliseconds.
    pub later: Option<(Family, u64)>,
}

/// §8.3: "Peer and dialler both have endpoints in both families → IPv6 first, IPv4 250 ms
/// later; first completed handshake wins."
pub fn dial_plan(
    peer_has4: bool,
    peer_has6: bool,
    own_has4: bool,
    own_has6: bool,
) -> Option<DialPlan> {
    let v4 = peer_has4 && own_has4;
    let v6 = peer_has6 && own_has6;
    match (v4, v6) {
        (true, true) => Some(DialPlan {
            first: Family::V6,
            later: Some((Family::V4, V4_DIAL_DELAY_MS)),
        }),
        (true, false) => Some(DialPlan {
            first: Family::V4,
            later: None,
        }),
        (false, true) => Some(DialPlan {
            first: Family::V6,
            later: None,
        }),
        (false, false) => None,
    }
}
