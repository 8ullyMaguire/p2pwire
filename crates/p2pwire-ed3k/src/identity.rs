//! Identity, routing position and the eD2K user hash (§6.1, §6.3, §14.2).

use crate::hash::h128;
use std::net::{IpAddr, Ipv4Addr};

/// A 128-bit node identifier: `H("ed3k v1 node id", public_key)[0..16)`.
pub type NodeId = [u8; 16];

/// Derive a node ID from an Ed25519 public key (§6.1).
pub fn node_id(public_key: &[u8]) -> NodeId {
    h128("ed3k v1 node id", public_key)
}

/// The 12 bytes that key the datagram obfuscation (§4.3): `NodeID[0..12)`.
pub fn obf_id(id: &NodeId) -> [u8; 12] {
    let mut out = [0u8; 12];
    out.copy_from_slice(&id[..12]);
    out
}

/// `r = NodeID[15] & 0x07` — the three bits an address may pick among (§6.3).
pub fn r_bits(id: &NodeId) -> u8 {
    id[15] & 0x07
}

/// The 4- or 8-byte prefix that is masked and CRCs into the routing position.
///
/// The masks are deliberately not BEP 42's for IPv6: only the top 48 bits count
/// (1+2+3+4+5+6 = 21 bits), so a /48 site reaches 8 prefixes instead of 2^18.
pub fn masked_address(addr: &IpAddr) -> Vec<u8> {
    match addr {
        IpAddr::V4(v4) => {
            let b = v4.octets();
            vec![
                b[0] & 0x03,
                b[1] & 0x0f,
                b[2] & 0x3f,
                b[3],
            ]
        }
        IpAddr::V6(v6) => {
            let b = v6.octets();
            vec![
                b[0] & 0x01,
                b[1] & 0x03,
                b[2] & 0x07,
                b[3] & 0x0f,
                b[4] & 0x1f,
                b[5] & 0x3f,
                0x00,
                0x00,
            ]
        }
    }
}

/// The routing ID: address-fixed top 21 bits, key-fixed low 107 bits (§6.3).
///
/// A node has one node ID and one routing ID **per public address**; a
/// dual-stack node sits at two positions sharing the same low 107 bits.
pub fn routing_id(id: &NodeId, addr: &IpAddr) -> NodeId {
    let mut masked = masked_address(addr);
    // m[0] = m[0] OR (r << 5)
    masked[0] |= r_bits(id) << 5;
    let crc = crc32c::crc32c(&masked);
    let c = crc.to_be_bytes();

    // top 21 bits of c, then bits 21..127 of the node ID.
    let mut out = [0u8; 16];
    out[0] = c[0];
    out[1] = c[1];
    // the third byte: high 5 bits from the CRC, low 3 bits from the node ID
    out[2] = (c[2] & 0xf8) | (id[2] & 0x07);
    out[3..].copy_from_slice(&id[3..]);
    out
}

/// The routing ID of a node at a private address is its node ID, unchecked
/// (§6.3: private addresses are exempt in a named network).
pub fn routing_id_for(id: &NodeId, addr: &IpAddr) -> NodeId {
    if is_private(addr) {
        *id
    } else {
        routing_id(id, addr)
    }
}

fn is_private(addr: &IpAddr) -> bool {
    match addr {
        IpAddr::V4(v4) => is_private_v4(v4),
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unique_local()
                || v6.is_unicast_link_local()
                || v6.is_unspecified()
        }
    }
}

fn is_private_v4(v4: &Ipv4Addr) -> bool {
    v4.is_private() || v4.is_loopback() || v4.is_link_local() || v4.is_unspecified()
}

/// The eD2K user hash derived from a node ID (§14.2).
///
/// This is the D6 decision: an eD2K peer learns that a node speaks ed3k from the
/// user hash alone, so no new eD2K message is needed.
///
/// The transform is a **byte splice**, not a hash of the node ID:
///
/// ```text
/// byte   0  1  2  3  4  5   6  7  8  9  10 11 12  13  14   15
///        N0 N1 N2 N3 N4 14  N5 N6 N7 N8 N9 N10 N11 c0  111  c1
///
/// (c0, c1) = H("ed3k v1 ed2k user hash", N[0..12))[0..2)
/// ```
///
/// Bytes 5 and 14 are eMule's own markers, so a legacy client still classifies
/// the peer as eMule; bytes 0..5 and 6..13 carry the front of the node ID; the
/// two check bytes make the announcement recognisable. It is a **hint**: 1 in
/// 65,536 ordinary hashes satisfies the check by accident, so the spec requires
/// falling back to plain eD2K and never dropping a source over a false hit.
///
/// Pinned by the spec vector `cf617f44790ee97358c9d31741c16f2e`.
pub fn ed2k_user_hash(id: &NodeId) -> [u8; 16] {
    let (c0, c1) = {
        let h = h128("ed3k v1 ed2k user hash", &id[..12]);
        (h[0], h[1])
    };
    let mut u = [0u8; 16];
    u[0..5].copy_from_slice(&id[0..5]);
    u[5] = 14; // eMule marker
    u[6..13].copy_from_slice(&id[5..12]);
    u[13] = c0;
    u[14] = 111; // eMule marker
    u[15] = c1;
    u
}

/// Parse a node ID from its text form: 32 lower-case hex digits; either case is
/// accepted (§13.2).
pub fn parse_node_id(s: &str) -> Option<NodeId> {
    if s.len() != 32 {
        return None;
    }
    let v = hex::decode(s).ok()?;
    let mut out = [0u8; 16];
    out.copy_from_slice(&v);
    Some(out)
}

/// Render a node ID as 32 lower-case hex digits (§6.1).
pub fn node_id_hex(id: &NodeId) -> String {
    hex::encode(id)
}

/// The node's IPv6 form, for the mask table.
pub fn parse_ip(s: &str) -> Option<IpAddr> {
    s.parse().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id() -> NodeId {
        let v = hex::decode("cf617f4479e97358c9d31741900a90ae").unwrap();
        let mut a = [0u8; 16];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn the_spec_identity_vectors_hold() {
        // vectors-v1.md § Identity.
        let pk = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        assert_eq!(hex::encode(node_id(&pk)), "cf617f4479e97358c9d31741900a90ae");
        assert_eq!(hex::encode(obf_id(&id())), "cf617f4479e97358c9d31741");
        assert_eq!(r_bits(&id()), 6);
    }

    #[test]
    fn the_four_routing_id_rows_of_section_6_3_hold() {
        // The table in §6.3, which is the authoritative form of these vectors:
        // address, r, masked bytes, CRC32C, top 21 bits.
        let rows: [(&str, u8, &str, &str); 4] = [
            ("124.31.75.21", 1, "200f0b15", "5fbfbdb2"),
            ("21.75.31.124", 6, "c10b1f7c", "5a3ce9b0"),
            ("65.23.51.170", 6, "c10733aa", "a5d4344a"),
            ("2001:db8:1234:5678::1", 3, "6001050812340000", "32b2d72e"),
        ];
        for (addr_s, r, masked_hex, crc_hex) in rows {
            let addr: IpAddr = addr_s.parse().unwrap();
            // The table's `r` column varies per row, because `r` comes from the
            // key: each row shows what a node whose NodeID[15] & 7 == r gets at
            // that address. So build such a node rather than reusing one key.
            let mut node = id();
            node[15] = (node[15] & 0xf8) | r;
            assert_eq!(r_bits(&node), r);
            let mut m = masked_address(&addr);
            m[0] |= r_bits(&node) << 5;
            assert_eq!(hex::encode(&m), masked_hex, "{addr_s}: masked bytes");
            assert_eq!(
                format!("{:08x}", crc32c::crc32c(&m)),
                crc_hex,
                "{addr_s}: CRC32C"
            );
        }
    }

    #[test]
    fn the_third_byte_splices_crc_high_bits_with_node_id_low_bits() {
        // §6.3's worked example at 21.75.31.124: "its top 5 bits come from the
        // CRC (e9 -> e8), its low 3 bits from the node ID (7f -> 07)". This is
        // the only place the two-source splice is pinned; without it, taking the
        // byte whole from the CRC passes every other test.
        let mut n = id();
        n[2] = 0x7f;
        let addr: IpAddr = "21.75.31.124".parse().unwrap();
        let rid = routing_id(&n, &addr);
        // The CRC at this address is 5a3ce9b0, so c[2] = e9: top 5 bits e8, low
        // 3 bits 01. A key byte of 0x7f contributes 07, so (e9 & f8) | 07 = ef.
        assert_eq!(rid[2] & 0x07, 0x07, "low 3 bits are the key's");
        assert_eq!(
            hex::encode(rid),
            "5a3cef4479e97358c9d31741900a90ae",
            "the spec prints this exact routing ID"
        );
        // This value alone cannot tell `&` from `|`, because the CRC's low bits
        // (01) are a subset of the key's (07). A key byte of 0x70 contributes
        // 00, so an OR-splice would keep the CRC's 01 and give e9, while the
        // correct mask gives e8. That is the discriminating case.
        n[2] = 0x70;
        let rid = routing_id(&n, &addr);
        assert_eq!(rid[2], 0xe8, "the CRC's 01 must be cleared, not OR-ed in");
    }

    #[test]
    fn the_ipv6_mask_keeps_only_the_top_48_bits() {
        // §6.3: "only the top 48 bits count (1+2+3+4+5+6 = 21 bits, exactly the
        // prefix length), so a /48 site reaches 8 prefixes." Pin the mask on an
        // address whose first byte has bit 1 SET, since 2001:db8's does not and
        // an IPv4-ish 0x03 mask would pass unnoticed there.
        let addr: IpAddr = "3b00:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        let m = masked_address(&addr);
        // 0x3b & 0x01 = 01, and 0xff masked by 03/07/0f/1f/3f gives 03/07/0f/1f/3f.
        assert_eq!(hex::encode(&m), "0100070f1f3f0000", "bit 1 of byte 0 must be dropped");
        // byte 1 keeps two bits only: with 0xff here, 0x03 gives 03 and 0x07 would
        // give 07, so this pins the width of every mask byte in the prefix.
        let addr: IpAddr = "20ff:ffff:ffff:ffff:ffff:ffff:ffff:ffff".parse().unwrap();
        assert_eq!(hex::encode(masked_address(&addr)), "0003070f1f3f0000");
        assert_eq!(m.len(), 8);
        // The documented vector: 2001:0db8:1234:5678::1 masks to 00 01 05 08 12
        // 34 00 00 (0x0d & 07 = 05, 0xb8 & 0f = 08). The spec's table prints
        // 60 01 05 08 12 34 00 00 because that row has r = 3 already OR-ed in.
        let addr: IpAddr = "2001:db8:1234:5678::1".parse().unwrap();
        assert_eq!(hex::encode(masked_address(&addr)), "0001050812340000");
        let mut n = id();
        n[15] = (n[15] & 0xf8) | 3;
        let m = masked_address(&addr);
        let mut m_or = m.clone();
        m_or[0] |= r_bits(&n) << 5;
        assert_eq!(hex::encode(&m_or), "6001050812340000", "the spec's table row");
    }

    #[test]
    fn a_routing_id_keeps_the_node_ids_low_107_bits() {
        let n = id();
        let addr: IpAddr = "124.31.75.21".parse().unwrap();
        let rid = routing_id(&n, &addr);
        // byte 2: top 5 from CRC, low 3 from the node ID
        assert_eq!(rid[2] & 0x07, n[2] & 0x07);
        assert_eq!(&rid[3..], &n[3..], "bits 24..128 come from the key");
    }

    #[test]
    fn the_worked_example_from_the_vectors_section_holds() {
        // vectors-v1.md § Routing ID: for 124.31.75.21 the printed RoutingID is
        // 719c3f4479e97358c9d31741900a90ae with r = 6 and CRC 719c3fe1.
        let n = id();
        let addr: IpAddr = "124.31.75.21".parse().unwrap();
        assert_eq!(r_bits(&n), 6);
        assert_eq!(hex::encode(routing_id(&n, &addr)), "719c3f4479e97358c9d31741900a90ae");
    }

    #[test]
    fn a_private_address_routes_at_its_own_node_id() {
        let n = id();
        let addr: IpAddr = "192.168.1.5".parse().unwrap();
        assert_eq!(routing_id_for(&n, &addr), n);
        let pub_addr: IpAddr = "21.75.31.124".parse().unwrap();
        assert_ne!(routing_id_for(&n, &pub_addr), n);
    }

    #[test]
    fn node_ids_round_trip_through_text() {
        let n = id();
        let s = node_id_hex(&n);
        assert_eq!(s.len(), 32);
        assert_eq!(parse_node_id(&s), Some(n));
        assert_eq!(parse_node_id(&s.to_uppercase()), Some(n), "either case accepted");
        assert_eq!(parse_node_id("abc"), None);
    }

    #[test]
    fn the_ed2k_user_hash_matches_the_spec_vector() {
        // tests/vectors-v1.md, "Derived eD2K user hash":
        //   node id   cf617f4479e97358c9d31741900a90ae
        //   user hash cf617f44790ee97358c9d31741c16f2e
        //   (c0, c1) = (c1, 2e)
        let id: NodeId = {
            let v = hex::decode("cf617f4479e97358c9d31741900a90ae").unwrap();
            let mut a = [0u8; 16];
            a.copy_from_slice(&v);
            a
        };
        let u = ed2k_user_hash(&id);
        assert_eq!(hex::encode(u), "cf617f44790ee97358c9d31741c16f2e");

        // and the layout: eMule's markers sit at bytes 5 and 14, the node ID's
        // front is split around byte 5, and the check bytes are at 13 and 15.
        assert_eq!(u[5], 14, "eMule marker");
        assert_eq!(u[14], 111, "eMule marker");
        assert_eq!(&u[0..5], &id[0..5], "N0..N4");
        assert_eq!(&u[6..13], &id[5..12], "N5..N11");
        assert_eq!((u[13], u[15]), (0xc1, 0x2e), "(c0, c1)");
    }

    #[test]
    fn the_ed2k_user_hash_is_not_a_hash_of_the_node_id() {
        // The bug this replaced: hashing the whole node ID into 16 bytes. The
        // two differ, and only the splice carries eMule's markers.
        let id: NodeId = {
            let v = hex::decode("cf617f4479e97358c9d31741900a90ae").unwrap();
            let mut a = [0u8; 16];
            a.copy_from_slice(&v);
            a
        };
        let spliced = ed2k_user_hash(&id);
        let hashed = h128("ed3k v1 ed2k user hash", &id);
        assert_ne!(spliced, hashed);
        assert_eq!(spliced[5], 14, "the splice always sets the marker");
        assert_ne!(hashed[5], 14, "a hash sets byte 5 to whatever it lands on");
    }
}
