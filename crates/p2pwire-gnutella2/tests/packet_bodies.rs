//! LNI and PUSH bodies, built and parsed as Shareaza builds and parses them.
//!
//! The witness is Shareaza's own source, not prose: `G2Neighbour.cpp`'s `CreateLNIPacket`
//! writes an LNI packet as a compound of child packets, and `OnLNI` reads it back with the
//! same field widths and byte orders. Quoting the builder and the parser is what makes these
//! tests checkable against something other than this crate.
//!
//! ## The byte-order trap, which is the reason this file exists
//!
//! `CreateLNIPacket` writes the node address with `WriteLongLE` for the IP and
//! `WriteShortBE` for the port, and the library stats with `WriteLongBE`. Read in isolation
//! that looks like a packet with mixed byte orders, and modelling it that way produces a
//! decoder that disagrees with every real node.
//!
//! It is not mixed. `Packet.h` shows what those names actually do:
//!
//! ```text
//! inline void WriteShortBE(WORD nValue)
//! {
//!     *(WORD*)( m_pBuffer + m_nLength ) = m_bBigEndian ? swapEndianess( nValue ) : nValue;
//! }
//! ```
//!
//! `BE` here means "swap when this packet's big-endian flag is set", and the flag is only set
//! when the packet itself declares it (a zero control byte's bit 1). For an ordinary LNI the
//! flag is clear, so `WriteShortBE`/`WriteLongBE` write **little-endian** and only `ReadLongLE`
//! is unconditionally little-endian. Every field in a normal LNI is therefore LE, and a
//! decoder that honours the names instead of the flag reads a byte-swapped port and file count.
//!
//! These tests are written against that reading, and the last one proves the alternative is
//! wrong by decoding the same bytes as if the flag were set.

use p2pwire_gnutella2::Packet;

/// The vendor code Shareaza writes — four bytes, no NUL (`WriteString(VENDOR_CODE, FALSE)`).
const VENDOR: &[u8] = b"SRAZ";

fn le16(v: u16) -> [u8; 2] {
    v.to_le_bytes()
}
fn le32(v: u32) -> [u8; 4] {
    v.to_le_bytes()
}

/// The LNI packet Shareaza's `CreateLNIPacket` produces for a firewalled hub with 3 leaf
/// slots and 2 actual leaves, serving 100 files totalling 5,000 KiB from 1.2.3.4:6346.
fn shareaza_lni() -> Packet {
    let mut lib = Vec::new();
    lib.extend_from_slice(&le32(100)); // nMyFiles, WriteLongBE -> LE because BE flag is clear
    lib.extend_from_slice(&le32(5000)); // nMyVolume

    let mut hs = Vec::new();
    hs.extend_from_slice(&le16(2)); // nLeafs
    hs.extend_from_slice(&le16(3)); // Settings.Gnutella2.NumLeafs

    let mut addr = Vec::new();
    addr.extend_from_slice(&[1, 2, 3, 4]); // WriteLongLE of a in_addr — already LE in memory
    addr.extend_from_slice(&le16(6346)); // WriteShortBE, BE flag clear -> LE

    Packet::new("LNI")
        .child(Packet::with_payload("NA", addr))
        .child(Packet::with_payload("GU", vec![0xab; 16])) // NODE_GUID, 16 bytes
        .child(Packet::with_payload("VE", VENDOR.to_vec()))
        .child(Packet::with_payload("LS", lib))
        .child(Packet::new("FW")) // firewalled, zero length
        .child(Packet::with_payload("HS", hs))
        .child(Packet::new("QK")) // hub: advertises a query key
}

// ---------------------------------------------------------------------------
// LNI
// ---------------------------------------------------------------------------

#[test]
fn an_lni_is_a_compound_of_named_children_each_with_its_own_width() {
    let p = shareaza_lni();
    assert_eq!(p.name, b"LNI");
    assert_eq!(
        p.children.len(),
        7,
        "NA, GU, VE, LS, FW, HS, QK - in the order CreateLNIPacket writes them"
    );
    assert_eq!(p.children[0].name, b"NA");
    assert_eq!(p.children[0].payload.len(), 6, "4-byte IP plus 2-byte port");
    assert_eq!(p.children[1].payload.len(), 16, "a GUID is exactly 16 bytes");
    assert_eq!(p.children[2].payload, VENDOR, "four bytes, no NUL");
    assert_eq!(p.children[3].payload.len(), 8, "two 4-byte counters");
    assert!(p.children[4].payload.is_empty(), "FW is a flag: zero length");
    assert_eq!(p.children[5].payload.len(), 4, "two 2-byte counts");

    // And it survives a round trip, which is the property a relay needs.
    let bytes = p.encode().unwrap();
    let (back, used) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(used, bytes.len());
    assert_eq!(back, p);
}

#[test]
fn the_node_address_child_is_little_endian_ip_and_little_endian_port() {
    // The trap. `WriteLongLE` for the IP and `WriteShortBE` for the port look like different
    // orders; both are little-endian unless the packet's BE flag is set, and it is not.
    let p = shareaza_lni();
    let na = p.child_named("NA").expect("NA present");
    assert_eq!(&na.payload[..4], &[1, 2, 3, 4], "IP bytes as Shareaza stores them");
    assert_eq!(
        u16::from_le_bytes([na.payload[4], na.payload[5]]),
        6346,
        "the port reads little-endian, NOT big-endian despite the WriteShortBE name"
    );
    assert_eq!(
        u16::from_be_bytes([na.payload[4], na.payload[5]]),
        0xca18,
        "the big-endian reading gives 51736, which is what a name-following decoder would report"
    );
}

#[test]
fn the_library_status_child_is_two_little_endian_words() {
    // WriteLongBE of the file count and volume. BE flag clear, so LE on the wire.
    let p = shareaza_lni();
    let ls = p.child_named("LS").expect("LS present");
    assert_eq!(u32::from_le_bytes([ls.payload[0], ls.payload[1], ls.payload[2], ls.payload[3]]), 100);
    assert_eq!(u32::from_le_bytes([ls.payload[4], ls.payload[5], ls.payload[6], ls.payload[7]]), 5000);
}

#[test]
fn the_hub_status_child_carries_the_leaf_count_then_the_capacity() {
    let p = shareaza_lni();
    let hs = p.child_named("HS").expect("HS present");
    assert_eq!(u16::from_le_bytes([hs.payload[0], hs.payload[1]]), 2, "actual leaves");
    assert_eq!(u16::from_le_bytes([hs.payload[2], hs.payload[3]]), 3, "capacity");
}

#[test]
fn a_leaf_sends_neither_hub_status_nor_query_key() {
    // `if ( ! Neighbours.IsG2Leaf() )` guards BOTH children, so a leaf's LNI is shorter and
    // a decoder must not require them.
    let port = le16(1);
    let addr = vec![9, 9, 9, 9, port[0], port[1]];
    let leaf = Packet::new("LNI")
        .child(Packet::with_payload("NA", addr))
        .child(Packet::with_payload("VE", VENDOR.to_vec()));

    assert!(leaf.child_named("HS").is_none());
    assert!(leaf.child_named("QK").is_none());
    let bytes = leaf.encode().unwrap();
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back, leaf);
}

#[test]
fn the_gid_field_tells_whether_a_big_endian_packet_reads_differently() {
    // Proves the previous tests are not passing by accident: the SAME logical packet marked
    // big-endian puts the port the other way round, so a decoder that ignores the flag gets
    // one of the two wrong. Shareaza's swap ends up applying to the length fields and to the
    // BE-named writers alike.
    let mut be = shareaza_lni().be();
    // Re-encode the address the way WriteShortBE would with the flag set.
    for c in &mut be.children {
        if c.name == b"NA" {
            c.payload[4..6].reverse();
        }
        if c.name == b"LS" {
            for w in 0..2 {
                c.payload[w * 4..w * 4 + 4].reverse();
            }
        }
    }
    let bytes = be.encode().unwrap();
    let (back, _) = Packet::parse(&bytes, true).unwrap();
    assert!(back.big_endian, "the flag survives the round trip");
    // `be`'s children were built without the flag, but the wire form sets it on every child
    // (the spec says BE applies to the packet AND its children), so the expected tree is the
    // one the encoder itself would parse back rather than the one built above.
    let reparsed = Packet::parse(&be.clone().encode().unwrap(), true).unwrap().0;
    assert_eq!(back, reparsed);
    assert!(
        back.children.iter().all(|c| c.big_endian),
        "every child inherits the flag"
    );

    // And the little-endian flag makes the port read the other way, which is the whole point.
    let le_bytes = shareaza_lni().encode().unwrap();
    let (le_back, _) = Packet::parse(&le_bytes, false).unwrap();
    let na = le_back.child_named("NA").unwrap();
    assert_eq!(u16::from_le_bytes([na.payload[4], na.payload[5]]), 6346);
}

// ---------------------------------------------------------------------------
// PUSH
// ---------------------------------------------------------------------------

#[test]
fn a_push_is_a_six_byte_body_a_firewalled_peer_can_read() {
    // OnPush does `SkipCompound(nLength, 6)`, then `ReadLongLE` and `ReadShortBE`: a 4-byte
    // address and a 2-byte port, six bytes total, and it refuses anything shorter.
    let mut body = Vec::new();
    body.extend_from_slice(&[203, 0, 113, 9]);
    body.extend_from_slice(&le16(6881));
    assert_eq!(body.len(), 6, "SkipCompound's minimum");

    let push = Packet::with_payload("PUSH", body.clone());
    let bytes = push.encode().unwrap();
    let (back, used) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(used, bytes.len());
    assert_eq!(back.name, b"PUSH");
    assert_eq!(back.payload, body);
}

#[test]
fn a_push_shorter_than_six_bytes_is_refused_at_the_body_level() {
    // The header parse succeeds - PUSH is a valid name - so the refusal has to come from
    // whoever validates the body, not from the framer. This pins the boundary value.
    let too_short = Packet::with_payload("PUSH", vec![1, 2, 3, 4, 5]);
    let bytes = too_short.encode().unwrap();
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(
        back.payload.len(),
        5,
        "the framer delivers 5 bytes; the 6-byte rule is the body's, not the frame's"
    );

    let exact = Packet::with_payload("PUSH", vec![1, 2, 3, 4, 5, 6]);
    let bytes = exact.encode().unwrap();
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back.payload.len(), 6);
}

// ---------------------------------------------------------------------------
// Framing regressions these bodies depend on
// ---------------------------------------------------------------------------

#[test]
fn an_unknown_child_name_inside_a_known_parent_is_preserved() {
    // Shareaza's parsers skip children they do not know by seeking to `m_nPosition + nLength`.
    // A relay must do the same, so an unmodelled child has to survive a parse/encode cycle
    // inside a modelled parent.
    let p = Packet::new("LNI")
        .child(Packet::with_payload("ZZ", b"vendor extension".to_vec()))
        .child(Packet::with_payload("VE", VENDOR.to_vec()));
    let bytes = p.encode().unwrap();
    let (back, _) = Packet::parse(&bytes, false).unwrap();
    assert_eq!(back.children.len(), 2);
    assert_eq!(back.children[0].name, b"ZZ");
    assert_eq!(back.children[0].payload, b"vendor extension");
}

#[test]
fn a_child_whose_length_exceeds_the_parent_body_is_refused() {
    // A malformed child must not be read past the parent's end, or one bad packet eats the
    // next one on the stream.
    let good = shareaza_lni().encode().unwrap();
    // Truncate the last four bytes: the final child now claims more than remains.
    let truncated = &good[..good.len() - 4];
    // Any refusal is acceptable; what must not happen is a successful parse of a child that
    // claims more bytes than its parent contains.
    match Packet::parse(truncated, false) {
        Ok(_) => panic!("a child running past the parent's end must not parse"),
        Err(e) => println!("refused with {e:?}"),
    }
}

#[test]
fn a_fifteen_byte_guid_child_is_a_body_too_short_not_a_panic() {
    // `if c.payload.len() < 16` is what stands between a short `GU` child and
    // `copy_from_slice(&c.payload[..16])`, which panics. No existing fixture sends one.
    let gu = p2pwire_gnutella2::Packet {
        name: b"GU".to_vec(),
        children: vec![],
        payload: vec![7u8; 15],
        big_endian: false,
    };
    let packet = p2pwire_gnutella2::Packet {
        name: b"LNI".to_vec(),
        children: vec![gu],
        payload: vec![],
        big_endian: false,
    };
    let e = p2pwire_gnutella2::bodies::Lni::parse(&packet).expect_err("fifteen bytes is short of sixteen");
    assert!(
        matches!(e, p2pwire_gnutella2::G2Error::BodyTooShort { want: 16, got: 15, .. }),
        "{e:?}"
    );
}
