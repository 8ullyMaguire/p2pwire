//! FastTrack's packet framing, including its header permutation.
//!
//! FastTrack is the network KaZaA, Grokster and iMesh shared: a decentralised network of
//! *supernodes* that index and search on behalf of *ordinary nodes*. It is the network behind
//! "P2P file sharing" in the popular imagination of the early 2000s, and it has no published
//! specification.
//!
//! # Where this comes from
//!
//! MLDonkey's `src/networks/fasttrack/` — `fasttrackProto.ml` (`parse`, `packet_size`, `parse_head`,
//! `get_xinu`) and `fasttrackPandora.ml` (the send path). MLDonkey is the only maintained
//! implementation with readable FastTrack source; there is no document.
//!
//! # The packet
//!
//! A packet begins with a **one-byte marker**:
//!
//! * `'P'` (0x50) — a ping. One byte total.
//! * `'R'` (0x52) — a pong. One byte total.
//! * `'K'` (0x4b) — a real packet: `K`, then **four header bytes**, then the body.
//!
//! # The four header bytes are permuted
//!
//! The four bytes encode `(msg_type: u16, length: u16)`, but their **order depends on a running
//! counter**: `xtype = in_xinu mod 3`, and
//!
//! | xtype | byte order |
//! |---|---|
//! | 0 | `msg_lo`, `msg_hi`, `len_hi`, `len_lo` (message little-endian, length big) |
//! | 1 | `msg_hi`, `len_hi`, `msg_lo`, `len_lo` (both fields split across pairs) |
//! | 2 | `msg_hi`, `len_lo`, `len_hi`, `msg_lo` |
//!
//! The counter starts at `0x51` (so 81 mod 3 = 0, and the first packet uses xtype 0) and advances
//! after each real packet as `in_xinu ^= ~(size + msg_type)` in 32 bits. This is FastTrack's
//! obfuscation: the same four bytes mean three different things depending on how many packets have
//! gone by, which is why a parser that assumes one fixed order works for a while and then stops.
//!
//! # Inside a `'K'` packet
//!
//! The high byte of `msg_type` is a **flag**, not part of the type:
//!
//! | flag | body prefix |
//! |---|---|
//! | `0x00` | none — `size` bytes of payload |
//! | `0x80` | 13 bytes: source ip, source port, dest ip, dest port, hops |
//! | `0xc0` | 9 bytes: source ip, source port, unknown, hops |
//!
//! and the low byte is the message type. A parser that read the whole `msg_type` as the type would
//! see 0x8000-and-something.
//!
//! Sources: MLDonkey at <https://github.com/ygrek/mldonkey>.

use p2pwire_fasttrack::{
    read_packet, write_packet, Xinu, FASTTRACK_MARKER, HEADER_LEN, SIGNED_FLAG, UNICAST_FLAG,
};

#[test]
fn the_marker_distinguishes_ping_pong_and_a_real_packet() {
    // fasttrackProto.ml's `parse`: 0x50 -> PingReq, 0x52 -> PongReq, 0x4b -> a real packet.
    assert_eq!(FASTTRACK_MARKER, b'K');
    assert!(read_packet(b"P").unwrap().is_ping());
    assert!(read_packet(b"R").unwrap().is_pong());
    // Neither carries a length: `packet_size` returns `Some 1` for both.
    assert_eq!(read_packet(b"P").unwrap().consumed, 1);

    // Anything else is not a FastTrack packet.
    assert!(read_packet(b"X").is_err());
    assert!(read_packet(b"").is_err());
}

#[test]
fn a_k_packet_is_a_marker_four_header_bytes_and_a_body() {
    let packet = write_packet(&mut Xinu::new(), 0x01, 0x00, b"body").unwrap();
    assert_eq!(packet[0], b'K');
    assert_eq!(packet.len(), 5 + 4);
    assert_eq!(HEADER_LEN, 4);

    let mut xinu = Xinu::new();
    let parsed = read_packet(&packet).unwrap();
    assert_eq!(parsed.msg_type, 0x01);
    assert_eq!(parsed.size, 4);
    assert_eq!(parsed.payload, b"body");
    assert_eq!(parsed.consumed, packet.len());
    let _ = &mut xinu;
}

#[test]
fn the_counter_starts_at_0x51_so_the_first_packet_uses_permutation_zero() {
    // fasttrackPandora.ml, fasttrackServers.ml and fasttrackProto.ml all seed `in_xinu = 0x51L`,
    // and `parse_head` takes `xtype = in_xinu mod 3`. 0x51 is 81, and 81 mod 3 is 0.
    let xinu = Xinu::new();
    assert_eq!(xinu.value(), 0x51);
    assert_eq!(xinu.xtype(), 0);

    // The seeds are not a coincidence worth trusting: 3 divides 81 exactly.
    assert_eq!(0x51u32 % 3, 0);
}

#[test]
fn permutation_zero_is_low_then_high_for_both_fields() {
    // xtype 0: msg_lo, msg_hi, len_hi, len_lo
    let mut xinu = Xinu::new();
    assert_eq!(xinu.xtype(), 0);
    let packet = write_packet(&mut xinu, 0x1234, 0x0056, &[0u8; 0x56]).unwrap();
    assert_eq!(
        &packet[1..5],
        &[0x34, 0x12, 0x00, 0x56],
        "msg_lo, msg_hi, len_hi, len_lo"
    );
}

#[test]
fn each_permutation_reassembles_the_same_two_fields() {
    // The three orders put the same four bytes in different places, so a reader that uses the
    // wrong xtype gets a plausible but wrong type and length. This drives all three through a
    // real counter and checks the fields survive.
    let mut xinu = Xinu::new();
    for _ in 0..12 {
        let xtype = xinu.xtype();
        let packet = write_packet(&mut xinu, 0x0102, 0x0003, b"abc").unwrap();
        let parsed = read_packet_from(&packet, xtype);
        assert_eq!(parsed.msg_type, 0x0102, "xtype {xtype}");
        assert_eq!(parsed.payload, b"abc", "xtype {xtype}");
    }
}

fn read_packet_from(buf: &[u8], xtype: u32) -> p2pwire_fasttrack::Packet<'_> {
    p2pwire_fasttrack::read_packet_with_xtype(buf, xtype)
        .unwrap_or_else(|e| panic!("xtype {xtype}: {e}"))
}

#[test]
fn the_counter_advances_as_in_xinu_xor_not_size_plus_type() {
    // fasttrackProto.ml: ciphers.in_xinu <- Int64.logxor ciphers.in_xinu
    //   (Int64.logand (Int64.lognot (Int64.of_int (size + msg_type))) int64_ffffffff);
    // A 32-bit complement of (size + msg_type), XORed in. So layer 0 -> layer 1 flips the
    // permutation for most packets, which is the whole point.
    let mut xinu = Xinu::new();
    let before = xinu.value();
    xinu.advance(0x0102, 3);
    let expected = before ^ !(0x0102u32.wrapping_add(3));
    assert_eq!(xinu.value(), expected);

    // And it is a 32-bit value: the complement must not sign-extend.
    let mut xinu = Xinu::new();
    xinu.advance(0, 0);
    assert_eq!(xinu.value(), 0x51 ^ 0xFFFF_FFFF);
}

#[test]
fn the_flag_byte_selects_the_body_prefix_and_is_not_the_message_type() {
    // msg_flags = (msg_type land 0xff00) lsr 8; msg_type = msg_type land 0xff.
    assert_eq!(UNICAST_FLAG, 0x80);
    assert_eq!(SIGNED_FLAG, 0xc0);

    // A unicast packet: 13 bytes of addressing between the header and the payload.
    let mut xinu = Xinu::new();
    let mut addr = Vec::new();
    addr.extend_from_slice(&[10, 0, 0, 1]); // source ip
    addr.extend_from_slice(&[0x1F, 0x90]); // source port
    addr.extend_from_slice(&[10, 0, 0, 2]); // dest ip
    addr.extend_from_slice(&[0x1F, 0x91]); // dest port
    addr.push(3); // hops
    addr.extend_from_slice(b"payload");
    let packet = write_packet(&mut xinu, 0x8001, 0, &addr).unwrap();
    let parsed = read_packet_from(&packet, 0);
    assert_eq!(parsed.flags(), 0x80);
    assert_eq!(parsed.msg_type & 0xFF, 0x01, "the type is the low byte");
    assert_eq!(parsed.payload, b"payload", "the 13 addressing bytes are not payload");

    // A direct packet has no prefix at all: the whole body is payload.
    let mut xinu = Xinu::new();
    let packet = write_packet(&mut xinu, 0x0001, 0, b"payload").unwrap();
    let parsed = read_packet_from(&packet, 0);
    assert_eq!(parsed.flags(), 0x00);
    assert_eq!(parsed.payload, b"payload");

    // A broadcast packet: 9 bytes.
    let mut xinu = Xinu::new();
    let mut baddr = Vec::new();
    baddr.extend_from_slice(&[10, 0, 0, 1]);
    baddr.extend_from_slice(&[0x1F, 0x90]);
    baddr.extend_from_slice(&[0x00, 0x00]);
    baddr.push(2);
    baddr.extend_from_slice(b"bc");
    let packet = write_packet(&mut xinu, 0xc001, 0, &baddr).unwrap();
    let parsed = read_packet_from(&packet, 0);
    assert_eq!(parsed.flags(), 0xc0);
    assert_eq!(parsed.payload, b"bc");
}

#[test]
fn a_k_packet_declaring_more_than_it_carries_is_refused() {
    // `packet_size` returns `size + 5`, and the reader waits for that many bytes. A packet that
    // declares more than it has is incomplete, not a short payload.
    let mut xinu = Xinu::new();
    let packet = write_packet(&mut xinu, 0x0001, 0, &[0u8; 40]).unwrap();
    assert!(read_packet_with_xtype(&packet[..packet.len() - 1], 0).is_err());
    // Fewer than 5 bytes cannot hold the marker and the header.
    assert!(read_packet(b"K").is_err());

    // A five-byte packet declaring a non-zero length is incomplete. Note that
    // `K\x00\x01\x00\x00` is NOT an error: under xtype 0 it is msg_type 0x0100 with length 0, a
    // legal empty direct packet. Only an over-declaration is truncation.
    assert!(read_packet(b"K\x00\x00\x00\x05").is_err(), "declares 5, carries 0");
    assert_eq!(read_packet(b"K\x00\x01\x00\x00").unwrap().size, 0, "a legal empty packet");
}

fn read_packet_with_xtype(
    buf: &[u8],
    xtype: u32,
) -> Result<p2pwire_fasttrack::Packet<'_>, p2pwire_fasttrack::FasttrackError> {
    p2pwire_fasttrack::read_packet_with_xtype(buf, xtype)
}

#[test]
fn a_flag_declaring_a_prefix_longer_than_its_body_is_refused() {
    // A unicast packet whose declared length is 5 cannot hold the 13 address bytes. Subtracting the
    // prefix from a shorter body would underflow, and taking the payload anyway would slice past
    // the end - so this is a malformed packet, not a short one.
    let mut xinu = Xinu::new();
    for bad_len in [0u16, 1, 12] {
        let header = p2pwire_fasttrack::encode_header(0x8001, bad_len, xinu.xtype());
        let mut packet = vec![b'K'];
        packet.extend_from_slice(&header);
        packet.extend_from_slice(&vec![0u8; bad_len as usize]);
        let xtype = xinu.xtype();
        assert_eq!(
            p2pwire_fasttrack::read_packet_with_xtype(&packet, xtype),
            Err(p2pwire_fasttrack::FasttrackError::PrefixTooLong),
            "a unicast packet declaring {bad_len}"
        );
    }
    // Exactly 13 is legal: the prefix alone with an empty payload.
    let header = p2pwire_fasttrack::encode_header(0x8001, 13, xinu.xtype());
    let mut packet = vec![b'K'];
    packet.extend_from_slice(&header);
    packet.extend_from_slice(&[0u8; 13]);
    let xtype = xinu.xtype();
    let parsed = p2pwire_fasttrack::read_packet_with_xtype(&packet, xtype).unwrap();
    assert!(parsed.payload.is_empty());
    let _ = &mut xinu;
}

#[test]
fn the_three_permutations_are_distinguishable_from_one_header() {
    // The same four bytes read as the three xtypes produce three different (type, length) pairs -
    // which is why this cannot be inferred and must be driven by the counter.
    // get_xinu, with b[0..4] being the four bytes after the marker:
    //   xtype 0: msg_lo=b0, msg_hi=b1, len_hi=b2, len_lo=b3
    //   xtype 1: msg_hi=b0, len_hi=b1, msg_lo=b2, len_lo=b3
    //   xtype 2: msg_hi=b0, len_lo=b1, len_hi=b2, msg_lo=b3
    let bytes = [0x34u8, 0x12, 0x00, 0x56];
    assert_eq!(p2pwire_fasttrack::decode_header(&bytes, 0), (0x1234, 0x0056));
    assert_eq!(p2pwire_fasttrack::decode_header(&bytes, 1), (0x3400, 0x1256));
    assert_eq!(p2pwire_fasttrack::decode_header(&bytes, 2), (0x3456, 0x0012));
    // And encoding is the inverse.
    for xtype in 0..3 {
        let (t, l) = p2pwire_fasttrack::decode_header(&bytes, xtype);
        assert_eq!(p2pwire_fasttrack::encode_header(t, l, xtype), bytes, "xtype {xtype}");
    }
}
