//! `Q2` field offsets, written from the five mutants that survived because the crate's
//! other tests never reached `Query::from_packet`'s child reads.
//!
//! Every payload below is chosen so that shifting a field by one byte, or reading it
//! little-endian, produces a different value than the one asserted — which is what makes
//! these tests able to fail.

use p2pwire_gnutella2::{Packet, Query};

fn child(name: &[u8], payload: Vec<u8>) -> Packet {
    Packet { name: name.to_vec(), children: vec![], payload, big_endian: false }
}

fn q2(children: Vec<Packet>, payload: Vec<u8>) -> Packet {
    Packet { name: b"Q2".to_vec(), children, payload, big_endian: false }
}

#[test]
fn the_udp_endpoint_is_read_from_its_own_offsets_big_endian() {
    // 10.1.2.3, port 0x1F90 = 8080, key 0x01020304, then a byte the reader ignores at 10.
    let c = child(b"UDP", vec![10, 1, 2, 3, 0x1F, 0x90, 0x01, 0x02, 0x03, 0x04, 0xFF]);
    let q = Query::from_packet(&q2(vec![c], vec![0u8; 16])).expect("decode");
    let u = q.udp.expect("a UDP child");
    assert_eq!(u.addr, [10, 1, 2, 3], "the address starts at byte 0 of the child");
    assert_eq!(u.port, 8080, "big-endian: 0x1F90, not 0x901F");
    assert_eq!(u.key, Some(0x0102_0304), "the key follows the port, big-endian");
}

#[test]
fn the_query_key_starts_at_byte_zero() {
    let c = child(b"QKY", vec![0x11, 0x22, 0x33, 0x44]);
    let q = Query::from_packet(&q2(vec![c], vec![0u8; 16])).expect("decode");
    assert_eq!(q.query_key, Some(0x1122_3344));
}

#[test]
fn a_sixteen_byte_size_restriction_is_two_big_endian_u64s() {
    let mut p = vec![];
    p.extend_from_slice(&0x0100u64.to_be_bytes());
    p.extend_from_slice(&0x0200u64.to_be_bytes());
    let q = Query::from_packet(&q2(vec![child(b"SZR", p)], vec![0u8; 16])).expect("decode");
    assert_eq!(q.min_size, Some(0x0100), "the low half is the first eight bytes");
    assert_eq!(q.max_size, Some(0x0200), "and the high half the second eight");
}

#[test]
fn a_seventeen_byte_payload_starting_with_zero_takes_its_guid_from_byte_one() {
    // The separator written twice: the GUID is `payload[1..17]`, not `[2..18]`.
    let mut p = vec![0u8];
    p.extend((0..16u8).map(|i| i.wrapping_mul(3)));
    let q = Query::from_packet(&q2(vec![], p)).expect("decode");
    let mut want = [0u8; 16];
    for (i, b) in want.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(3);
    }
    assert_eq!(q.guid, want);
}
