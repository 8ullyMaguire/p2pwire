
//! Emit the Q2 that CQuerySearch::ToG2Packet would write for the fixture in
//! `q2_writer.py`, so a second transcription can be compared byte-for-byte.
use p2pwire_gnutella2::{Hash, Query, UdpEndpoint};

fn main() {
    let mut sha1 = [0u8; 20];
    for (i, b) in sha1.iter_mut().enumerate() { *b = i as u8; }
    let mut tiger = [0u8; 24];
    for (i, b) in tiger.iter_mut().enumerate() { *b = 0xA0 + i as u8; }

    let q = Query {
        hash: Some(Hash::BitPrint { sha1, tiger }),
        keywords: None,
        metadata: None,
        min_size: Some(1_000_000),
        max_size: Some(2_000_000),
        want_url: true,
        want_dn: true,
        want_metadata: false,
        want_comments: false,
        want_partial: false,
        firewall: false,
        udp: Some(UdpEndpoint { addr: [192, 0, 2, 7], port: 6346, key: None }),
        query_key: None,
        guid: [0x42; 16],
    };
    let bytes = q.to_packet().unwrap().encode().unwrap();
    for b in bytes { print!("{b:02x}"); }
    println!();
}
