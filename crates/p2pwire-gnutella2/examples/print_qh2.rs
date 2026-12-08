
//! Emit the QH2 that Shareaza's AddHitG2 would write for the fixture in
//! `qh2_writer.py`, so a second transcription can be compared byte-for-byte.
use p2pwire_gnutella2::{Hash, Hit, QueryHit};

fn main() {
    let mut sha1 = [0u8; 20];
    for (i, b) in sha1.iter_mut().enumerate() { *b = i as u8; }
    let mut tiger = [0u8; 24];
    for (i, b) in tiger.iter_mut().enumerate() { *b = 0xA0 + i as u8; }

    let hit = Hit {
        hash: Hash::BitPrint { sha1, tiger },
        extra_hashes: vec![Hash::Ed2k { ed2k: [0x11; 16] }],
        name: Some("a.txt".into()),
        size: Some(500),
        url: None,
        resolve_url: true,
        group: None,
        index: None,
        hit_sources: 0,
        partial: None,
        collection: true,
        bogus: false,
        preview: false,
        preview_url: None,
        big_endian: false,
    };
    let qh2 = QueryHit { hits: vec![hit], big_endian: false };
    let bytes = qh2.to_packet().unwrap().encode().unwrap();
    for b in bytes { print!("{b:02x}"); }
    println!();
}
