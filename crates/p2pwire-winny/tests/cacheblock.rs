//! The key cache block: `CKey::mf_CKey_0110` (`71/CKey.cpp:651`), the only per-key body
//! in the artefact that is written to a file and read back from one.
//!
//! Layout, from the writer's own offsets:
//!
//! ```text
//!  0..16   random filler
//! 16..20   four bytes: an MD5 or a running counter, depending on `m_int_unk203`
//! 20..24   m_uint_unk13
//! 24..28   m_uint_unk204
//! 28..32   m_time_
//! 32..48   m_hash_tabun
//! 48..59   m_char11_nazo2
//! 59       unused
//! 60       m_int_len
//! 61       m_bln_unk308
//! 62       m_int_len, again
//! 63       m_bln_unk302
//! 64..     the name, 241 or 256 bytes, then (if `m_bln_unk308`) 11 more bytes and an int
//!          then one availability byte per cache block, `mf_CKey_0190(i)`
//! ```
//!
//! **Byte 62 receives `m_int_len` too.** The writer does
//! `gbuf[62] = *((char *)&m_int_lenOriginalFilename_)` and `gbuf[60]` is set separately
//! by `mf_CKey_0020`; two adjacent offsets carry the same field, so one of them is dead
//! weight rather than a second field. Both are emitted and the discrepancy is named here
//! instead of being tidied into a single byte that the artefact never wrote.
//!
//! The cipher is three stages and the last of them is keyed by the plaintext: twelve
//! bytes at offset 20 are copied *before* anything is encrypted, and after the first two
//! stages they are the key for everything from offset 64 on. A reader that deciphers in
//! one pass cannot recover it — the key does not exist until the first two stages ran.

use p2pwire_winny::cacheblock::{CacheBlock, Header};

fn header() -> Header {
    Header {
        md5: Some([0x11, 0x22, 0x33, 0x44]),
        counter: 0xDEAD_BEEF,
        unk13: 0x0001_0004,
        unk204: 0x9876_5432,
        time: 1_700_000_000,
        hash: [0xA5; 16],
        nazo2: *b"11bytesnazo",
        len_b60: 7,
        port_zero: true,
        len_b62: 7,
        flag302: false,
    }
}

#[test]
fn the_header_is_a_fixed_sixty_four_bytes_with_doubled_length_bytes() {
    let h = header();
    let bytes = h.encode(&[0u8; 16], &[]);
    assert_eq!(bytes.len(), 64);
    assert_eq!(&bytes[..16], &[0u8; 16], "the filler is supplied by the caller");
    // Offsets 16..20 hold the MD5 form *or* the counter, never both: `md5` is `Some` in
    // this fixture, so the four bytes are the digest's.
    assert_eq!(&bytes[16..20], &[0x11, 0x22, 0x33, 0x44]);
    // +20 is `m_uint_unk13` and +24 is `m_uint_unk204`; my first version of this test
    // put the second at +20 and effectively asserted the file had no `unk13` at all.
    assert_eq!(&bytes[20..24], &0x0001_0004u32.to_le_bytes());
    assert_eq!(&bytes[24..28], &0x9876_5432u32.to_le_bytes());
    assert_eq!(&bytes[28..32], &1_700_000_000u32.to_le_bytes());
    assert_eq!(&bytes[32..48], &[0xA5; 16]);
    assert_eq!(&bytes[48..59], b"11bytesnazo");
    assert_eq!(bytes[60], 7);
    assert_eq!(bytes[61], 1);
    assert_eq!(bytes[62], 7, "byte 62 carries the same field as byte 60");
    assert_eq!(bytes[63], 0);
}

#[test]
fn availability_is_one_byte_per_block_after_the_name() {
    let blocks = CacheBlock {
        header: header(),
        filler: [0u8; 16],
        name: b"song.mp3".to_vec(),
        name_extension: None,
        avail: vec![1, 0, 1, 1],
    };
    let wire = blocks.encode_plain();
    // Without `port_zero` the name is padded to 256 and nothing else follows it.
    assert_eq!(wire.len(), 64 + 256 + 4);
    assert_eq!(&wire[64 + 256..], &[1, 0, 1, 1]);
}

#[test]
fn the_long_name_form_costs_seventy_one_extra_bytes() {
    // `if (m_bln_unk308)`: 241-byte name, 11 bytes, an int, then 256 more.
    let mut h = header();
    h.port_zero = false;
    let b = CacheBlock {
        header: h,
        filler: [0u8; 16],
        name: b"song.mp3".to_vec(),
        name_extension: Some((*b"extcharsstu", 0x1234_5678)),
        avail: vec![1, 0],
    };
    let wire = b.encode_plain();
    assert_eq!(wire.len(), 64 + 241 + 11 + 4 + 256 + 2);
    assert_eq!(&wire[64 + 241..64 + 252], b"extcharsstu");
    assert_eq!(&wire[64 + 252..64 + 256], &0x1234_5678u32.to_le_bytes());
}

#[test]
fn the_last_cipher_stage_is_keyed_by_twelve_plaintext_bytes() {
    // Twelve bytes at offset 20 are copied before encryption and become the fourth
    // stage's key, so a reader must run the first two stages first.
    let b = CacheBlock {
        header: header(),
        filler: [0u8; 16],
        name: b"song.mp3".to_vec(),
        name_extension: None,
        avail: vec![1, 0, 1],
    };
    let plain = b.encode_plain();
    let key: Vec<u8> = plain[20..32].to_vec();
    let wire = b.encode();
    // Stage one rewrites 16..20 and stage two everything from 20 on, so the twelve key
    // bytes are *not* in the clear in the output — they only exist before stage one.
    assert_ne!(&wire[20..32], &key[..], "the key bytes are enciphered too");
    // The reader's job, and the order is forced: decrypt stage three first, keyed by the
    // twelve bytes that only become readable after stages one and two have run. Doing it
    // in the write order cannot work.
    let mut probe = wire.clone();
    let mut rc4 = p2pwire_winny::Rc4::new(p2pwire_winny::cacheblock::KEY_HEADER);
    rc4.apply(&mut probe[16..20]);
    // Stage two is 44 bytes, so it must be applied once and over its whole span:
    // applying it twice to a prefix re-enciphers it, which is what this test did first.
    let mut rc4 = p2pwire_winny::Rc4::new(p2pwire_winny::cacheblock::KEY_BODY);
    rc4.apply(&mut probe[20..64]);
    assert_eq!(&probe[20..32], &key[..], "two stages recover the key");
    assert_ne!(&probe[64..], &plain[64..], "the tail is still stage-three");
    let mut rc4 = p2pwire_winny::Rc4::new(&key);
    rc4.apply(&mut probe[64..]);
    assert_eq!(probe[64..], plain[64..], "and the fourth stage is keyed by 20..32");
    assert_eq!(probe, plain, "the whole block round-trips");
}

#[test]
fn offset_fifty_nine_is_reserved_and_the_two_length_bytes_can_disagree() {
    // Two things the first version of these tests could not catch, because the fixture
    // had `len_b60 == len_b62` and never looked at byte 59:
    //
    // * byte 59 is written by nobody, so it stays zero whatever else the caller sets;
    // * bytes 60 and 62 are separate offsets. The artefact sets both from one field, but
    //   the file has room for two, and collapsing them would hide a writer that set one.
    let mut h = header();
    h.len_b60 = 9;
    h.len_b62 = 200;
    let bytes = h.encode(&[0u8; 16], &[]);
    assert_eq!(bytes[59], 0);
    assert_eq!(bytes[60], 9);
    assert_eq!(bytes[62], 200, "not copied from byte 60");
}

#[test]
fn the_long_form_is_two_hundred_and_forty_one_bytes_where_the_short_one_is_two_fifty_six() {
    // `memcpy(gbuf+64, name, 241)` against `memcpy(gbuf+64, name, 256)`. A name of 250
    // bytes therefore fits the short form whole and is cut in the long one, which is how
    // the two memcpys are told apart — swapping them preserves every total length.
    let long_name = vec![b'x'; 250];
    let mut h = header();
    h.port_zero = true;
    let short = CacheBlock {
        header: h.clone(), filler: [0u8; 16],
        name: long_name.clone(), name_extension: None, avail: vec![],
    };
    assert_eq!(short.encode_plain().len(), 64 + 256);
    let short_bytes = short.encode_plain();
    assert!(short_bytes[64..64 + 250].iter().all(|&b| b == b'x'),
        "the short form keeps all 250 bytes");
    h.port_zero = false;
    let long = CacheBlock {
        header: h, filler: [0u8; 16],
        name: long_name, name_extension: Some(([0u8; 11], 0)), avail: vec![],
    };
    assert_eq!(long.encode_plain().len(), 64 + 241 + 11 + 4 + 256);
    assert_eq!(&long.encode_plain()[64 + 240..64 + 241], b"x");
    assert_eq!(&long.encode_plain()[64 + 241..64 + 252], &[0u8; 11], "truncated at 241");
}

// --- `Header::parse`, which had no test at all until a mutation showed the hole -------------
//
// `Header::encode` was covered; the parser that reads these bytes off the network was not.
// Every field below is written into a **hand-built** 64-byte array rather than through `encode`,
// so an inverted flag cannot cancel itself out on a round trip.


#[test]
fn parse_reads_every_field_from_its_own_offset() {
    let mut b = [0u8; 64];
    b[..16].copy_from_slice(&[0xF0; 16]);
    b[16..20].copy_from_slice(&0x1122_3344u32.to_le_bytes());
    b[20..24].copy_from_slice(&0x0001_0004u32.to_le_bytes());
    b[24..28].copy_from_slice(&0x9876_5432u32.to_le_bytes());
    b[28..32].copy_from_slice(&1_700_000_000u32.to_le_bytes());
    b[32..48].copy_from_slice(&[0xA5; 16]);
    b[48..59].copy_from_slice(b"11bytesnazo");
    b[60] = 7;
    b[61] = 1;
    b[62] = 7;
    b[63] = 0;

    let (h, filler) = Header::parse(&b).expect("sixty-four bytes is a header");
    assert_eq!(filler, [0xF0; 16], "the filler is returned, not interpreted");
    assert_eq!(h.counter, 0x1122_3344);
    assert_eq!(h.md5, None, "the parser always takes the counter form");
    assert_eq!(h.unk13, 0x0001_0004);
    assert_eq!(h.unk204, 0x9876_5432);
    assert_eq!(h.time, 1_700_000_000);
    assert_eq!(h.hash, [0xA5; 16]);
    assert_eq!(&h.nazo2, b"11bytesnazo");
    assert_eq!((h.len_b60, h.len_b62), (7, 7), "bytes 60 and 62 are separate fields");
    assert!(h.port_zero, "byte 61 is 1");
    assert!(!h.flag302, "byte 63 is 0");
}

#[test]
fn the_two_flags_are_not_swapped_and_zero_means_false() {
    let mut b = [0u8; 64];
    b[61] = 0;
    b[63] = 1;
    let (h, _) = Header::parse(&b).expect("sixty-four bytes is a header");
    assert!(!h.port_zero, "byte 61 is 0");
    assert!(h.flag302, "byte 63 is 1");
}

#[test]
fn sixty_three_bytes_is_not_a_header() {
    assert!(Header::parse(&[0u8; 63]).is_none());
    assert!(Header::parse(&[0u8; 64]).is_some());
}
