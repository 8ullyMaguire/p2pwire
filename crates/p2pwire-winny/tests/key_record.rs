//! The key record's two forms and its two truncations.
//!
//! The record is twelve bytes of addressing either way — an address and port, then either a
//! second address and port or six zero bytes — so the forms are told apart by value, never by
//! length. The truncations are eleven bytes for `unk2` (the reader clamps to eleven) and 255
//! for the filename (its length goes in one byte).

use p2pwire_winny::query::KeyEntry;

fn record() -> KeyEntry {
    KeyEntry {
        addr1: [1, 2, 3, 4],
        port1: 0x1234,
        addr2: [5, 6, 7, 8],
        port2: 0x5678,
        unk0: 0,
        hash: [0; 16],
        filename: Vec::new(),
        unk1: [0; 11],
        unk2: Vec::new(),
        unk10: 0,
        unk11: 0,
        time: 0,
        flag002: false,
        flag12: 0,
        indirect: false,
    }
}

#[test]
fn indirect_needs_both_halves_to_be_absent() {
    // Both absent: relayed.
    let mut k = record();
    k.addr2 = [0; 4];
    k.port2 = 0;
    assert!(k.is_indirect());

    // A second address with no port is not "absent" — it is a malformed or unusual record,
    // and it must not be mistaken for the relay form, which writes six zero bytes.
    k.port2 = 0;
    k.addr2 = [9, 9, 9, 9];
    assert!(!k.is_indirect());

    // And a zero port with an address is the case an OR would get wrong.
    k.addr2 = [0; 4];
    k.port2 = 7;
    assert!(!k.is_indirect(), "a port of seven is present");

    // The explicit flag alone is enough.
    let mut k = record();
    k.indirect = true;
    assert!(k.is_indirect());
}

#[test]
fn the_two_forms_are_the_same_length_and_differ_in_the_six_bytes() {
    let plain = record().encode_key_record();
    let mut relayed = record();
    relayed.addr2 = [0; 4];
    relayed.port2 = 0;
    let relayed = relayed.encode_key_record();
    assert_eq!(plain.len(), relayed.len());
    // addr1 4 + port1 2 = 6, then the six bytes in question.
    assert_eq!(&plain[6..12], &[5, 6, 7, 8, 0x78, 0x56]);
    assert_eq!(&relayed[6..12], &[0; 6]);
}

#[test]
fn a_long_filename_is_cut_at_255_and_says_so() {
    // 32 bytes of fixed prefix: addr1, port1, addr2, port2, unk0, hash.
    const PREFIX: usize = 4 + 2 + 4 + 2 + 4 + 16;
    let mut k = record();
    k.filename = vec![b'a'; 300];
    let out = k.encode_key_record();
    assert_eq!(out[PREFIX], 255, "the length byte says 255");
    assert_eq!(&out[PREFIX + 1..PREFIX + 256], &[b'a'; 255]);

    // Under the cap the name goes whole, so the cap is 255 and not 128.
    let mut k = record();
    k.filename = vec![b'b'; 200];
    let out = k.encode_key_record();
    assert_eq!(out[PREFIX], 200);
    assert_eq!(&out[PREFIX + 1..PREFIX + 201], &[b'b'; 200]);
}

#[test]
fn unk2_is_cut_at_eleven() {
    const PREFIX: usize = 4 + 2 + 4 + 2 + 4 + 16;
    let eleven = record();
    let base = eleven.encode_key_record().len();
    // Eleven bytes after the name and its two terminators, the eleven-byte unk1, and the
    // count byte: the record ends with unk2, so twelve bytes of input add nothing.
    let mut twelve = record();
    twelve.unk2 = vec![7; 12];
    let out = twelve.encode_key_record();
    assert_eq!(out.len(), base + 11, "eleven bytes written, not twelve");
    // After unk2 the record still writes unk10, unk11, time and the two flag bytes: twelve.
    let start = out.len() - 12 - 11;
    assert_eq!(out[start..start + 11], [7; 11]);
    // The count byte sits immediately before them.
    assert_eq!(out[start - 1], 11);
}
