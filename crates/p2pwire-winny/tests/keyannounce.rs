//! Tag 11, the key announce: `mf_CMainControl_0890` writes it (`71/CMainControl.cpp:5255`),
//! `mf_CMainControl_0900` handles it (`:5279`), and the dispatcher at `:4192` guards it.
//!
//! ```text
//! writer:  local_25[0] = 11;
//!          *(int *)(local_25+1)  = m_int_unk32;
//!          *(int *)(local_25+5)  = m_int_unk31;      // the block's first index
//!          *(int *)(local_25+9)  = m_int_unk30;      // how many blocks
//!          mf_CMainControl_0370(host, local_25, 33); // so +12..28 is the hash
//!          *((unsigned int *)(local_25+29)) = m_uint_unk13;
//! reader:  if (tag == 11 && len >= 32) {
//!              char *d = data;
//!              mf_CMainControl_0900(host, *(int*)(d), *(int*)(d+4), *(int*)(d+8),
//!                                   d+12, *((unsigned int *)(d+28)));
//!          }
//! ```
//!
//! Two details worth stating rather than tidying. The guard checks **32** bytes but the
//! writer sends **33**: `d+28` is a word whose last byte only exists because the caller
//! passed 33, so the field is read past the length the guard approved. And the writer
//! packs its three words **unpacked** — at offsets 1, 5, 9 — not at four-byte alignment.

use p2pwire_winny::keyannounce::{KeyAnnounce, TAG, WIRE_LEN, MIN_GUARD};

fn sample() -> KeyAnnounce {
    KeyAnnounce {
        unk32: 0x1234_5678,
        unk31: 0,
        unk30: 32,
        hash: [0x5A; 16],
        unk13: 0x0001_0004,
    }
}

#[test]
fn the_announce_is_thirty_three_bytes_and_unpacks_its_words_at_one_five_and_nine() {
    let w = sample().encode();
    assert_eq!(w.len(), WIRE_LEN);
    assert_eq!(WIRE_LEN, 33);
    assert_eq!(w[0], 11, "the literal from the writer, not the constant under test");
    assert_eq!(TAG, 11);
    assert_eq!(&w[1..5], &0x1234_5678u32.to_le_bytes());
    assert_eq!(&w[5..9], &0u32.to_le_bytes());
    assert_eq!(&w[9..13], &32u32.to_le_bytes());
    assert_eq!(&w[13..29], &[0x5A; 16], "the hash lands at +12, a byte after the third word");
    assert_eq!(&w[29..33], &0x0001_0004u32.to_le_bytes());
}

#[test]
fn the_guard_approves_thirty_two_bytes_for_a_thirty_three_byte_message() {
    // `if (! (local_04!=11||local_03<32) )` — 32, not 33.
    assert_eq!(MIN_GUARD, 32);
    // Both lengths are asserted against literals above; this compares the fields as the
    // compiler would otherwise fold the constant away.
    assert_eq!(WIRE_LEN - MIN_GUARD, 1, "the guard is one byte short of the writer");
    let w = sample().encode();
    assert!(KeyAnnounce::parse(&w[..MIN_GUARD]).is_err(), "at the guard's length the last word is short");
    assert!(KeyAnnounce::parse(&w[..WIRE_LEN]).is_ok());
}

#[test]
fn a_word_claimed_past_the_guard_is_what_the_field_means() {
    // Reading a 32-byte message as the struct would take its last word from bytes that
    // are not there. The crate refuses instead of reading whatever follows.
    let mut short = sample().encode();
    short.truncate(MIN_GUARD);
    assert!(KeyAnnounce::parse(&short).is_err());
    // And a message one byte long is not a tag.
    assert!(KeyAnnounce::parse(&[TAG]).is_err());
    assert!(KeyAnnounce::parse(&[]).is_err());
}

#[test]
fn the_announce_round_trips() {
    let a = sample();
    assert_eq!(KeyAnnounce::parse(&a.encode()).expect("parse"), a);
    let b = KeyAnnounce { unk30: 0, unk31: 100, unk32: -1i32 as u32, ..sample() };
    assert_eq!(KeyAnnounce::parse(&b.encode()).expect("parse"), b);
}

#[test]
fn a_foreign_tag_is_refused_rather_than_read() {
    let mut w = sample().encode();
    w[0] = 17;
    assert!(KeyAnnounce::parse(&w).is_err(), "tag 17 carries a string, not this struct");
    // And the constant itself is the writer's literal: a change to it elsewhere would
    // otherwise move both sides of every comparison in this file at once.
    assert_eq!(TAG, 11);
    // The reader's own dispatch is `local_04 == 11`, so a body tagged 12 is a different
    // message even though its bytes are otherwise this struct's.
    let mut w12 = sample().encode();
    w12[0] = 12;
    assert!(matches!(
        KeyAnnounce::parse(&w12),
        Err(p2pwire_winny::WinnyError::WrongTag { want: 11, got: 12 })
    ));
}
