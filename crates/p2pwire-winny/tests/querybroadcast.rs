//! Tags 12 and 15: a query broadcast — two strings and a word.
//!
//! ```text
//! /* mf_CMainControl_0870, 71/CMainControl.cpp:4796 — the writer */
//! local_02[0] = 12;
//! strcpy(local_00, arg_0);                 // name one at body 0
//! strcpy(local_00+256, arg_1);             // name two at body 256
//! *((int *)(local_00+272)) = m_int_unk41;  // a word at body 272
//! mf_CMainControl_0370(local_01, local_02, 277);
//!
//! /* the dispatcher, :4198 and :4204 — neither has a length guard */
//! if (local_04==12) { mf_CMainControl_1110(arg_0, local_21, local_21+256, *((int *)(local_21+272)), false); continue; }
//! if (local_04==15) { mf_CMainControl_1110(arg_0, local_22, local_22+256, *((int *)(local_22+272)), true);  continue; }
//! ```
//!
//! Two things the shape forces into the open:
//!
//! * **The second name's field is sixteen bytes, not 256.** The `strcpy` at body 256 can
//!   write up to 256 bytes, but the word at body 272 is written *after* it and the message
//!   is sent as 277 bytes — so only sixteen bytes of the second name survive, and a longer
//!   one has its seventeenth byte onwards overwritten by the word. The receiver then reads
//!   it as a C string from body 256, straight through the word's bytes.
//! * **Neither branch checks the length.** Every other body in the dispatcher has an
//!   `local_03` guard; 12 and 15 have none, so a short message is read to body 272
//!   regardless. [`MIN_GUARD`] is recorded as zero because that is what the source does,
//!   and [`QueryBroadcast::parse`] requires the full 277 because reading past a buffer is
//!   what this crate will not do.

use p2pwire_winny::querybroadcast::{QueryBroadcast, BODY_LEN, MIN_GUARD, NAME_FIELD, TAG_QUERY, TAG_QUERY_BBS, WIRE_LEN};

fn sample() -> QueryBroadcast {
    QueryBroadcast {
        name: b"first".to_vec(),
        name2: b"second".to_vec(),
        word: 0x0000_0007,
    }
}

#[test]
fn the_message_is_two_hundred_and_seventy_seven_bytes_with_the_word_eight_bytes_behind_the_second_name() {
    let w = sample().encode(TAG_QUERY).expect("encode");
    assert_eq!(WIRE_LEN, 277);
    assert_eq!(w.len(), WIRE_LEN);
    assert_eq!(BODY_LEN, 276);
    assert_eq!(NAME_FIELD, 256, "the writer's `strcpy` strides by 256");
    assert_eq!(w[0], 12);
    assert_eq!(&w[1..6], b"first");
    assert_eq!(w[6], 0, "the first name is NUL-terminated at body 5");
    // The second name begins at body 256, i.e. wire 257.
    assert_eq!(&w[257..263], b"second");
    assert_eq!(w[263], 0);
    // And the word sits at body 272 — sixteen bytes of room after the second name starts.
    assert_eq!(&w[273..277], &7u32.to_le_bytes());
    assert_eq!(TAG_QUERY_BBS, 15);
}

#[test]
fn the_second_name_has_sixteen_bytes_before_the_word_overwrites_it() {
    // A second name of exactly 15 bytes and its NUL fill the gap and stop.
    let fits = QueryBroadcast { name: b"a".to_vec(), name2: b"0123456789abcde".to_vec(), word: 1 };
    let w = fits.encode(TAG_QUERY).expect("encode");
    assert_eq!(&w[257..272], b"0123456789abcde");
    assert_eq!(w[272], 0, "the NUL still has a byte to live in");
    assert_eq!(&w[273..277], &1u32.to_le_bytes());

    // One byte more and the NUL no longer fits. The crate will not encode it — that is the
    // point — so the bytes are built the way the artefact builds them: `strcpy` writes the
    // name past its sixteen bytes and the word is then written over the seventeenth.
    let over = QueryBroadcast { name: b"a".to_vec(), name2: b"0123456789abcdef".to_vec(), word: 1 };
    assert!(matches!(
        over.encode(TAG_QUERY),
        Err(p2pwire_winny::WinnyError::UnterminatedName { field: 16 })
    ));
    let mut ow = vec![0u8; 277];
    ow[0] = TAG_QUERY;
    ow[1] = b'a';
    ow[257..273].copy_from_slice(b"0123456789abcdef");
    ow[273..277].copy_from_slice(&1u32.to_le_bytes());
    // No terminator between the name and the word, so a reader taking the second field as a
    // C string runs into the word's bytes — which is what the receiver does and what the
    // crate refuses.
    assert!(QueryBroadcast::parse(&ow).is_err(), "a sixteen-byte second name cannot be delimited");
    assert!(QueryBroadcast::parse(&w).is_ok());
}

#[test]
fn neither_branch_guards_the_length_and_the_crate_requires_all_of_it() {
    assert_eq!(MIN_GUARD, 0, "12 and 15 have no `local_03` check at all");
    let w = sample().encode(TAG_QUERY).expect("encode");
    assert!(QueryBroadcast::parse(&w[..276]).is_err(), "one byte short is refused");
    assert!(QueryBroadcast::parse(&w[..273]).is_err(), "the word alone is refused");
    assert!(QueryBroadcast::parse(&[]).is_err());
    assert!(QueryBroadcast::parse(&w).is_ok());
}

#[test]
fn tag_fifteen_is_the_same_shape_and_the_flag_is_the_only_difference() {
    let a = sample();
    let q = a.encode(TAG_QUERY).expect("encode");
    let b = a.encode(TAG_QUERY_BBS).expect("encode");
    assert_eq!(q[1..], b[1..], "the bodies are identical");
    assert_eq!(q[0], 12);
    assert_eq!(b[0], 15);
    assert_eq!(QueryBroadcast::parse(&q).expect("parse"), a);
    assert_eq!(QueryBroadcast::parse(&b).expect("parse"), a);
}

#[test]
fn a_name_too_long_for_its_field_is_refused_rather_than_truncated() {
    let long = QueryBroadcast { name: vec![b'x'; 256], name2: b"b".to_vec(), word: 0 };
    assert!(long.encode(TAG_QUERY).is_err(), "a 256-byte first name has no room for a terminator");
    let fits = QueryBroadcast { name: vec![b'x'; 255], name2: b"b".to_vec(), word: 0 };
    assert!(QueryBroadcast::parse(&fits.encode(TAG_QUERY).expect("encode")).is_ok(), "255 plus a terminator fits");
}

#[test]
fn a_tag_outside_the_pair_is_refused() {
    let mut w = sample().encode(TAG_QUERY).expect("encode");
    w[0] = 11;
    assert!(matches!(
        QueryBroadcast::parse(&w),
        Err(p2pwire_winny::WinnyError::WrongTag { got: 11, .. })
    ));
}
