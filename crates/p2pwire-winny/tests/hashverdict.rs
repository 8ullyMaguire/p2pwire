//! Tags 24, 26 and 27: a 16-byte hash with a four-byte verdict.
//!
//! ```text
//! /* the dispatcher, 71/CMainControl.cpp:4257, 4285, 4294 */
//! if (! (local_04!=24||local_03<17) ) {                  // <-- 17
//!     local_28 = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//!     gbuf20000_hatena2[0] = 27;
//!     memcpy(local_29, local_28, 16);
//!     *((int *)(local_29+16)) = !(mf_CMainControl_1520(local_28,local_28+16)==0) ? 1 : 0;
//!     if (local_02->m_flg_IsBBSPort) continue;
//!     mf_CMainControl_0370(arg_0, gbuf20000_hatena2, 21);   // tag + 16 + 4
//! }
//! if (! (local_04!=26||local_03<20) ) {                  // <-- 20
//!     mf_CMainControl_1500(arg_0, local_31, *((int *)(local_31+16)) != 0);
//! }
//! if (! (local_04!=27||local_03<20) ) {                  // <-- 20
//!     mf_CMainControl_1510(arg_0, local_32, *((int *)(local_32+16)) != 0);
//! }
//!
//! /* the writer for 26, inside mf_CMainControl_1490 at :10468 */
//! local_06[0] = 26;
//! memcpy(local_01, arg_3, 16);
//! *((int *)(local_01+16)) = ...;
//! mf_CMainControl_0370(..., local_06, 21);
//! ```
//!
//! All three carry the same twenty-byte body: the hash, then a word. Tags 26 and 27
//! guard at 20, which is the body exactly. **Tag 24 guards at 17** and then reads a
//! four-byte word at body offset 16 — so a seventeen-byte body is admitted and three
//! bytes past its end are read as the verdict. That is the tag-11 shortfall again, larger:
//! eighteen bytes short of nothing, but three bytes short of the field.
//!
//! Tag 24 is also the one direction that *answers*: it looks the hash up and replies with
//! tag 27 carrying the same hash and `1` or `0`. The crate models the shape and the
//! answer, not the lookup.

use p2pwire_winny::hashverdict::{
    HashVerdict, BODY_LEN, HASH_LEN, MIN_GUARD_ANSWERED, MIN_GUARD_VERDICT, TAG_ANSWER,
    TAG_ASK, TAG_VERDICT,
};

fn sample() -> HashVerdict {
    HashVerdict {
        hash: [0x3C; HASH_LEN],
        verdict: 1,
    }
}

#[test]
fn the_body_is_a_hash_and_a_word_and_the_wire_adds_one_tag_byte() {
    let w = sample().encode(TAG_VERDICT);
    assert_eq!(BODY_LEN, 20);
    assert_eq!(w.len(), 21);
    assert_eq!(w[0], TAG_VERDICT);
    assert_eq!(w[0], 26);
    assert_eq!(&w[1..17], &[0x3C; 16]);
    assert_eq!(&w[17..21], &1u32.to_le_bytes());
    assert_eq!(TAG_ASK, 24);
    assert_eq!(TAG_ANSWER, 27);
}

#[test]
fn the_verdict_tags_guard_the_whole_body_and_the_ask_guards_three_bytes_less() {
    assert_eq!(MIN_GUARD_VERDICT, 20);
    assert_eq!(MIN_GUARD_VERDICT, BODY_LEN, "26 and 27 guard the body exactly");
    assert_eq!(MIN_GUARD_ANSWERED, 17);
    assert_eq!(MIN_GUARD_ANSWERED + 3, BODY_LEN, "24 admits a body three bytes short of the word it reads");
    // And the crate refuses the short body rather than reading past it. The guard's 17
    // counts the tag, so the shortest body it admits is sixteen bytes — no word at all.
    let w = sample().encode(TAG_ASK);
    assert!(HashVerdict::parse(&w[..MIN_GUARD_ANSWERED]).is_err(), "17 bytes: hash only, no word");
    assert!(HashVerdict::parse(&w[..MIN_GUARD_ANSWERED + 3]).is_err(), "20 bytes: the body without its tag");
    assert!(HashVerdict::parse(&w).is_ok(), "21 bytes: what the writer emits");
}

#[test]
fn the_answer_carries_the_question_s_hash_and_a_boolean() {
    // `*((int *)(local_29+16)) = !(mf_CMainControl_1520(...)==0) ? 1 : 0;`
    let yes = HashVerdict { hash: [0x11; 16], verdict: 1 }.encode(TAG_ANSWER);
    let no = HashVerdict { hash: [0x11; 16], verdict: 0 }.encode(TAG_ANSWER);
    assert_eq!(&yes[1..17], &no[1..17], "the hash is echoed unchanged");
    assert_eq!(yes[17], 1);
    assert_eq!(no[17], 0);
    // The writer assigns 1 or 0, so any other word is not one it could have produced.
    assert!(HashVerdict::parse(&yes).map(|v| v.verdict == 1).unwrap_or(false));
    assert!(HashVerdict::parse(&no).map(|v| v.verdict == 0).unwrap_or(false));
}

#[test]
fn a_word_other_than_zero_or_one_is_read_as_the_handler_reads_it() {
    // `*((int *)(local_31+16)) != 0` — a bool, so anything non-zero is true. Kept as the
    // raw word rather than folded, because folding would lose what arrived.
    let mut w = sample().encode(TAG_VERDICT);
    w[17..21].copy_from_slice(&0xDEAD_BEEFu32.to_le_bytes());
    let v = HashVerdict::parse(&w).expect("parse");
    assert_eq!(v.verdict, 0xDEAD_BEEF);
    assert!(v.verdict != 0, "the handler's reading of it would be true");
}

#[test]
fn the_word_is_four_bytes_and_not_folded_to_a_boolean_on_the_way_out() {
    // The handlers read `!= 0`, but the field is a word: a value with high bits set has to
    // survive the round trip, or the crate would be claiming a boolean the artefact does
    // not send. `0xDEADBEEF` through encode must be `ef be ad de` on the wire.
    let v = HashVerdict { hash: [0; 16], verdict: 0xDEAD_BEEF };
    let w = v.encode(TAG_VERDICT);
    assert_eq!(&w[17..21], &[0xEF, 0xBE, 0xAD, 0xDE]);
    assert_eq!(HashVerdict::parse(&w).expect("parse").verdict, 0xDEAD_BEEF);
    // And 2, the smallest value a fold would destroy.
    let two = HashVerdict { hash: [0; 16], verdict: 2 }.encode(TAG_VERDICT);
    assert_eq!(&two[17..21], &2u32.to_le_bytes());
    assert_eq!(HashVerdict::parse(&two).expect("parse").verdict, 2);
}

#[test]
fn only_the_three_tags_are_accepted() {
    for good in [TAG_ASK, TAG_VERDICT, TAG_ANSWER] {
        assert!(HashVerdict::parse(&sample().encode(good)).is_ok());
    }
    for bad in [23u8, 25, 28, 0] {
        let mut w = sample().encode(TAG_VERDICT);
        w[0] = bad;
        assert!(matches!(
            HashVerdict::parse(&w),
            Err(p2pwire_winny::WinnyError::WrongTag { .. })
        ));
    }
}

#[test]
fn the_round_trip_holds_under_each_tag() {
    let a = sample();
    for tag in [TAG_ASK, TAG_VERDICT, TAG_ANSWER] {
        let p = HashVerdict::parse(&a.encode(tag)).expect("parse");
        assert_eq!(p, a);
    }
}
