//! Tag 4: a node referral — up to thirty at a time.
//!
//! ```text
//! /* mf_CMainControl_09xx, 71/CMainControl.cpp:6130 — the writer, once per referred node */
//! local_12[0] = 4;
//! memcpy(local_07, ip, 4);                        // body 0..4
//! *((int *)(local_07+4))  = host.m_port1;         // body 4..8
//! *((int *)(local_07+8))  = host.m_port2;         // body 8..12
//! *((int *)(local_07+13)) = host.m_int_lineSpeed; // body 13..17  <-- unaligned
//! local_07[12] = host.m_flgIsBBSNode_8 ? 1 : 0;   // body 12, made one byte
//! local_08 = 20;
//! for (i in 0..3) {
//!     if (isBbs) local_07[17+i] = 0;
//!     else { n = strlen(cluster[i]); if (n>100) n=100; local_07[17+i]=n; memcpy(local_07+local_08, cluster[i], n); local_08 += n; }
//! }
//! mf_CMainControl_0370(local_01, local_12, local_08+1);
//! ... if (++local_02 > 30) break;
//! ```
//!
//! and the receiver (`:4138`, `mf_CMainControl_1010`) at `local_03 < 20`:
//!
//! ```text
//! memcpy(&local_00, arg_0, 4);                    // address
//! local_01 = *((int *)(arg_0+4));                 // port, must be 1..32767
//! local_02 = *((int *)(arg_0+8));                 // BBS port, clamped to 0 if bad
//! host.SetflgIsBBSNode(*(arg_0+12) != 0);
//! host.SetLineSpeed(*((int *)(arg_0+13)));        // unaligned
//! ```
//!
//! Findings:
//!
//! * **The linespeed is at body 13, not 16.** The writer puts a byte at 12 and the `int`
//!   immediately after it, so the four bytes straddle what would be the natural boundary.
//!   The receiver reads the same offset, so it round-trips — but a decoder that aligned it
//!   would read the flag plus three bytes of the linespeed.
//! * **The guard is `local_03 < 20` while the reader touches body 17..21.** Twenty bytes
//!   counting the tag is nineteen of body, so the longest fixed prefix the guard admits is
//!   one byte short of the cluster lengths at 17..20 and two short of body 20..21.
//! * The referral is capped at thirty per message by the sender, not by the receiver.

use p2pwire_winny::referral::{
    Referral, LINESPEED_OFFSET, NAME_LEN_OFFSET, NODE_FIXED, MAX_CLUSTER, MAX_PER_MESSAGE,
    MIN_GUARD, TAG,
};

fn sample() -> Referral {
    Referral {
        addr: [198, 51, 100, 9],
        port: 6346,
        bbs_port: 0,
        is_bbs_node: 0,
        linespeed: 384_000,
        cluster: [b"alpha".to_vec(), Vec::new(), b"gamma".to_vec()],
    }
}

#[test]
fn the_linespeed_sits_at_body_thirteen_behind_a_single_flag_byte() {
    let r = sample();
    let w = r.encode().expect("encode");
    assert_eq!(TAG, 4);
    assert_eq!(w[0], 4);
    assert_eq!(LINESPEED_OFFSET, 13);
    assert_eq!(&w[1..5], &[198, 51, 100, 9]);
    assert_eq!(&w[5..9], &6346u32.to_le_bytes());
    assert_eq!(&w[9..13], &0u32.to_le_bytes());
    assert_eq!(w[13], 0, "the flag, one byte");
    assert_eq!(&w[14..18], &384_000u32.to_le_bytes(), "the linespeed, unaligned");
    // If a decoder read the word at 16 instead it would see bytes from the linespeed and the
    // cluster lengths — this is the difference the offset makes.
    let wrong = u32::from_le_bytes(w[16..20].try_into().unwrap());
    assert_ne!(wrong, 384_000);
    assert_eq!(NAME_LEN_OFFSET, 17);
    assert_eq!(&w[18..21], &[5, 0, 5], "the three cluster lengths");
    assert_eq!(&w[21..26], b"alpha");
    assert_eq!(&w[26..31], b"gamma");
}

#[test]
fn the_fixed_prefix_is_twenty_bytes_and_the_guard_is_two_short_of_its_end() {
    assert_eq!(NODE_FIXED, 20);
    assert_eq!(MIN_GUARD, 20);
    // `local_03` counts the tag; twenty of it is nineteen of body, so the guard admits a
    // message whose body ends at 18 — before the cluster lengths finish and before the
    // writer's own `local_08 = 20` starting point.
    let r = sample();
    let w = r.encode().expect("encode");
    assert!(Referral::parse(&w[..MIN_GUARD]).is_err(), "twenty bytes is not enough");
    assert!(Referral::parse(&w[..NODE_FIXED + 1 + 5]).is_err(), "name cut short");
    assert!(Referral::parse(&w).is_ok());
}

#[test]
fn the_flag_and_the_linespeed_are_two_fields_not_one_word() {
    // A one-byte flag at 12 and a word at 13, so the word's bytes are not the flag's. The
    // interesting case is a linespeed whose low byte is non-zero: the *word* at 12 then
    // carries that byte in its second position while the flag byte carries nothing.
    let r = Referral { is_bbs_node: 0, linespeed: 0x0000_7F00, ..sample() };
    let w = r.encode().expect("encode");
    assert_eq!(w[13], 0, "the flag byte");
    assert_eq!(w[14], 0x00);
    assert_eq!(w[15], 0x7F, "the linespeed's second byte");
    // The four bytes at 12..16 are [flag, speed0, speed1, speed2] = [0, 0x00, 0x7F, 0x00],
    // which little-endian is 0x007F_0000 — the flag is the *low* byte of that word, so a
    // decoder that read a word here and took its low byte would get the flag right by
    // accident and the linespeed wrong by three bytes.
    // `w` carries the tag, so body index b is w[b+1]: the flag is w[13] and the linespeed
    // is w[14..18]. A decoder reading a word at body 12 reads w[13..17].
    let as_word = u32::from_le_bytes(w[13..17].try_into().unwrap());
    assert_eq!(as_word, 0x007F_0000, "flag in the low byte, then three bytes of linespeed");
    assert_eq!(as_word as u8, 0, "its low byte is the flag — which is why that mutant is equivalent");
    assert_eq!(w[15], 0x7F, "the linespeed's second byte is the word's third");
    assert_eq!(Referral::parse(&w).expect("parse").is_bbs_node, 0);
    assert_eq!(Referral::parse(&w).expect("parse").linespeed, 0x0000_7F00);
    // With the flag set, the byte at 12 is 1 and the word at 13 is unchanged.
    let b = Referral { is_bbs_node: 1, ..r };
    let bw = b.encode().expect("encode");
    assert_eq!(bw[13], 1);
    assert_eq!(Referral::parse(&bw).expect("parse").is_bbs_node, 1);
    assert_eq!(Referral::parse(&bw).expect("parse").linespeed, 0x0000_7F00);
    // NOTE: `u32::from_le_bytes(body[12..16]) as u8` equals `body[12]` on a little-endian
    // host, so that particular transcription *cannot* be separated by a test — it is
    // equivalent code, not an uncovered branch. The mutator uses `body[13]` instead.
}

#[test]
fn a_bbs_node_carries_no_cluster_words_at_all() {
    let bbs = Referral { is_bbs_node: 1, cluster: [b"ignored".to_vec(), b"ignored".to_vec(), b"ignored".to_vec()], ..sample() };
    let w = bbs.encode().expect("encode");
    assert_eq!(w[13], 1);
    assert_eq!(&w[18..21], &[0, 0, 0], "the writer zeroes all three lengths");
    assert_eq!(w.len(), NODE_FIXED + 1, "and sends nothing after the fixed prefix");
    let back = Referral::parse(&w).expect("parse");
    assert_eq!(back.is_bbs_node, 1);
    assert_ne!(back.cluster, bbs.cluster, "the words are not on the wire");
}

#[test]
fn a_cluster_word_is_capped_at_a_hundred_bytes() {
    assert_eq!(MAX_CLUSTER, 100);
    let mut r = sample();
    r.cluster[1] = vec![b'z'; 150];
    let w = r.encode().expect("encode");
    assert_eq!(w[19], 100);
    assert_eq!(Referral::parse(&w).expect("parse").cluster[1].len(), 100);
    assert_eq!(Referral::parse(&w).expect("parse").cluster[0], b"alpha");
    assert_eq!(Referral::parse(&w).expect("parse").cluster[2], b"gamma");
}

#[test]
fn the_referral_cap_is_thirty_and_the_crate_state_it() {
    assert_eq!(MAX_PER_MESSAGE, 30);
    // Not enforced by `encode`, which writes one referral: the sender loops. Kept as the
    // constant the writer's `if (local_02>30) break` names.
    let one = sample().encode().expect("encode");
    assert_eq!(Referral::parse(&one).expect("parse"), sample());
}

#[test]
fn the_ports_the_receiver_refuses_are_the_ports_this_crate_refuses() {
    // `local_01 <= 0 || local_01 > 32767`: port zero or above 32767 is dropped.
    let bad = Referral { port: 0, ..sample() };
    assert!(bad.encode().is_err(), "port 0 is not a referral");
    let too_big = Referral { port: 40_000, ..sample() };
    assert!(too_big.encode().is_err(), "above 32767");
    // The BBS port is clamped to zero rather than refused, because the receiver does that.
    let clamped = Referral { bbs_port: 40_000, ..sample() };
    assert_eq!(clamped.encode().expect("encode")[9..13], 0u32.to_le_bytes());
    assert!(sample().encode().is_ok());
}

#[test]
fn the_round_trip_holds_and_a_truncated_message_is_refused() {
    let r = sample();
    assert_eq!(Referral::parse(&r.encode().expect("encode")).expect("parse"), r);
    let w = r.encode().expect("encode");
    for n in 0..w.len() {
        assert!(Referral::parse(&w[..n]).is_err(), "{n} bytes were accepted");
    }
    let mut wrong = w;
    wrong[0] = 3;
    assert!(matches!(
        Referral::parse(&wrong),
        Err(p2pwire_winny::WinnyError::WrongTag { want: 4, got: 3 })
    ));
}

#[test]
fn the_port_boundary_itself_is_accepted_and_one_past_it_is_not_() {
    // The guard is `port <= 0 || port > 32767`, so 32767 is the **last** port that travels.
    // A mutant turning `>` into `>=` still refuses 40000, so only the exact boundary sees it.
    let last = Referral { port: 32_767, ..sample() };
    let wire = last.encode().expect("32767 is a port");
    assert_eq!(&wire[5..9], &32_767u32.to_le_bytes());

    let one_past = Referral { port: 32_768, ..sample() };
    assert!(one_past.encode().is_err(), "32768 is refused");

    // The BBS port is clamped, not refused, at the same boundary.
    let bbs_last = Referral { bbs_port: 32_767, ..sample() };
    assert_eq!(&bbs_last.encode().expect("ok")[9..13], &32_767u32.to_le_bytes());
    let bbs_past = Referral { bbs_port: 32_768, ..sample() };
    assert_eq!(&bbs_past.encode().expect("clamped")[9..13], &0u32.to_le_bytes());
}
