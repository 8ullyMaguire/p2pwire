//! Tag 3: the node introduces itself — address, port, a DDNS name and three cluster words.
//!
//! ```text
//! /* mf_CMainControl_0690, 71/CMainControl.cpp:3738 — the writer */
//! local_12[0] = 3;
//! *((int *)(local_06+4)) = m_port_accept_;      // body 4..8
//! *local_06 = ip.b1; *(local_06+1) = ip.b2; *(local_06+2) = ip.b3; *(local_06+3) = ip.b4;
//! local_08 = 12;
//! strcpy(local_06+local_08, ddns.c_str());      // body 12.. the name
//! local_09 = strlen(ddns.c_str());
//! *(local_06+8) = *((unsigned char *)(&local_09));   // body 8: the LOW BYTE of an int
//! local_08 = local_08 + local_09;
//! for (i in 0..3) {
//!     local_09 = strlen(cluster[i]); if (local_09 > 100) local_09 = 100;
//!     local_06[i+9] = local_09;                 // body 9, 10, 11: one length byte each
//!     memcpy(local_06+local_08, cluster[i], local_09);
//!     local_08 += local_09;
//! }
//! mf_CMainControl_0370(arg_0, local_12, local_08+1);
//!
//! /* the dispatcher, :4129 */
//! if (! (local_04!=3||local_03<12) ) {
//!     ... SetPort(*((int *)(local_10+4)));
//!     *(local_33 + *(local_10+8)) = 0;
//!     memcpy(local_33, local_10+12, *(local_10+8));      // the name
//!     local_15 = 12 + *(local_10+8);
//!     for (i in 0..3) { memcpy(local_33, local_10+local_15, *((local_10+9)+i)); local_15 += ...; }
//! }
//! ```
//!
//! Two findings the layout forces:
//!
//! * **The guard is two bytes short of the fixed prefix.** `local_03 < 12` admits an
//!   eleven-byte body (indices 0..10), but the reader touches body 11 (the third cluster
//!   length) and body 12 onward (the name). A twelve-byte message therefore cannot hold the
//!   fields the handler reads.
//! * **The name's length is the low byte of a `strlen`.** A 256-byte name writes a length of
//!   zero, so the receiver reads no name and then parses the name's own bytes as cluster
//!   words. [`SelfIntroduction::encode`] refuses the wrap rather than reproducing it.
//!
//! Neither the name nor any cluster word is checked against the message length by the
//! receiver, which is the same shape as tag 12's unguarded branches.

use p2pwire_winny::selfintroduction::{
    SelfIntroduction, BODY_FIXED, MAX_CLUSTER, MIN_GUARD, NAME_LEN_OFFSET, TAG,
};

fn sample() -> SelfIntroduction {
    SelfIntroduction {
        addr: [203, 0, 113, 7],
        port: 0x1F40,
        ddns: b"node.example.org".to_vec(),
        cluster: [b"one".to_vec(), Vec::new(), b"three".to_vec()],
    }
}

#[test]
fn the_fixed_prefix_is_twelve_bytes_and_the_name_follows_it() {
    let s = sample();
    let w = s.encode().expect("encode");
    assert_eq!(TAG, 3);
    assert_eq!(w[0], 3);
    assert_eq!(BODY_FIXED, 12);
    assert_eq!(&w[1..5], &[203, 0, 113, 7]);
    assert_eq!(&w[5..9], &0x1F40u32.to_le_bytes());
    assert_eq!(w[9], 16, "the name's length at body 8");
    assert_eq!(NAME_LEN_OFFSET, 8);
    assert_eq!(w[9], s.ddns.len() as u8);
    assert_eq!(&w[10..13], &[3, 0, 5], "three cluster lengths at body 9, 10, 11");
    assert_eq!(&w[13..13 + 16], b"node.example.org");
    assert_eq!(&w[29..32], b"one");
    assert_eq!(&w[32..37], b"three", "the empty middle word contributes nothing");
}

#[test]
fn the_guard_admits_a_body_two_bytes_short_of_the_fixed_prefix() {
    assert_eq!(MIN_GUARD, 12);
    // `local_03` counts the tag, so the guard permits an eleven-byte body: indices 0..10.
    // The reader touches body 11 (the third cluster length) and body 12 (the name).
    assert_eq!(MIN_GUARD - 1, BODY_FIXED - 1, "eleven body bytes admitted");
    let w = sample().encode().expect("encode");
    // A message whose body is one byte short of the fixed prefix cannot hold the name length
    // or the third cluster length, so the guard's own floor is not enough to read it.
    assert!(SelfIntroduction::parse(&w[..BODY_FIXED]).is_err(), "body two bytes short");
    // The shortest body this sample can actually be is the fixed prefix plus its name; a
    // shorter message truncates the name and is refused.
    assert!(SelfIntroduction::parse(&w[..BODY_FIXED + 1 + 4]).is_err(), "name cut short");
    let bare = SelfIntroduction { ddns: Vec::new(), cluster: Default::default(), ..sample() };
    let bw = bare.encode().expect("encode");
    assert_eq!(bw.len(), BODY_FIXED + 1, "tag plus the fixed prefix, no name, no words");
    assert!(SelfIntroduction::parse(&bw).is_ok(), "and that is the shortest readable message");
}

#[test]
fn a_name_of_two_hundred_and_fifty_six_bytes_wraps_its_length_byte_and_is_refused() {
    let mut s = sample();
    s.ddns = vec![b'n'; 256];
    assert!(s.encode().is_err(), "256 writes a length of zero");
    s.ddns = vec![b'n'; 255];
    let w = s.encode().expect("encode");
    assert_eq!(w[9], 255);
    assert_eq!(&w[10..13], &[3, 0, 5], "the cluster lengths are still where they belong");
    assert!(SelfIntroduction::parse(&w).expect("parse").ddns.len() == 255);
}

#[test]
fn the_writer_caps_a_cluster_word_at_a_hundred_bytes() {
    assert_eq!(MAX_CLUSTER, 100);
    let mut s = sample();
    s.cluster[0] = vec![b'c'; 150];
    let w = s.encode().expect("encode");
    assert_eq!(w[10], 100, "the length byte is written after the cap");
    // And only a hundred bytes follow, so the message is shorter than the word would imply.
    let parsed = SelfIntroduction::parse(&w).expect("parse");
    assert_eq!(parsed.cluster[0].len(), 100);
    assert_eq!(parsed.cluster[1].len(), 0);
    assert_eq!(parsed.cluster[2].len(), 5);
    assert_eq!(parsed.ddns, s.ddns);
}

#[test]
fn the_round_trip_holds_with_and_without_cluster_words() {
    let s = sample();
    assert_eq!(SelfIntroduction::parse(&s.encode().expect("encode")).expect("parse"), s);
    let bare = SelfIntroduction {
        cluster: [Vec::new(), Vec::new(), Vec::new()],
        ..sample()
    };
    assert_eq!(SelfIntroduction::parse(&bare.encode().expect("encode")).expect("parse"), bare);
    let unnamed = SelfIntroduction { ddns: Vec::new(), ..bare };
    let w = unnamed.encode().expect("encode");
    assert_eq!(w.len(), BODY_FIXED + 1, "tag plus the fixed prefix and nothing more");
    assert_eq!(SelfIntroduction::parse(&w).expect("parse"), unnamed);
}

#[test]
fn a_truncated_message_is_refused_rather_than_read_past() {
    let w = sample().encode().expect("encode");
    // Every length from zero to one short of the whole message, and the two the guard would
    // admit, must be refused without panicking.
    for n in [0usize, 1, 4, 11, 12, MIN_GUARD, BODY_FIXED + 1, w.len() - 1] {
        assert!(SelfIntroduction::parse(&w[..n]).is_err(), "{n} bytes were accepted");
    }
    assert!(SelfIntroduction::parse(&w).is_ok());
}

#[test]
fn a_foreign_tag_is_refused() {
    let mut w = sample().encode().expect("encode");
    w[0] = 5;
    assert!(matches!(
        SelfIntroduction::parse(&w),
        Err(p2pwire_winny::WinnyError::WrongTag { want: 3, got: 5 })
    ));
}
