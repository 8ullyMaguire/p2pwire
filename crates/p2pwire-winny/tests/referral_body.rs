//! The referral body: where the linespeed sits, and what a BBS node does not carry.

use p2pwire_winny::referral::{Referral, LINESPEED_OFFSET, NAME_LEN_OFFSET, NODE_FIXED, TAG};
use p2pwire_winny::WinnyError;

fn referral() -> Referral {
    Referral {
        addr: [10, 0, 0, 1],
        port: 1000,
        bbs_port: 2000,
        is_bbs_node: 0,
        linespeed: 0x0403_0201,
        cluster: [Vec::new(), Vec::new(), Vec::new()],
    }
}

#[test]
fn the_linespeed_straddles_the_flag_byte() {
    assert_eq!(LINESPEED_OFFSET, 13);
    assert_eq!(NAME_LEN_OFFSET, 17);
    let mut r = referral();
    r.linespeed = 0x0403_0201;
    let wire = r.encode().expect("encode");
    // The tag is byte 0 and the body starts at 1: the flag is body 12 and the four linespeed
    // bytes are body 13..17, so a decoder reading offset 16 would see 0x04,0,0,0 instead.
    assert_eq!(wire[13], 0);
    assert_eq!(&wire[14..18], &[0x01, 0x02, 0x03, 0x04]);
    assert_ne!(&wire[17..21], &[0x01, 0x02, 0x03, 0x04]);
    assert_eq!(
        Referral::parse(&wire).expect("parse").linespeed,
        0x0403_0201
    );
}

#[test]
fn a_bbs_node_carries_no_cluster_words() {
    let mut r = referral();
    r.is_bbs_node = 1;
    r.cluster = [b"one".to_vec(), b"two".to_vec(), b"three".to_vec()];
    let wire = r.encode().expect("encode");
    // Twenty fixed bytes plus the tag, and nothing after them.
    assert_eq!(wire.len(), NODE_FIXED + 1);
    assert_eq!(wire.len(), 21);
    assert_eq!(wire[0], TAG);
    assert_eq!(wire[13], 1, "the flag says bbs");

    // The reader agrees: a BBS referral's clusters are empty even if the bytes after it could
    // be read as lengths.
    let back = Referral::parse(&wire).expect("parse");
    assert_eq!(back.cluster, [Vec::new(), Vec::new(), Vec::new()]);
    assert_eq!(back.linespeed, 0x0403_0201);
}

#[test]
fn a_bbs_referral_ignores_cluster_lengths_even_when_the_bytes_are_there() {
    // The writer emits no cluster words for a BBS node, so a reader that honours the length
    // bytes would invent them. Ten bytes follow, and the first length byte says ten.
    let mut wire = vec![TAG];
    wire.extend_from_slice(&[0u8; NODE_FIXED]);
    wire[13] = 1; // body 12: the bbs flag
    wire[1 + NAME_LEN_OFFSET] = 10;
    wire.extend_from_slice(b"AAAAAAAAAA");
    assert_eq!(wire.len(), 31);

    let back = Referral::parse(&wire).expect("parse");
    assert_eq!(back.is_bbs_node, 1);
    assert_eq!(
        back.cluster,
        [Vec::new(), Vec::new(), Vec::new()],
        "a bbs referral has no cluster words"
    );
}

#[test]
fn a_cluster_longer_than_the_buffer_reports_what_it_needed() {
    // Tag plus the twenty fixed bytes, with the first cluster length claiming ten bytes that
    // are not there.
    let mut wire = vec![TAG];
    wire.extend_from_slice(&[0u8; NODE_FIXED]);
    wire[1 + NAME_LEN_OFFSET] = 10;
    assert_eq!(wire.len(), 21);

    match Referral::parse(&wire) {
        Err(WinnyError::Truncated { need, got }) => {
            // The cluster starts at body 20 and wants ten bytes, so the message would have to
            // be 20 + 10 body bytes plus the tag: 31.
            assert_eq!(need, 31);
            assert_eq!(got, 21);
        }
        other => panic!("expected Truncated, got {other:?}"),
    }
}
