//! Tags 22 and 23, the address rendezvous — a symmetric nine-byte exchange.
//!
//! ```text
//! /* mf_CMainControl_0470's grant branch, 71/CMainControl.cpp:4962 */
//! local_16[0]=22; local_13=(unsigned char *)(local_16+1);
//! *local_13      = (m_hostArray+arg_2)->m_ipaddr3.b1;   // the far side
//! *(local_13+1)  = (m_hostArray+arg_2)->m_ipaddr3.b2;
//! *(local_13+2)  = (m_hostArray+arg_2)->m_ipaddr3.b3;
//! *(local_13+3)  = (m_hostArray+arg_2)->m_ipaddr3.b4;
//! *((int *)(local_13+4)) = m_hostArray[arg_2].m_port1;
//! mf_CMainControl_0370(local_11, local_16, 9);           // len 9: the tag plus two words
//!
//! /* and symmetrically for tag 23, carrying m_hostArray[local_11] */
//!
//! /* the dispatcher, :4233 and :4244 */
//! if (! (local_04!=22||local_03<8) ) {                     // <-- 8, not 9
//!     local_25 = mf_CMainControl_0560((_in_addr *)local_24, *((int *)(local_24+4)));
//!     m_hostArray[local_25].m_flgIsTransferLink_8 = true;
//!     ...
//! }
//! if (! (local_04!=23||local_03<8) ) { /* copies `->data` into `->data`, same eight bytes */ }
//! ```
//!
//! **Both guards say 8, both writers send 9.** The nine is the tag plus the four-byte
//! address and the four-byte `m_port1`; eight is exactly the body. So the guard is
//! consistent with `local_03` counting the tag, and the message is nine bytes on the wire
//! and eight in the body — the same one-byte offset as tag 11, arrived at from the other
//! direction. [`WIRE_LEN`] is 9 and [`BODY_LEN`] is 8.
//!
//! The address travels **unmasked**: the writer copies `m_ipaddr3`'s four octets straight
//! into the buffer and never calls `ny_addrcrypter`, which this file calls in eleven other
//! places when it does want the mask. A round trip cannot see the difference, so the test
//! below pins the plain form against a literal.

use p2pwire_winny::rendezvous::{Rendezvous, BODY_LEN, MIN_GUARD, TAG_GRANT, TAG_REQUEST, WIRE_LEN};

fn sample() -> Rendezvous {
    Rendezvous {
        addr: [203, 0, 113, 7],
        port: 0x1F40,
    }
}

#[test]
fn the_message_is_nine_bytes_with_the_tag_and_the_guard_says_eight() {
    let w = sample().encode(TAG_GRANT);
    assert_eq!(w.len(), WIRE_LEN);
    assert_eq!(WIRE_LEN, 9);
    assert_eq!(w.len(), MIN_GUARD + 1, "the guard counts the tag, so it is one below the wire");
    assert_eq!(BODY_LEN, 8);
    assert_eq!(MIN_GUARD, BODY_LEN, "and the guard's number is exactly the body");
    assert_eq!(w[0], 22);
    // The address is plain: 203.0.113.7 appears as itself, not xored with 94.
    assert_eq!(&w[1..5], &[203, 0, 113, 7]);
    assert_eq!(&w[5..9], &0x1F40u32.to_le_bytes());
    assert_eq!(TAG_REQUEST, 23);
}

#[test]
fn the_request_and_the_grant_are_the_same_nine_bytes_under_different_tags() {
    let a = sample();
    let g = a.encode(TAG_GRANT);
    let r = a.encode(TAG_REQUEST);
    assert_eq!(g[1..], r[1..]);
    assert_eq!(g[0], 22);
    assert_eq!(r[0], 23);
}

#[test]
fn the_address_is_not_masked_where_eleven_other_sites_mask_theirs() {
    // Out::ADDRESS_MASK is 94; if this field were masked, 203.0.113.7 would begin 203,150,...
    let w = Rendezvous { addr: [203, 0, 113, 7], port: 1 }.encode(TAG_GRANT);
    // What masking would produce, so the assertion above is a comparison of two concrete
    // sequences rather than of a field against itself.
    let masked = {
        let src: [u8; 4] = [203, 0, 113, 7];
        let mut m = src;
        for o in &mut m[1..] {
            *o ^= 94;
        }
        m
    };
    let plain = [w[1], w[2], w[3], w[4]];
    assert_eq!(plain, [203, 0, 113, 7]);
    assert_ne!(plain, masked, "the fourth octet would be 89 if the mask applied");
    assert_eq!(masked[3], 7 ^ 94, "7 xor 94 is 89: the two sequences really do differ");
}

#[test]
fn eight_bytes_is_not_enough_and_the_crate_says_so() {
    let w = sample().encode(TAG_GRANT);
    assert!(Rendezvous::parse(&w[..8]).is_err(), "eight is the body; the tag is missing");
    assert!(Rendezvous::parse(&w).map(|p| p == sample()).unwrap_or(false));
    assert!(Rendezvous::parse(&w[..7]).is_err());
    assert!(Rendezvous::parse(&[]).is_err());
}

#[test]
fn a_tag_outside_the_pair_is_refused() {
    let mut w = sample().encode(TAG_GRANT);
    w[0] = 21;
    assert!(matches!(
        Rendezvous::parse(&w),
        Err(p2pwire_winny::WinnyError::WrongTag { got: 21, .. })
    ));
    let mut w2 = sample().encode(TAG_REQUEST);
    w2[0] = 24;
    assert!(Rendezvous::parse(&w2).is_err(), "tag 24 carries a hash and a flag, not an address");
}

#[test]
fn the_round_trip_holds_for_both_tags() {
    let a = sample();
    for tag in [TAG_GRANT, TAG_REQUEST] {
        let w = a.encode(tag);
        let p = Rendezvous::parse(&w).expect("parse");
        assert_eq!(p.addr, a.addr);
        assert_eq!(p.port, a.port);
    }
}
