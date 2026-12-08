//! Tag 5: the BBS port announcement.
//!
//! ```text
//! /* inside the tag-0 handler, 71/CMainControl.cpp:3705 */
//! char *local_07 = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//! gbuf_recvbuf[0] = 5;
//! *((int *)local_07) = m_port_bbsaccept_;
//! mf_CMainControl_0370(arg_0, gbuf_recvbuf, 5);
//!
//! /* the dispatcher, :4137 */
//! if (! (local_04!=5||local_03<4) ) {
//!     char *local_18 = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//!     local_02->SetBbsPort(*((int *)local_18));
//!     local_19 = mf_CMainControl_0560(&local_02->m_ipaddr3, local_02->m_port1);
//!     ... m_flgIsBBSNode_8 = true; ... SetBbsPort(*((int *)local_18));
//! }
//! ```
//!
//! Five bytes: the tag and a four-byte port. The guard is `local_03 < 4` and
//! `local_03` counts the tag, so it admits a **four-byte** message — three bytes of body —
//! while the handler reads a four-byte word at body 0. One byte short, the same shape as
//! tags 11 and 24. The reader also registers the announcing peer as a BBS node, so this is
//! the message that promotes a link.

use p2pwire_winny::bbsport::{BbsPort, BODY_LEN, MIN_GUARD, TAG};

#[test]
fn the_message_is_a_tag_and_a_four_byte_port() {
    let b = BbsPort { port: 0x1F40 };
    let w = b.encode();
    assert_eq!(TAG, 5);
    assert_eq!(w[0], 5);
    assert_eq!(w.len(), BODY_LEN + 1);
    assert_eq!(BODY_LEN, 4);
    assert_eq!(&w[1..5], &0x1F40u32.to_le_bytes());
    assert_eq!(BbsPort::parse(&w).expect("parse"), b);
}

#[test]
fn the_guard_admits_a_body_one_byte_short_of_its_word() {
    assert_eq!(MIN_GUARD, 4);
    // The guard's four counts the tag, so a four-byte message has three bytes of body and
    // the word at body 0 reads one byte past it.
    let w = BbsPort { port: 0x1F40 }.encode();
    assert_eq!(w.len(), 5, "what the writer sends");
    assert!(BbsPort::parse(&w[..MIN_GUARD]).is_err(), "four bytes is the tag plus three");
    assert!(BbsPort::parse(&w[..BODY_LEN]).is_err(), "four bytes of body without the tag");
    assert!(BbsPort::parse(&w).is_ok());
}

#[test]
fn any_port_survives_the_round_trip_because_the_reader_does_not_check_it() {
    // Unlike tag 4's referral, nothing here bounds the port: `SetBbsPort` takes whatever the
    // word holds, so zero and values above 32767 travel unchanged.
    for port in [0u32, 1, 32767, 32768, 65535, u32::MAX] {
        let b = BbsPort { port };
        assert_eq!(BbsPort::parse(&b.encode()).expect("parse").port, port);
    }
}

#[test]
fn a_short_or_foreign_message_is_refused() {
    let w = BbsPort { port: 7 }.encode();
    assert!(BbsPort::parse(&[]).is_err());
    assert!(BbsPort::parse(&w[..1]).is_err());
    let mut wrong = w;
    wrong[0] = 4;
    assert!(matches!(
        BbsPort::parse(&wrong),
        Err(p2pwire_winny::WinnyError::WrongTag { want: 5, got: 4 })
    ));
}
