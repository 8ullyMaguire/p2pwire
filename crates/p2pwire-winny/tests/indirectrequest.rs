//! Tag 25 — an indirect request, carrying the name to search for.
//!
//! ```text
//! /* the writer, mf_CMainControl_1360, 71/CMainControl.cpp:9766 */
//! local_00 = ((struct_wk_0780 *)gbuf20000_hatena01)->data;
//! gbuf20000_hatena01[0] = 25;
//! *((int *)(local_00 + 4)) = arg_0->m_portno_1__;        // body 4  port
//! ny_addrcrypter(&local_01, arg_0->m_ipaddr_1__);          // MASKED
//! memcpy(local_00, &local_01, 4);                          // body 0  masked address
//! memcpy(local_00 + 8, arg_0->m_hash_tabun, 16);           // body 8  hash
//! strcpy(local_00 + 24, arg_1);                             // body 24 name
//! ...
//! mf_CMainControl_0370(local_02, gbuf20000_hatena01, strlen(arg_1) + 25);
//!
//! /* the dispatcher, :4270 */
//! if (! (local_04!=25||local_03<25) ) {
//!     local_30 = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//!     this->mf_CMainControl_1490(arg_0, *((int *)(local_30+4)), local_30,
//!                                local_30+8, local_30+24);
//! }
//! ```
//!
//! Body: `[masked addr 4][port u32][hash 16][name]` — 24 fixed bytes and then the name.
//!
//! **This one masks its address.** It calls `ny_addrcrypter` on the way out, unlike tags
//! 22/23 in this same file which copy `m_ipaddr3` octet by octet. So the crate sends the
//! masked form and [`masked_addr`] is reused rather than reimplemented — the two call sites
//! agree on the function and disagree on whether to call it, and that disagreement is the
//! finding recorded in row 39.
//!
//! **The name is not terminated on the wire.** `strcpy` writes `strlen + 1` bytes into a
//! buffer at body 24, but the length sent is `strlen(arg_1) + 25` — the tag, the 24 fixed
//! bytes and the name, **without** the NUL. The receiver then `strcpy`s from body 24, so it
//! reads past the end of the message into whatever the receive buffer holds next. Same
//! defect as tag 17's text body, at a second site.
//!
//! **The guard admits a message with no name byte at all.** `local_03 < 25` is an
//! eight-… twenty-four-byte body, so `local_30 + 24` points at the byte after the message.
//! [`MIN_GUARD`] and [`MIN_NAME`] record the gap.

use p2pwire_winny::indirectrequest::{
    fixed_prefix, is_terminated, IndirectRequest, FIXED_PREFIX, MIN_GUARD, MIN_NAME, TAG,
};
use p2pwire_winny::query::masked_addr;

fn sample() -> IndirectRequest {
    IndirectRequest {
        address: [192, 168, 1, 9],
        port: 8080,
        hash: [0x33; 16],
        name: b"song.mp3".to_vec(),
    }
}

#[test]
fn the_layout_is_address_port_hash_and_name() {
    let w = sample().encode().expect("encode");
    assert_eq!(w[0], TAG);
    assert_eq!(TAG, 25);
    assert_eq!(&w[1..5], &masked_addr([192, 168, 1, 9]));
    assert_eq!(&w[5..9], &8080u32.to_le_bytes());
    assert_eq!(&w[9..25], &[0x33; 16]);
    assert_eq!(&w[25..], b"song.mp3");
    assert_eq!(FIXED_PREFIX, 24);
}

#[test]
fn the_address_goes_out_masked_unlike_tags_22_and_23() {
    let w = sample().encode().expect("encode");
    // `ny_addrcrypter`: the first octet clear, the last three XOR 94.
    assert_eq!(&w[1..5], &[192, 168 ^ 94, 1 ^ 94, 9 ^ 94]);
    assert_ne!(&w[1..5], &[192, 168, 1, 9], "the unmasked form is what tags 22/23 send");
    assert_ne!(masked_addr([192, 168, 1, 9]), [192, 168, 1, 9]);
}

#[test]
fn the_name_is_not_terminated_on_the_wire_and_the_length_excludes_it() {
    let b = sample();
    let w = b.encode().expect("encode");
    // `strlen(arg_1) + 25`: tag + 24 fixed + 8 name bytes, and no NUL.
    assert_eq!(w.len(), 8 + 25);
    assert_eq!(w.len(), b.name.len() + 1 + FIXED_PREFIX);
    assert!(!w.ends_with(&[0]), "a terminator would make it 34 bytes");
    assert_eq!(b.wire_len(), w.len(), "wire_len must be the length the writer sends");
    assert!(!is_terminated(&w[25..]), "the artefact terminates nothing it sends");
}

#[test]
fn the_guard_admits_a_body_whose_name_byte_is_past_the_message() {
    assert_eq!(MIN_GUARD, 25);
    assert_eq!(FIXED_PREFIX, 24);
    assert_eq!(MIN_NAME, 0, "`local_30 + 24` is in bounds and the name is not");
    // A 25-byte message is the shortest the guard admits: 24 fixed bytes, no name.
    let w = sample().encode().expect("encode");
    let mut bare = w[..25].to_vec();
    assert_eq!(bare.len(), 25);
    let parsed = IndirectRequest::parse(&bare).expect("the guard admits this");
    assert_eq!(parsed.name, Vec::<u8>::new(), "and the `strcpy` reads past the end");
    // Shorter than the fixed prefix is not admitted by the guard.
    bare.pop();
    assert!(IndirectRequest::parse(&bare).is_err());
}

#[test]
fn a_name_longer_than_the_space_left_is_refused_rather_than_written_off_the_end() {
    // `strcpy` has no bound; the receive buffer is 0x20000. The crate states a limit.
    let mut b = sample();
    b.name = vec![b'a'; p2pwire_winny::indirectrequest::MAX_NAME];
    assert!(b.encode().is_ok());
    b.name = vec![b'a'; p2pwire_winny::indirectrequest::MAX_NAME + 1];
    assert!(matches!(
        b.encode(),
        Err(p2pwire_winny::WinnyError::TooLong { .. })
    ));
}

#[test]
fn the_round_trip_is_not_an_identity_on_the_address_because_the_address_is_masked() {
    let b = sample();
    let w = b.encode().expect("encode");
    let p = IndirectRequest::parse(&w).expect("parse");
    // The name and the port survive; the address does not, and that is the finding. A test
    // asserting `p == b` would pass on any crate that skipped the mask in both directions.
    assert_eq!(p.name, b.name);
    assert_eq!(p.port, b.port);
    assert_eq!(p.hash, b.hash);
    assert_ne!(p.address, b.address, "an unmasked round trip would mean no mask was applied");
    assert_eq!(p.address, masked_addr(b.address));
    // `ny_addrcrypter` is its own inverse: the first octet clear, the last three XOR 94.
    assert_eq!(masked_addr(p.address), b.address);
    assert_eq!(fixed_prefix(), FIXED_PREFIX);
}

#[test]
fn the_handler_is_tag_24s_which_is_why_this_is_an_indirect_request() {
    let b = sample();
    let w = b.encode().expect("encode");
    let p = IndirectRequest::parse(&w).expect("parse");
    assert_eq!(p.port, 8080);
    assert_eq!(p.hash, [0x33; 16]);
    // `mf_CMainControl_1490(arg_0, port, addr, hash, name)` — the same handler tag 24 uses,
    // reached with four arguments instead of a bare hash.
    assert_eq!(IndirectRequest::HANDLER, "mf_CMainControl_1490");
}
