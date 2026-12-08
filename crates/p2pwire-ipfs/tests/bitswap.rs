//! IPFS Bitswap 1.2.0: the multiformats-varint framing, the wantlist and the block payload.
//!
//! Spec: <https://specs.ipfs.tech/bitswap-protocol/>. The four numbers and rules the spec states
//! outright, and which the tests below pin:
//!
//! * **Framing is a multiformats unsigned-varint length**, not a fixed-width integer. That is the
//!   whole reason this crate shares `p2pwire-hypercore`'s ladder-shaped encoding rather than
//!   borrow a 2- or 4-byte prefix: the two protocols use the same integer encoding and a reader
//!   of one already knows the other.
//! * **A message MUST be at most 4 MiB; a block at most 2 MiB.** Both are refusals, not warnings.
//! * **The wantlist `full` flag** distinguishes a complete wantlist from a delta. Getting it wrong
//!   makes a peer drop its outstanding wants.
//! * **`cancel` revokes an entry**, and in 1.2.0 a `Have` is a want entry with `want_type = Have`
//!   (`1`) rather than a separate message.

use p2pwire_ipfs::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// the varint framing
// ---------------------------------------------------------------------------

#[test]
fn the_message_length_is_a_multiformats_unsigned_varint() {
    // The multiformats varint is LEB128: seven bits per byte, low group first, the high bit set
    // while more follow. Pinned against the spec's own reference values.
    for (n, bytes) in [
        (0u64, vec![0x00]),
        (1, vec![0x01]),
        (127, vec![0x7f]),
        (128, vec![0x80, 0x01]),
        (255, vec![0xff, 0x01]),
        (16_384, vec![0x80, 0x80, 0x01]),
    ] {
        assert_eq!(varint_encode(n), bytes, "{n} encodes as {bytes:02x?}");
        assert_eq!(varint_decode(&bytes).unwrap(), (n, bytes.len()));
    }
    assert_eq!(hex(&varint_encode(300)), "ac02");
}

#[test]
fn a_non_canonical_varint_is_refused() {
    // 0x80 0x00 means zero with a redundant continuation. Two byte strings for one number breaks
    // any digest or cache over those bytes.
    assert!(varint_decode(&[0x80, 0x00]).is_err());
    // and a varint longer than ten bytes cannot be a u64
    assert!(varint_decode(&[0xff; 11]).is_err());
}

#[test]
fn a_framed_message_is_the_varint_then_the_protobuf() {
    let msg = Message {
        wantlist: None,
        blocks: vec![b"block".to_vec()],
    };
    let wire = frame(&msg).expect("frames");
    let (len, hdr) = varint_decode(&wire).unwrap();
    assert_eq!(len as usize, wire.len() - hdr, "the varint is the payload length");
    let (back, used) = Message::decode_framed(&wire).unwrap();
    assert_eq!(back, msg);
    assert_eq!(used, wire.len());
}

#[test]
fn a_message_above_four_mebibytes_is_refused() {
    // "All protocol messages MUST be less than or equal to 4MiB in size." Refused at ENCODE time
    // as well as decode, so this crate cannot produce one.
    //
    // Three 2 MiB blocks is 6 MiB of body: every block is individually legal, so only the message
    // limit can refuse this. A single 4 MiB block would trip the BLOCK limit first and the test
    // would pass for the wrong reason.
    let huge = Message {
        wantlist: None,
        blocks: vec![vec![0u8; MAX_BLOCK]; 3],
    };
    assert_eq!(frame(&huge), Err(BitswapError::MessageTooLarge));
}

#[test]
fn a_block_above_two_mebibytes_is_refused() {
    // "Bitswap implementations MUST support ... blocks of sizes less than or equal to 2MiB."
    // A crate that will happily send a 3 MiB block produces data many peers cannot accept.
    let big = Message {
        wantlist: None,
        blocks: vec![vec![0u8; MAX_BLOCK + 1]],
    };
    assert_eq!(frame(&big), Err(BitswapError::BlockTooLarge(MAX_BLOCK + 1)));
}

// ---------------------------------------------------------------------------
// the wantlist
// ---------------------------------------------------------------------------

#[test]
fn a_wantlist_entry_is_a_block_cid_a_priority_and_a_cancel_flag() {
    let mut wl = Wantlist::delta();
    wl.want(b"cid-one", 1);
    wl.want(b"cid-two", 5);
    let msg = Message {
        wantlist: Some(wl),
        blocks: Vec::new(),
    };
    let wire = frame(&msg).unwrap();
    let (back, _) = Message::decode_framed(&wire).unwrap();
    let wl = back.wantlist.expect("a wantlist");
    assert!(!wl.full, "delta, not full");
    assert_eq!(wl.entries.len(), 2);
    assert_eq!(wl.entries[0].block, b"cid-one".to_vec());
    assert_eq!(wl.entries[0].priority, 1);
    assert!(!wl.entries[0].cancel);
    assert_eq!(wl.entries[1].priority, 5);
}

#[test]
fn a_full_wantlist_replaces_the_peers_state_and_a_delta_does_not() {
    // The `full` flag is load-bearing: a peer that receives full=false adds to what it already
    // knows, and full=true discards the rest. Confusing them loses outstanding wants.
    assert!(!Wantlist::delta().full);
    assert!(Wantlist::full().full);
}

#[test]
fn a_cancel_entry_revokes_a_previous_want() {
    let mut wl = Wantlist::delta();
    wl.want(b"cid", 1);
    wl.cancel(b"cid");
    let msg = Message {
        wantlist: Some(wl),
        blocks: Vec::new(),
    };
    let (back, _) = Message::decode_framed(&frame(&msg).unwrap()).unwrap();
    let entries = back.wantlist.unwrap().entries;
    assert_eq!(entries.len(), 2);
    assert!(!entries[0].cancel);
    assert!(entries[1].cancel, "the second entry revokes the first");
    assert_eq!(entries[1].block, b"cid".to_vec());
}

#[test]
fn a_have_entry_is_a_want_type_of_one_in_bitswap_1_2_0() {
    // 1.2.0 added `Have`. The wire encoding is want_type = 1, which is why an implementation that
    // only knows want_type = 0 sees a Have as a malformed Block.
    assert_eq!(WantType::Block as i32, 0);
    assert_eq!(WantType::Have as i32, 1);

    let mut wl = Wantlist::delta();
    wl.have(b"cid-have");
    let msg = Message {
        wantlist: Some(wl),
        blocks: Vec::new(),
    };
    let (back, _) = Message::decode_framed(&frame(&msg).unwrap()).unwrap();
    let e = &back.wantlist.unwrap().entries[0];
    assert_eq!(e.want_type, WantType::Have);
    assert!(!e.send_dont_have, "the default is not to ask for DontHave");
}

#[test]
fn the_protocol_ids_are_the_three_the_spec_lists() {
    // These strings go in the libp2p protocol negotiation; a typo means the stream never opens.
    assert_eq!(PROTOCOL_V1_0_0, "/ipfs/bitswap/1.0.0");
    assert_eq!(PROTOCOL_V1_1_0, "/ipfs/bitswap/1.1.0");
    assert_eq!(PROTOCOL_V1_2_0, "/ipfs/bitswap/1.2.0");
}

// ---------------------------------------------------------------------------
// the responses
// ---------------------------------------------------------------------------

#[test]
fn a_dont_have_response_names_the_cid_it_will_not_serve() {
    // The reply when a peer asks for something the server does not have and the request set
    // send_dont_have. It is NOT an empty block: an empty block would hash to the empty-string
    // digest and be stored as if it were real data.
    let msg = Message::new_dont_have(&[b"cid-x".to_vec()]);
    let (back, _) = Message::decode_framed(&frame(&msg).unwrap()).unwrap();
    let wl = back.wantlist.expect("a wantlist carrying the DontHave");
    assert_eq!(wl.entries.len(), 1);
    assert_eq!(wl.entries[0].block, b"cid-x".to_vec());
    assert_eq!(wl.entries[0].want_type, WantType::Have);
    assert!(wl.entries[0].cancel, "a DontHave is a cancel of the want");
}

#[test]
fn a_block_response_is_the_raw_block_bytes_with_no_cid_prefixed_in_v1_0_0() {
    // In 1.0.0 the `blocks` field is bare bytes and the receiver computes the CID. In 1.1.0 the
    // payload is prefix+data pairs instead. This crate models 1.0.0's `blocks` and documents the
    // 1.1.0 difference rather than pretending they are the same.
    let msg = Message {
        wantlist: None,
        blocks: vec![b"raw block data".to_vec()],
    };
    let (back, _) = Message::decode_framed(&frame(&msg).unwrap()).unwrap();
    assert_eq!(back.blocks, vec![b"raw block data".to_vec()]);
}

#[test]
fn a_truncated_frame_is_refused() {
    let msg = Message {
        wantlist: None,
        blocks: vec![b"abcdef".to_vec()],
    };
    let wire = frame(&msg).unwrap();
    for n in 0..wire.len() {
        assert!(
            Message::decode_framed(&wire[..n]).is_err(),
            "a {n}-byte prefix must be an error"
        );
    }
}

#[test]
fn two_framed_messages_in_one_buffer_decode_one_at_a_time() {
    // "The wire format for Bitswap is simply a stream of Bitswap messages", so a reader must know
    // where one ends.
    let a = Message {
        wantlist: None,
        blocks: vec![b"a".to_vec()],
    };
    let b = Message {
        wantlist: None,
        blocks: vec![b"bb".to_vec()],
    };
    let mut stream = frame(&a).unwrap();
    let a_len = stream.len();
    stream.extend_from_slice(&frame(&b).unwrap());
    let (first, used) = Message::decode_framed(&stream).unwrap();
    assert_eq!(used, a_len);
    assert_eq!(first.blocks, vec![b"a".to_vec()]);
    let (second, _) = Message::decode_framed(&stream[used..]).unwrap();
    assert_eq!(second.blocks, vec![b"bb".to_vec()]);
}

#[test]
fn a_full_wantlist_encodes_its_flag_and_a_delta_does_not() {
    // Asserting `Wantlist::full()` sets a Rust field proves nothing about the wire. The flag must
    // survive encode and decode, which is what a mutant that never writes field 2 would break.
    for wl in [Wantlist::full(), Wantlist::delta()] {
        let want_full = wl.full;
        let msg = Message {
            wantlist: Some(wl),
            blocks: Vec::new(),
        };
        let (back, _) = Message::decode_framed(&frame(&msg).unwrap()).unwrap();
        assert_eq!(
            back.wantlist.unwrap().full,
            want_full,
            "the full flag must round-trip"
        );
    }
}

#[test]
fn a_decoded_message_above_the_cap_is_refused_even_with_a_legal_declared_length() {
    // The decode-side cap is a separate branch from the encode-side one. A varint declaring
    // 4 MiB + 1 must be refused on the declared length, before the buffer is even checked, or a
    // peer can make this crate allocate a buffer it never intended to.
    let mut wire = varint_encode((MAX_MESSAGE + 1) as u64);
    wire.extend(std::iter::repeat_n(0u8, MAX_MESSAGE + 1));
    assert_eq!(
        Message::decode_framed(&wire),
        Err(BitswapError::MessageTooLarge),
        "the decode cap must fire on the declared length"
    );
}

#[test]
fn a_ten_byte_varint_that_overflows_a_u64_is_refused() {
    assert!(varint_decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02]).is_err());
    assert!(varint_decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_err());
    assert!(varint_decode(&[0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01]).is_ok());
}

#[test]
fn every_block_in_a_message_is_preserved_in_order() {
    // A response may carry several blocks for several wants. Keeping only the first would silently
    // drop data the peer asked for, and a single-block test cannot see it.
    let blocks = vec![
        b"first".to_vec(),
        b"second".to_vec(),
        b"third".to_vec(),
    ];
    let msg = Message {
        wantlist: None,
        blocks: blocks.clone(),
    };
    let (back, _) = Message::decode_framed(&frame(&msg).unwrap()).unwrap();
    assert_eq!(back.blocks, blocks, "all three, in order");
}

#[test]
fn a_dont_have_is_a_cancel_of_a_have_want() {
    // Both flags are required: want_type = Have says "tell me whether you have it", cancel = true
    // says "and this supersedes my outstanding want". A DontHave with cancel = false leaves the
    // asker waiting forever.
    let msg = Message::new_dont_have(&[b"cid".to_vec()]);
    let (back, _) = Message::decode_framed(&frame(&msg).unwrap()).unwrap();
    let e = &back.wantlist.unwrap().entries[0];
    assert!(e.cancel, "a DontHave must cancel the want");
    assert_eq!(e.want_type, WantType::Have);
}
