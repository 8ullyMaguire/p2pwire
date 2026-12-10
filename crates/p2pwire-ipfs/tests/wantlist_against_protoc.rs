//! The Bitswap wantlist against `protoc` (libprotoc 36.2), from the published `bitswap.proto`.
//!
//! ```proto
//! message Message { Wantlist wantlist = 1; repeated bytes blocks = 2; }
//! message Wantlist { repeated Entry entries = 1; bool full = 2; }
//! message Entry { bytes block = 1; int32 priority = 2; bool cancel = 3;
//!                 WantType wantType = 4; bool sendDontHave = 5; }
//! enum WantType { Block = 0; Have = 1; }
//! ```
//!
//! Every hex string below is `protoc --encode=Message` output, not hand arithmetic. The
//! negative priority is the interesting one: proto3 encodes an `int32` as a ten-byte varint
//! of the sign-extended value, and `priority as u64` must produce the same ten bytes.

use p2pwire_ipfs::{encode_body, Entry, Message, WantType, Wantlist};

fn wl_bytes(msg: &Message) -> String {
    encode_body(msg)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn only(wl: Wantlist, blocks: Vec<Vec<u8>>) -> Message {
    Message {
        wantlist: Some(wl),
        blocks,
    }
}

#[test]
fn want_have_and_cancel_match_protoc() {
    let mut wl = Wantlist::delta();
    wl.want(b"abc", 1);
    assert_eq!(wl_bytes(&only(wl, vec![])), "0a090a070a036162631001");

    let mut wl = Wantlist::delta();
    wl.have(b"abc");
    assert_eq!(
        wl_bytes(&only(wl, vec![])),
        "0a0b0a090a0361626310012001",
        "a have is wantType 1 with the default priority"
    );

    let mut wl = Wantlist::delta();
    wl.cancel(b"abc");
    assert_eq!(
        wl_bytes(&only(wl, vec![])),
        "0a0b0a090a0361626310011801",
        "a cancel is the flag, not a want type"
    );

    let mut wl = Wantlist::full();
    wl.want(b"abc", 2);
    assert_eq!(wl_bytes(&only(wl, vec![])), "0a0b0a070a0361626310021001");
}

#[test]
fn a_dont_have_is_a_have_that_cancels() {
    let msg = Message::new_dont_have(&[b"def".to_vec()]);
    assert_eq!(wl_bytes(&msg), "0a0d0a0b0a03646566100118012001");
    assert!(
        msg.blocks.is_empty(),
        "an empty block would hash to the empty digest"
    );
}

#[test]
fn a_negative_priority_is_ten_bytes_of_sign_extension() {
    let mut wl = Wantlist::delta();
    wl.entries.push(Entry {
        block: b"def".to_vec(),
        priority: -1,
        cancel: true,
        want_type: WantType::Have,
        send_dont_have: true,
    });
    let hex = "0a160a0364656610ffffffffffffffffff01180120012801";
    assert_eq!(
        wl_bytes(&only(wl, vec![b"xyz".to_vec()])),
        format!("0a18{hex}120378797a")
    );
}

#[test]
fn a_priority_of_one_is_written_and_zero_is_not() {
    let mut wl = Wantlist::delta();
    wl.want(b"abc", 1);
    assert!(
        wl_bytes(&only(wl, vec![])).contains("1001"),
        "1 is not proto3 s zero"
    );
    let mut wl = Wantlist::delta();
    wl.want(b"abc", 0);
    // protoc --encode=Message with no priority at all: 0a07 0a05 0a03616263
    assert_eq!(wl_bytes(&only(wl, vec![])), "0a070a050a03616263");
}

#[test]
fn the_body_round_trips_through_the_decoder() {
    let mut wl = Wantlist::delta();
    wl.want(b"abc", 1);
    let msg = only(wl, vec![b"xyz".to_vec()]);
    let body = encode_body(&msg);
    let (back, used) = Message::decode_framed(&{
        let mut framed = p2pwire_ipfs::varint_encode(body.len() as u64);
        framed.extend_from_slice(&body);
        framed
    })
    .expect("decode");
    assert_eq!(used, body.len() + 1);
    assert_eq!(back, msg);
}
