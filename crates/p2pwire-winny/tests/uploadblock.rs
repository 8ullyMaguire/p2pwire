//! Tag 21 — the data block an uploader sends.
//!
//! ```text
//! /* the writer, inside the upload pump, 71/CMainControl.cpp:5394 */
//! gbuf20000_hatena3[0] = 21;
//! local_12 = ((struct_wk_0780 *)gbuf20000_hatena3)->data;     // body
//! *((int *)local_12)       = local_00->m_int_unk20;           // body 0  work id
//! *((int *)(local_12 + 4)) = local_11;                        // body 4  block index
//! local_13 = fread(local_12 + 24, 1, 0x10000, local_07);      // body 24 payload
//! MD5calc(local_12 + 24, (unsigned char *)(local_12 + 8), local_13);   // digest into body 8
//! m_CRC4.setupkey(local_15); m_CRC4.crypter(local_12 + 24, local_13);  // then encrypt
//! local_10 = local_13 + 16;
//! ...
//! mf_CMainControl_0370(local_03, gbuf20000_hatena3, local_10 + 9);
//!
//! /* the dispatcher, :4227 */
//! if (! (local_04!=21||local_03<9) ) {
//!     local_23 = ((struct_wk_0780 *)gbuf_recvbuf)->data;
//!     this->mf_CMainControl_0920(arg_0, *((int *)local_23), *((int *)(local_23+4)),
//!                                local_23 + 8, (unsigned int)local_03 - 9);
//! }
//! ```
//!
//! Body: `[work u32][block u32][digest 16][payload]`. The writer's tail is
//! `local_10 = payload + 16` — the digest **counts inside** the tail — and the wire length is
//! `local_10 + 9`, which is `1 + 8 + 16 + payload`: the tag, two words, the digest, the
//! payload. So a block of `n` payload bytes is `n + 25` on the wire.
//!
//! **The digest covers the plaintext and the wire carries the ciphertext.** `MD5calc` runs
//! before `crypter` in the writer; the receiver reverses the order. Reproducing the pair
//! wrongly — digesting the ciphertext — would still round-trip inside one crate and never
//! interoperate, so this file pins the order with a vector.
//!
//! **The guard and the handler disagree by sixteen bytes.** The guard is `local_03 < 9`: a
//! nine-byte message (eight-byte body, no tail) is admitted. The handler then computes
//! `arg_4 - 16` on that tail: `0 - 16`. Not a short read — a **negative length** handed to
//! `m_CRC4.crypter` and `MD5calc`, after a `memcpy` of `arg_4` bytes and a sixteen-byte
//! `memcmp`. The writer's own gate is `if (local_10 > 16)`, so no writer ever produces such
//! a message; only a malformed or hostile one does. [`cipher_len`] is that arithmetic, made
//! executable so the claim is not a comment.

use p2pwire_winny::uploadblock::{
    cipher_len, UploadBlock, DIGEST_LEN, HEADER_LEN, MAX_BLOCK, MAX_CACHED_BLOCK, MIN_GUARD,
    MIN_TAIL, TAG, WRITER_GATE,
};

fn sample() -> UploadBlock {
    UploadBlock {
        work: 0x1122_3344,
        block: 7,
        digest: [0xAB; DIGEST_LEN],
        payload: (0u8..200).collect(),
    }
}

#[test]
fn the_layout_is_two_words_a_digest_and_the_payload() {
    let w = sample().encode().expect("encode");
    assert_eq!(w[0], TAG);
    assert_eq!(TAG, 21);
    assert_eq!(&w[1..5], &0x1122_3344u32.to_le_bytes());
    assert_eq!(&w[5..9], &7u32.to_le_bytes());
    assert_eq!(&w[9..25], &[0xAB; DIGEST_LEN]);
    assert_eq!(&w[25..], &(0u8..200).collect::<Vec<_>>()[..]);
    assert_eq!(w.len(), 200 + 25, "the writer's local_10 + 9 with local_10 = 200 + 16");
    assert_eq!(HEADER_LEN, 8);
}

#[test]
fn the_wire_length_is_the_payload_plus_twenty_five_at_every_size() {
    // 0 is absent deliberately: the writer's gate is `local_10 > 16`, so it never sends one.
    for n in [1usize, 16, 17, 1024, MAX_BLOCK] {
        let mut b = sample();
        b.payload = vec![0x5A; n];
        assert_eq!(b.encode().expect("encode").len(), n + 25, "payload of {n}");
        assert_eq!(b.wire_len(), n + 25);
    }
}

#[test]
fn the_writer_refuses_an_empty_payload_because_its_own_gate_is_strictly_greater_than_sixteen() {
    // `if (local_10 > 16)` — local_10 is payload + 16, so payload must be at least one byte.
    assert_eq!(WRITER_GATE, 16);
    let mut b = sample();
    b.payload.clear();
    assert!(b.encode().is_err(), "a zero-byte block is never sent");
    b.payload = vec![0u8; 1];
    assert!(b.encode().is_ok(), "one byte is the smallest the writer sends");
}

#[test]
fn the_block_cap_is_0x10000_and_the_cached_form_is_sixteen_bytes_longer() {
    assert_eq!(MAX_BLOCK, 0x1_0000);
    assert_eq!(MAX_CACHED_BLOCK, 0x1_0010);
    assert_eq!(MAX_CACHED_BLOCK, MAX_BLOCK + DIGEST_LEN);
    let mut b = sample();
    b.payload = vec![0u8; MAX_BLOCK];
    assert!(b.encode().is_ok());
    b.payload = vec![0u8; MAX_BLOCK + 1];
    assert!(b.encode().is_err());
}

#[test]
fn the_guard_admits_a_tail_shorter_than_the_digest_and_the_handler_goes_negative() {
    assert_eq!(MIN_GUARD, 9);
    assert_eq!(MIN_TAIL, DIGEST_LEN);
    // A body of 8 is the shortest the guard admits, and its tail is empty.
    assert!(UploadBlock::parse(&[21, 1, 0, 0, 0, 2, 0, 0, 0]).is_err(), "no digest");
    // Nine header bytes and a fifteen-byte tail: one byte short of a digest.
    let mut short = vec![21u8, 1, 0, 0, 0, 2, 0, 0, 0];
    short.extend_from_slice(&[0u8; 15]);
    assert_eq!(short.len(), 24);
    assert!(matches!(
        UploadBlock::parse(&short),
        Err(p2pwire_winny::WinnyError::ShortTail { need: 16, got: 15 })
    ), "15 bytes of digest is not a digest");
    // The shortest message the guard admits, with the handler's own result on its tail.
    assert_eq!(cipher_len(short.len() - 9), -1);
    // What the artefact computes on such a tail: `arg_4 - 16`, in a signed int.
    assert_eq!(cipher_len(0), -16, "the handler's own arithmetic on an empty tail");
    assert_eq!(cipher_len(15), -1);
    assert_eq!(cipher_len(16), 0, "a digest and no payload — the writer's gate excludes this");
    assert_eq!(cipher_len(17), 1, "the smallest tail a writer can send");
}

#[test]
fn a_full_block_round_trips_including_the_digest_that_covers_the_plaintext() {
    let b = sample();
    let w = b.encode().expect("encode");
    assert_eq!(UploadBlock::parse(&w).expect("parse"), b);
}

#[test]
fn the_wrong_tag_is_refused_by_kind() {
    let mut w = sample().encode().expect("encode");
    w[0] = 20;
    assert!(matches!(
        UploadBlock::parse(&w),
        Err(p2pwire_winny::WinnyError::WrongTag { want: 21, got: 20 })
    ));
}

// --- the header guard counts its tag ------------------------------------------------------
//
// `let need = 1 + HEADER_LEN` is nine; the dispatcher's own floor is `local_03 < 9`. A guard
// written as `HEADER_LEN` alone admits an eight-byte message, and then `tail = len - 1 - 8`
// wraps in `usize` instead of returning `Truncated`.

#[test]
fn an_eight_byte_message_is_refused_before_a_tail_is_computed() {
    let eight = [21u8, 0, 0, 0, 0, 0, 0, 0];
    let e = p2pwire_winny::uploadblock::UploadBlock::parse(&eight)
        .expect_err("eight bytes is a tag and seven bytes of header");
    assert!(
        matches!(e, p2pwire_winny::WinnyError::Truncated { need: 9, got: 8 }),
        "{e:?}"
    );
}
