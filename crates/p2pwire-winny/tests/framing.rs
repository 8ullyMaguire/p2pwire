//! Winny's transport framing and stream cipher.
//!
//! Winny has no published specification and the original is closed source. The
//! artefact used here is `loadletter/Winny-p2p` at revision 0.1 — a C++
//! reimplementation written from technical analysis whose readme states it aims
//! to produce a binary matching Winny 2.x (6.6 / 7.0 / 7.1), and which also says
//! it is not the original source and still has unknown regions. Every claim
//! below therefore cites a decompiled function, not a spec.
//!
//! The four functions that fix the framing, all in `71/CHost.cpp`:
//!
//! ```text
//! CHost::mf_CHost_0160   first send writes two `rand()%256` bytes then the
//!                        four-byte `m_cryptseed_send`, then encrypts
//! CHost::mf_CHost_0150   decrypts 4 bytes -> `int len`; decrypts `len` bytes;
//!                        `m_buflen_recvbuf -= local_01 + 4;`
//! CHost::mf_CHost_0120   "a whole message is present": decrypts 4 bytes on a
//!                        *copy* of the state and tests `len + 4 <= buflen`
//! CHost::mf_CHost_0060   the key schedule, which begins `local_00=strlen(arg_0)`
//! ```
//!
//! So a direction opens with six plaintext bytes — two random, four seed — and
//! everything after them is RC4-encrypted under that seed, carrying a repeated
//! little-endian u32 payload length that **excludes its own four bytes**.

use p2pwire_winny::{
    Decoder, Encoder, Rc4, WinnyError, LENGTH_PREFIX, MAX_BUFFER, PREAMBLE_LEN,
};

// ---------------------------------------------------------------------------
// The cipher
// ---------------------------------------------------------------------------

#[test]
fn rc4_matches_the_classic_known_answer() {
    // key "Key", plaintext "Plaintext" -> bf 31 6e e8 d9 40 af 0a d3
    let mut rc4 = Rc4::new(b"Key");
    let mut buf = *b"Plaintext";
    rc4.apply(&mut buf);
    assert_eq!(buf, [0xBB, 0xF3, 0x16, 0xE8, 0xD9, 0x40, 0xAF, 0x0A, 0xD3]);
    // RC4 replaying the same keystream from the same key undoes its own XOR,
    // which is what makes an in-order stream cipher symmetric
    let mut back = buf;
    let mut again = Rc4::new(b"Key");
    again.apply(&mut back);
    assert_eq!(back, *b"Plaintext");
}

#[test]
fn rc4_is_a_stream_so_the_keystream_is_continuous() {
    let mut a = Rc4::new(&[1, 2, 3, 4]);
    let mut whole = [0u8; 8];
    a.apply(&mut whole);

    let mut b = Rc4::new(&[1, 2, 3, 4]);
    let mut first = [0u8; 3];
    let mut second = [0u8; 5];
    b.apply(&mut first);
    b.apply(&mut second);

    assert_eq!(whole[..3], first);
    assert_eq!(whole[3..], second);
}

#[test]
fn a_seed_containing_a_zero_is_truncated_at_that_byte() {
    // `mf_CHost_0060` takes the key length from `strlen`, and the seed is four
    // raw bytes followed by a NUL, so an embedded zero shortens the key.
    let with_zero = Rc4::new(&[0x11, 0x00, 0x33, 0x44]);
    let truncated = Rc4::new(&[0x11]);
    let mut a = [0u8; 16];
    let mut b = [0u8; 16];
    with_zero.clone().apply(&mut a);
    truncated.clone().apply(&mut b);
    assert_eq!(a, b, "the bytes after the first zero must not reach the key");

    // a seed that starts with zero has strlen 0, and the schedule then reads
    // `arg_0[0]` regardless — the same byte the terminator put there
    let mut zero_first = Rc4::new(&[0x00, 0x22, 0x33, 0x44]);
    let mut zero_byte = Rc4::new(&[0x00]);
    let mut c = [0u8; 16];
    let mut d = [0u8; 16];
    zero_first.apply(&mut c);
    zero_byte.apply(&mut d);
    assert_eq!(c, d);

    // and a full four non-zero bytes is a four-byte key
    let mut full = Rc4::new(&[1, 2, 3, 4]);
    let mut short = Rc4::new(&[1, 2, 3]);
    let mut e = [0u8; 16];
    let mut f = [0u8; 16];
    full.apply(&mut e);
    short.apply(&mut f);
    assert_ne!(e, f, "a zero-free seed uses all four bytes");
}

// ---------------------------------------------------------------------------
// The preamble
// ---------------------------------------------------------------------------

#[test]
fn a_direction_opens_with_two_random_bytes_then_the_four_byte_seed() {
    let mut enc = Encoder::new([0xDE, 0xAD, 0xBE, 0xEF], [0x01, 0x02]);
    let opening = enc.begin();
    assert_eq!(opening.len(), PREAMBLE_LEN);
    assert_eq!(&opening[..2], &[0x01, 0x02]);
    assert_eq!(&opening[2..], &[0xDE, 0xAD, 0xBE, 0xEF]);
    // the preamble is plaintext: no RC4 state has been consumed yet
    assert_eq!(enc.begin(), Vec::<u8>::new(), "the preamble is written once");
}

#[test]
fn the_first_message_follows_the_preamble_encrypted_under_the_seed() {
    let seed = [0xDE, 0xAD, 0xBE, 0xEF];
    let mut enc = Encoder::new(seed, [0; 2]);
    let mut wire = enc.begin();
    let body = enc.push(b"hello").unwrap();
    wire.extend_from_slice(&body);

    // 4-byte length + 5 payload, all encrypted
    assert_eq!(body.len(), 9);
    assert_ne!(&body[..4], &5u32.to_le_bytes(), "the length is encrypted too");

    let mut dec = Decoder::new();
    dec.feed(&wire);
    assert_eq!(dec.next_message().unwrap(), Some(b"hello".to_vec()));
    assert_eq!(dec.next_message().unwrap(), None);
}

#[test]
fn the_length_prefix_excludes_its_own_four_bytes() {
    // `mf_CHost_0150` subtracts `local_01 + 4`, and `mf_CHost_0120` tests
    // `len + 4 <= buflen`: the prefix counts the payload only.
    let mut rc4 = Rc4::new(&[7, 7, 7, 7]);
    let mut dec = Decoder::new();
    // preamble: two filler bytes, then the seed 07 07 07 07
    let mut wire = vec![0, 0, 7, 7, 7, 7];
    let mut msg = Vec::new();
    msg.extend_from_slice(&0u32.to_le_bytes());
    rc4.apply(&mut msg);
    wire.extend_from_slice(&msg);
    dec.feed(&wire);
    assert_eq!(dec.next_message().unwrap(), Some(Vec::new()), "a zero-length payload is legal");
    assert_eq!(LENGTH_PREFIX, 4);
}

#[test]
fn the_keystream_is_continuous_across_messages_in_one_direction() {
    let seed = [1, 2, 3, 4];
    let mut enc = Encoder::new(seed, [0; 2]);
    let mut wire = enc.begin();
    wire.extend_from_slice(&enc.push(b"first").unwrap());
    wire.extend_from_slice(&enc.push(b"second").unwrap());

    let mut dec = Decoder::new();
    dec.feed(&wire);
    assert_eq!(dec.next_message().unwrap(), Some(b"first".to_vec()));
    assert_eq!(dec.next_message().unwrap(), Some(b"second".to_vec()));

    // The second frame on the wire is not what a fresh cipher would produce,
    // because the first frame advanced the keystream by 4 + 5 bytes.
    let mut continuous = Encoder::new(seed, [0; 2]);
    let _ = continuous.begin();
    let first_frame = continuous.push(b"first").unwrap();
    let second_frame = continuous.push(b"second").unwrap();
    let from_fresh = enc_push_with_fresh_state(seed, b"second");
    assert_ne!(second_frame, from_fresh, "the cipher advanced between frames");
    assert_eq!(second_frame.len(), 4 + b"second".len());
    assert_eq!(first_frame.len(), 4 + b"first".len());

    // and a decoder that restarted the cipher per message misreads the real
    // second frame, which is the failure the continuity rule prevents
    let mut wrong = Decoder::new();
    wrong.feed(&[0, 0, seed[0], seed[1], seed[2], seed[3]]);
    wrong.feed(&second_frame);
    // it may misread the length and refuse outright, or hand back other bytes;
    // either way it must not produce the payload that was actually sent
    assert_ne!(wrong.next_message().ok(), Some(Some(b"second".to_vec())));
}

fn enc_push_with_fresh_state(seed: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let mut e = Encoder::new(seed, [0; 2]);
    let _ = e.begin();
    e.push(payload).unwrap()
}

#[test]
fn each_direction_uses_its_own_seed() {
    let mut client = Encoder::new([1, 1, 1, 1], [0; 2]);
    let mut server = Encoder::new([2, 2, 2, 2], [0; 2]);
    let mut to_server = client.begin();
    to_server.extend_from_slice(&client.push(b"ping").unwrap());
    let mut to_client = server.begin();
    to_client.extend_from_slice(&server.push(b"pong").unwrap());

    let mut dec_server = Decoder::new();
    dec_server.feed(&to_server);
    assert_eq!(dec_server.next_message().unwrap(), Some(b"ping".to_vec()));

    let mut dec_client = Decoder::new();
    dec_client.feed(&to_client);
    assert_eq!(dec_client.next_message().unwrap(), Some(b"pong".to_vec()));

    // crossing the streams must not work
    let mut wrong = Decoder::new();
    wrong.feed(&to_client);
    assert_ne!(wrong.next_message().unwrap(), Some(b"ping".to_vec()));
}

// ---------------------------------------------------------------------------
// Reassembly
// ---------------------------------------------------------------------------

#[test]
fn a_message_split_across_two_feeds_is_reassembled() {
    let mut enc = Encoder::new([5, 6, 7, 8], [0; 2]);
    let mut wire = enc.begin();
    wire.extend_from_slice(&enc.push(b"abcdefghij").unwrap());

    let mut dec = Decoder::new();
    dec.feed(&wire[..PREAMBLE_LEN + 5]);
    assert_eq!(dec.next_message().unwrap(), None, "5 of 14 bytes is not a message");
    dec.feed(&wire[PREAMBLE_LEN + 5..]);
    assert_eq!(dec.next_message().unwrap(), Some(b"abcdefghij".to_vec()));
}

#[test]
fn two_messages_arriving_together_are_both_recovered() {
    let mut enc = Encoder::new([7, 7, 7, 7], [0; 2]);
    let mut wire = enc.begin();
    wire.extend_from_slice(&enc.push(b"aa").unwrap());
    wire.extend_from_slice(&enc.push(b"bbb").unwrap());

    let mut dec = Decoder::new();
    dec.feed(&wire);
    assert_eq!(dec.next_message().unwrap(), Some(b"aa".to_vec()));
    assert_eq!(dec.next_message().unwrap(), Some(b"bbb".to_vec()));
    assert_eq!(dec.next_message().unwrap(), None);
}

#[test]
fn a_declared_length_beyond_the_buffer_cap_is_refused() {
    // `m_allocsize_recvbuf <= 0x00400000` is the ceiling in the reference.
    assert_eq!(MAX_BUFFER, 0x0040_0000);
    let mut enc = Encoder::new([3, 3, 3, 3], [0; 2]);
    let mut wire = enc.begin();
    // hand-build a frame declaring 4 MiB + 1
    let mut rc4 = Rc4::new(&[3, 3, 3, 3]);
    let mut msg = Vec::new();
    msg.extend_from_slice(&(MAX_BUFFER as u32 + 1).to_le_bytes());
    rc4.apply(&mut msg);
    wire.extend_from_slice(&msg);

    let mut dec = Decoder::new();
    dec.feed(&wire);
    assert_eq!(dec.next_message(), Err(WinnyError::LengthTooLarge { got: MAX_BUFFER + 1 }));
}

#[test]
fn the_decoder_consumes_its_preamble_exactly_once() {
    let mut dec = Decoder::new();
    dec.feed(&[1, 2, 3, 4]);
    assert_eq!(dec.next_message().unwrap(), None, "4 of 6 preamble bytes");
    assert_eq!(dec.seed(), None, "no seed until all six bytes have arrived");
    dec.feed(&[0xAA, 0xBB]);
    // two filler bytes, then the four seed bytes
    assert_eq!(dec.seed(), Some([3, 4, 0xAA, 0xBB]));
}