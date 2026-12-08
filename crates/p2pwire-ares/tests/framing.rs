//! Ares' supernode/user TCP framing.
//!
//! Ares Galaxy splits its nodes into two kinds: *ultrapeers* (supernodes) that carry search traffic
//! and *leaves* (clients) that hold files. Both speak the same framing to each other.
//!
//! # The frame
//!
//! | bytes | field |
//! |---|---|
//! | 0..2 | payload length, **little-endian** `uint16` |
//! | 2 | command byte |
//! | 3.. | payload |
//!
//! `receiveSupernode` reads exactly **3** bytes of header (`if sup.bytes_in_header<3`,
//! `TCPSocket_RecvBuffer(..., 3-sup.bytes_in_header, ...)`), then `move(sup.header_in[0], len_wanted, 2)`
//! for the length and `sup.header_in[2]` for the command. So the length counts the **payload only**,
//! not the command and not the header.
//!
//! # The trap
//!
//! The encrypted path declares a different number. `send_back` with `GlobUser.encrypted_out` set
//! writes `int_2_word_string(length(out_buffer_global)) + chr(cmd) + out_buffer_global` - payload
//! only - but with encryption *off* it computes `lencon := lento+2`, writes that, then the command,
//! then **two check bytes** before the encrypted payload. So a crate that assumes one meaning for
//! the length word breaks on the other path. This crate models both and refuses to guess.
//!
//! # Not implemented
//!
//! The RC4-ish cipher itself (`a1`, the `52845`/`22719` chained xor), the supernode handshake that
//! derives `my_sc`/`my_ca`, the UDP transfer, and every command's payload layout.
//!
//! Sources: `thread_supernode.pas` (`send_back`, `receiveSupernode`,
//! `parse_supernode_decompressed_stream`), `helper_strings.pas` (`int_2_word_string`),
//! `const_commands.pas`, in <https://github.com/CWBudde/AresGalaxy> - a maintained fork of
//! Ares Galaxy, whose own upstream project pages are gone.

use p2pwire_ares::{
    parse_frame, serialise_frame, serialise_encrypted_frame, AresError, FrameMode,
    MAX_PAYLOAD, ARES_HEADER_LEN,
};

const MSG_CLIENT_LOGIN_REQ: u8 = 0; // const_commands.pas
const MSG_CLIENT_BROWSE_REQ: u8 = 71;

#[test]
fn the_header_is_a_little_endian_length_then_a_command_byte() {
    // receiveSupernode reads 3 header bytes: [0..2) is the length, [2] is the command.
    let frame = serialise_frame(MSG_CLIENT_BROWSE_REQ, &[]).unwrap();
    assert_eq!(frame, [0x00, 0x00, MSG_CLIENT_BROWSE_REQ]);
    assert_eq!(frame.len(), ARES_HEADER_LEN);

    // A payload of 300 bytes is 0x012C, little-endian.
    let frame = serialise_frame(MSG_CLIENT_LOGIN_REQ, &vec![0u8; 300]).unwrap();
    assert_eq!(&frame[..3], &[0x2C, 0x01, MSG_CLIENT_LOGIN_REQ]);
    assert_eq!(frame.len(), 3 + 300);

    // And little-endian is load-bearing: 0x012C big-endian would declare 11,264 bytes.
    let len = p2pwire_ares::read_length(&[0x2C, 0x01]).unwrap();
    assert_eq!(len, 300);
}

#[test]
fn the_length_counts_the_payload_only() {
    // `len_wanted` from the header is compared against `bytes_in_buffer`, the accumulated payload.
    // The command byte is not in it, so an empty payload is a length of zero, not one.
    let frame = serialise_frame(MSG_CLIENT_BROWSE_REQ, &[]).unwrap();
    assert_eq!(&frame[..2], &[0x00, 0x00], "an empty payload declares 0");
    assert_eq!(frame.len(), 3, "but the frame is still 3 bytes");

    // A 5-byte payload declares 5 and the frame is 8.
    let frame = serialise_frame(MSG_CLIENT_BROWSE_REQ, b"hello").unwrap();
    assert_eq!(&frame[..2], &[0x05, 0x00]);
    assert_eq!(frame.len(), 8);
}

#[test]
fn a_frame_parsed_plaintext_yields_command_and_payload() {
    let frame = serialise_frame(MSG_CLIENT_BROWSE_REQ, b"nick").unwrap();
    let parsed = parse_frame(&frame, FrameMode::Plaintext).unwrap();
    assert_eq!(parsed.command, MSG_CLIENT_BROWSE_REQ);
    assert_eq!(parsed.payload, b"nick");
    assert_eq!(parsed.consumed, frame.len());
}

#[test]
fn the_encrypted_mode_declares_two_more_than_the_plaintext_mode() {
    // This is the discrepancy worth a test. With GlobUser.encrypted_out set, send_back declares
    // `length(out_buffer_global)`. With it clear but encryption otherwise on, it declares
    // `lento+2` and writes two check bytes (`byte1_ransendchr`) between the command and the
    // ciphertext - so the length word covers command+checksum+payload, not payload.
    let payload = b"0123456789";
    let plain = serialise_frame(MSG_CLIENT_BROWSE_REQ, payload).unwrap();
    let enc = serialise_encrypted_frame(MSG_CLIENT_BROWSE_REQ, payload, [0xAA, 0x55]).unwrap();

    assert_eq!(&plain[..2], &[10, 0], "plaintext: the payload length, 10");
    assert_eq!(
        &enc[..2],
        &[12, 0],
        "encrypted: `lencon := lento+2`, so the payload's 10 plus the 2 check bytes"
    );

    // The frame layout: len, cmd, check1, check2, payload.
    assert_eq!(enc[2], MSG_CLIENT_BROWSE_REQ);
    assert_eq!(enc[3], 0xAA);
    assert_eq!(enc[4], 0x55);
    assert_eq!(&enc[5..], payload);
    assert_eq!(enc.len(), 5 + payload.len());

    // Parsing needs to know which mode it is in, because the length alone does not say: a
    // 13-byte encrypted payload and a 15-byte plaintext one both declare 13.
    let parsed = parse_frame(&enc, FrameMode::Encrypted).unwrap();
    assert_eq!(parsed.command, MSG_CLIENT_BROWSE_REQ);
    assert_eq!(parsed.payload, payload);
    assert_eq!(parsed.check_bytes, Some([0xAA, 0x55]));
}

#[test]
fn a_plaintext_frame_is_not_silently_accepted_as_encrypted() {
    // The same buffer read in the wrong mode must not produce a plausible-looking frame. In
    // plaintext mode the 2 declared check bytes are just the payload's first two bytes.
    let enc = serialise_encrypted_frame(MSG_CLIENT_BROWSE_REQ, b"abcdefgh", [0x01, 0x02]).unwrap();
    let as_plain = parse_frame(&enc, FrameMode::Plaintext).unwrap();
    assert_eq!(
        as_plain.payload,
        [0x01, 0x02, b'a', b'b', b'c', b'd', b'e', b'f', b'g', b'h'],
        "reading encrypted bytes as plaintext shifts the payload by two - which is why the mode \
         has to be known out of band, from the handshake, not inferred from the frame"
    );
    assert_eq!(as_plain.check_bytes, None);
}

#[test]
fn a_declared_length_past_the_buffer_is_refused() {
    // len_wanted is compared against what has arrived; a frame that declares more than it carries
    // is truncated, not a short payload.
    assert_eq!(
        parse_frame(&[0x10, 0x00, MSG_CLIENT_BROWSE_REQ, 1, 2, 3], FrameMode::Plaintext),
        Err(AresError::Truncated)
    );
    // Fewer than 3 header bytes is not a frame.
    assert_eq!(
        parse_frame(&[0x00, 0x00], FrameMode::Plaintext),
        Err(AresError::Truncated)
    );
    assert_eq!(
        parse_frame(&[], FrameMode::Plaintext),
        Err(AresError::Truncated)
    );
}

#[test]
fn an_encrypted_frame_too_short_to_hold_its_check_bytes_is_refused() {
    // In encrypted mode the declared length covers the two check bytes, so a length of 1 leaves
    // one byte of body - not a frame with a one-byte payload, a malformed one. Reading it as a
    // payload would give the caller an empty string and shift every later frame by a byte.
    assert_eq!(
        parse_frame(&[0x01, 0x00, MSG_CLIENT_BROWSE_REQ, 0xAA], FrameMode::Encrypted),
        Err(AresError::Truncated)
    );
    // A length of zero is the same problem.
    assert_eq!(
        parse_frame(&[0x00, 0x00, MSG_CLIENT_BROWSE_REQ], FrameMode::Encrypted),
        Err(AresError::Truncated)
    );
    // Two is the smallest legal encrypted body: exactly the check bytes, empty payload.
    let p = parse_frame(&[0x02, 0x00, MSG_CLIENT_BROWSE_REQ, 0xAA, 0xBB], FrameMode::Encrypted)
        .unwrap();
    assert_eq!(p.check_bytes, Some([0xAA, 0xBB]));
    assert!(p.payload.is_empty());
}

#[test]
fn a_payload_larger_than_a_uint16_is_refused_before_it_is_written() {
    // `int_2_word_string` takes a Word, so a length above 65535 wraps silently - a 70,000-byte
    // payload would declare 4,464. The sender refuses instead.
    assert_eq!(MAX_PAYLOAD, u16::MAX as usize);
    assert!(serialise_frame(MSG_CLIENT_BROWSE_REQ, &vec![0u8; MAX_PAYLOAD]).is_ok());
    assert_eq!(
        serialise_frame(MSG_CLIENT_BROWSE_REQ, &vec![0u8; MAX_PAYLOAD + 1]),
        Err(AresError::PayloadTooLarge)
    );

    // The encrypted mode has two more bytes of overhead in the length, so its ceiling is lower.
    assert!(serialise_encrypted_frame(
        MSG_CLIENT_BROWSE_REQ,
        &vec![0u8; MAX_PAYLOAD - 2],
        [0, 0]
    )
    .is_ok());
    assert_eq!(
        serialise_encrypted_frame(MSG_CLIENT_BROWSE_REQ, &vec![0u8; MAX_PAYLOAD - 1], [0, 0]),
        Err(AresError::PayloadTooLarge)
    );
}

#[test]
fn several_frames_in_one_buffer_are_parsed_by_their_declared_lengths() {
    // The TCP stream is a byte stream: two frames can arrive together, and the declared length is
    // what says where the first ends.
    let mut both = serialise_frame(MSG_CLIENT_BROWSE_REQ, b"one").unwrap();
    let second = serialise_frame(MSG_CLIENT_LOGIN_REQ, b"two!").unwrap();
    both.extend_from_slice(&second);

    let first = parse_frame(&both, FrameMode::Plaintext).unwrap();
    assert_eq!(first.payload, b"one");
    assert_eq!(first.consumed, 6);

    let second_parsed = parse_frame(&both[first.consumed..], FrameMode::Plaintext).unwrap();
    assert_eq!(second_parsed.command, MSG_CLIENT_LOGIN_REQ);
    assert_eq!(second_parsed.payload, b"two!");
}

#[test]
fn the_command_bytes_match_const_commands() {
    // The command set is the protocol's vocabulary; a crate that renumbers them silently would
    // send a login where it meant a browse. These are read from const_commands.pas.
    assert_eq!(p2pwire_ares::commands::MSG_CLIENT_LOGIN_REQ, 0);
    assert_eq!(p2pwire_ares::commands::MSG_CLIENT_BROWSE_REQ, 71);
    assert_eq!(p2pwire_ares::commands::MSG_CLIENT_ADD_SEARCH_NEW, 9);
    assert_eq!(p2pwire_ares::commands::MSG_CLIENT_CHAT_NEWPUSH, 73);
}
