//! The eD2K frame: a one-byte opcode, a little-endian payload length, and a 32 MiB cap.
//!
//! Written from two mutants that survived the crate's own tests: the cap at 64 MiB being
//! indistinguishable from 32, and the opcode constants never being compared to eMule's
//! `Protocol.h` numbers.

use p2pwire_ed2k::frame::{op, parse, FrameError, HEADER_LEN, MAX_PAYLOAD};

fn header(opcode: u8, len: u32) -> Vec<u8> {
    let mut b = vec![opcode];
    b.extend_from_slice(&len.to_le_bytes());
    b
}

#[test]
fn the_two_numbers_are_the_protocols_own_and_not_whatever_the_constant_says() {
    // Without these, a cap or header size written as `MAX_PAYLOAD + 1` moves with the
    // mutant and the test proves nothing.
    assert_eq!(HEADER_LEN, 5, "opcode plus a four-byte length");
    assert_eq!(MAX_PAYLOAD, 32 * 1024 * 1024, "32 MiB");
}

#[test]
fn a_header_one_byte_over_the_cap_is_refused() {
    let e = parse(&header(op::OP_LOGINREQUEST, (MAX_PAYLOAD + 1) as u32))
        .expect_err("one byte over the cap is too large");
    assert!(
        matches!(e, FrameError::LengthTooLarge(n) if n == MAX_PAYLOAD + 1),
        "{e:?}"
    );
}

#[test]
fn the_cap_itself_is_legal_and_only_awaits_bytes() {
    assert!(
        parse(&header(op::OP_LOGINREQUEST, MAX_PAYLOAD as u32))
            .expect("the cap is not too large")
            .is_none(),
        "a valid header with a short buffer asks for more bytes"
    );
}

#[test]
fn the_opcodes_are_the_numbers_emule_writes() {
    // These numbers are the protocol; a crate that guessed one is speaking a different one.
    assert_eq!(op::OP_LOGINREQUEST, 0x01);
    assert_eq!(op::OP_GETSERVERLIST, 0x14);
    assert_eq!(op::OP_OFFERFILES, 0x15);
    assert_eq!(op::OP_SEARCHREQUEST, 0x16);
    assert_eq!(op::OP_GETSOURCES, 0x19);
    assert_eq!(op::OP_GETSOURCES_OBFU, 0x23);
    assert_eq!(op::OP_FILEREQUEST, 0x58);
    assert_eq!(op::OP_FILEREQANSNOFIL, 0x59);
}
