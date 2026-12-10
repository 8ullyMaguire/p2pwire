//! The Bootstrap Info response: 4 bytes of version in network order, then a 256-byte motd.
//!
//! The tox spec's DHT bootstrap section gives the response as a 260-byte packet whose first
//! four bytes are the version, network byte order, and whose remaining 256 are the message of
//! the day. The ramp below is what makes the offsets visible: a motd shifted by even one byte
//! changes its first element, and a little-endian version reorders four bytes that all differ.

use p2pwire_tox::kind;
use p2pwire_tox::{BootstrapInfo, ToxError};

fn ramp() -> [u8; 256] {
    let mut m = [0u8; 256];
    for (i, b) in m.iter_mut().enumerate() {
        *b = i as u8;
    }
    m
}

#[test]
fn the_response_is_a_version_then_the_motd() {
    let info = BootstrapInfo {
        version: 0x0102_0304,
        motd: ramp(),
    };
    let bytes = info.encode();
    assert_eq!(bytes.len(), 260, "the spec's 4 + 256");
    assert_eq!(&bytes[..4], &[0x01, 0x02, 0x03, 0x04], "network byte order");
    assert_eq!(bytes[4], 0, "the motd starts at four");
    assert_eq!(bytes[5], 1);
    assert_eq!(bytes[259], 255);
    assert_eq!(BootstrapInfo::parse(&bytes).unwrap(), info);
}

#[test]
fn exactly_two_hundred_and_sixty_bytes_is_enough() {
    let mut bytes = vec![0u8; 260];
    bytes[0] = 0x00;
    bytes[1] = 0x00;
    bytes[2] = 0x00;
    bytes[3] = 0x07;
    let back = BootstrapInfo::parse(&bytes).expect("the exact length is legal");
    assert_eq!(back.version, 7);
    assert_eq!(
        BootstrapInfo::parse(&bytes[..259]),
        Err(ToxError::Truncated)
    );
}

#[test]
fn a_request_of_seventy_eight_bytes_is_the_only_valid_length() {
    use p2pwire_tox::Packet;
    let request = Packet::new(kind::BOOTSTRAP_INFO, vec![0u8; 77]);
    assert_eq!(request.encode().len(), 78);
    assert!(request.is_bootstrap_request());

    // The spec says only the length and the first byte matter, so a garbage tail is fine.
    let with_tail = Packet::new(kind::BOOTSTRAP_INFO, vec![0xff; 77]);
    assert!(with_tail.is_bootstrap_request());

    // One byte either way is not the request.
    assert!(!Packet::new(kind::BOOTSTRAP_INFO, vec![0u8; 76]).is_bootstrap_request());
    assert!(!Packet::new(kind::BOOTSTRAP_INFO, vec![0u8; 78]).is_bootstrap_request());
    // And a different kind is not the request even at the right length.
    assert!(!Packet::new(kind::PING_REQUEST, vec![0u8; 77]).is_bootstrap_request());
}
