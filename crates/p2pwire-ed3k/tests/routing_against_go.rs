//! §6.3's routing ID against a second implementation, written in Go from the same spec.
//!
//! Oracle (`go run routing.go`, `hash/crc32` Castagnoli):
//!
//! ```text
//! 2.15.63.255    9fc8fa33445566778899aabbccddeeff
//! 0.0.0.0        6644ca33445566778899aabbccddeeff
//! 255.255.255.255 428d5233445566778899aabbccddeeff
//! 2001:db8::1    5f88f233445566778899aabbccddeeff
//! ::1            af298a33445566778899aabbccddeeff
//! ```
//!
//! `2.15.63.255` is the case that matters: every mask bit set, including bit 1 of octet 0
//! (`0x02`), which no Rust test had covered — the mutant `b[0] & 0x01` survived until it.

use p2pwire_ed3k::identity::{masked_address, routing_id};
use std::net::IpAddr;

const ID: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

fn ip(s: &str) -> IpAddr {
    s.parse().expect("literal")
}

#[test]
fn go_and_rust_agree_on_five_addresses() {
    let cases = [
        ("2.15.63.255", "9fc8fa33445566778899aabbccddeeff"),
        ("0.0.0.0", "6644ca33445566778899aabbccddeeff"),
        ("255.255.255.255", "428d5233445566778899aabbccddeeff"),
        ("2001:db8::1", "5f88f233445566778899aabbccddeeff"),
        ("::1", "af298a33445566778899aabbccddeeff"),
    ];
    for (addr, want) in cases {
        assert_eq!(
            hex::encode(routing_id(&ID, &ip(addr))),
            want,
            "routing ID for {addr}"
        );
    }
}

#[test]
fn the_masks_are_the_specs_bytes() {
    // §6.3 verbatim: IPv4 `AND 03 0F 3F FF`, IPv6 `AND 01 03 07 0F 1F 3F 00 00`.
    assert_eq!(masked_address(&ip("2.15.63.255")), vec![0x02, 0x0f, 0x3f, 0xff]);
    assert_eq!(
        masked_address(&ip("ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff")),
        vec![0x01, 0x03, 0x07, 0x0f, 0x1f, 0x3f, 0x00, 0x00]
    );
    // Octet 0's bit 1 survives the mask: 0xff & 0x03 == 0x03, and 0x02 & 0x03 == 0x02.
    assert_eq!(masked_address(&ip("255.0.0.0"))[0], 0x03);
    assert_eq!(masked_address(&ip("2.0.0.0"))[0], 0x02, "bit 1 of octet 0 is kept");
}
