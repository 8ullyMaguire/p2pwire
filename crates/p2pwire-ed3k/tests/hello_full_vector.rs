//! A second `protoc` vector, this one carrying every field: caps 68, agent, observed, ep4,
//! nat 2, nick, dict 0.
//!
//! Oracle: `protoc --encode=ed3k.v1.Hello` (libprotoc 36.1) printed
//!
//! ```text
//! 0844120b7032707769726520302e311a067f0000011ae1
//! 22067f0000011ae130023a06616c7661726f
//! ```
//!
//! Note what is ABSENT: `dict: 0` produced no bytes. That is proto3's rule for a
//! non-`optional` field at its default (§0), and it is why `dict` is the last field here.

use p2pwire_ed3k::messages::{Hello, Nat};

const PROTOC: &[u8] = &[
    0x08, 0x44, 0x12, 0x0b, b'p', b'2', b'p', b'w', b'i', b'r', b'e', b' ', b'0', b'.', b'1',
    0x1a, 0x06, 0x7f, 0x00, 0x00, 0x01, 0x1a, 0xe1, 0x22, 0x06, 0x7f, 0x00, 0x00, 0x01, 0x1a,
    0xe1, 0x30, 0x02, 0x3a, 0x06, b'a', b'l', b'v', b'a', b'r', b'o',
];

fn expect() -> Hello {
    Hello {
        caps: 68,
        agent: "p2pwire 0.1".to_owned(),
        observed: vec![0x7f, 0, 0, 1, 0x1a, 0xe1],
        ep4: Some(vec![0x7f, 0, 0, 1, 0x1a, 0xe1]),
        ep6: None,
        nat: Nat::Cone,
        nick: "alvaro".to_owned(),
        dict: 0,
    }
}

#[test]
fn every_field_round_trips_through_protocs_bytes() {
    assert_eq!(Hello::decode(PROTOC), Ok(expect()));
    assert_eq!(
        hex::encode(expect().encode()),
        "0844120b7032707769726520302e311a067f0000011ae122067f0000011ae130023a06616c7661726f",
        "re-encoding must reproduce protoc exactly, default-valued dict omitted"
    );
}

#[test]
fn a_present_default_value_is_written_only_when_the_field_is_optional() {
    // §0: a non-`optional` field at its default is left out. dict = 0 is such a field, so a
    // Hello with only dict = 0 encodes to nothing at all.
    let h = Hello { dict: 0, ..Hello::default() };
    assert!(h.encode().is_empty(), "all defaults, so no bytes: {:?}", h.encode());
}
