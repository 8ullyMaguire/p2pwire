//! Tox's crypto and framing pinned against libsodium 1.0.22 and c-toxcore's source.
//!
//! Every hex string below was produced by `/tmp/toxvec.c`, compiled with
//! `cc -O0 -Wall -o /tmp/toxvec /tmp/toxvec.c -lsodium` and run on this host:
//!
//! ```text
//! sk1  01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da
//! pk1  c8feca81be196cdf2cadeabf13c4903d7632dce4955aa68b6e5d9adef54e2616
//! sk2  fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0
//! pk2  3ebcb692149344dc54e58160cf90bed9eea1dd14e81c8e91de557af7d7afd915
//! k12  c5a476dda242f5477a35205320affeaf2162cc2506df29bb3c40a1ee0ff7e0c7
//! k21  c5a476dda242f5477a35205320affeaf2162cc2506df29bb3c40a1ee0ff7e0c7
//! nonce 404142434445464748494a4b4c4d4e4f5051525354555657
//! pt    746f782070696e672072657175657374
//! ct    0eb45bb63a9a866c225e41283750cb690112e27a34ca7ede4542235f65ef581b
//! inc_00ff_ff 01000000000000000000000000000000000000000000ffff
//! inc_carry   010000000000000000000000000000000000000000000001
//! inc_wrap    000000000000000000000000000000000000000000000000
//! ```
//!
//! The `inc_*` lines are libsodium's `sodium_increment`, which is **little-endian** and
//! therefore the behaviour this crate must NOT have.

use p2pwire_tox::{
    crypto::{CombinedKey, Nonce, PublicKey, SecretKey},
    kind, DhtPacket, HostAddress, LanDiscovery, NodesResponse, NodeInfo, Packet, PingFlag, Rpc,
    Transport, BOOTSTRAP_REQUEST_LEN,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

fn arr32(s: &str) -> [u8; 32] {
    let v = unhex(s);
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    a
}

const SK1: &str = "01080f161d242b323940474e555c636a71787f868d949ba2a9b0b7bec5ccd3da";
const PK1: &str = "c8feca81be196cdf2cadeabf13c4903d7632dce4955aa68b6e5d9adef54e2616";
const SK2: &str = "fffefdfcfbfaf9f8f7f6f5f4f3f2f1f0efeeedecebeae9e8e7e6e5e4e3e2e1e0";
const PK2: &str = "3ebcb692149344dc54e58160cf90bed9eea1dd14e81c8e91de557af7d7afd915";
const K12: &str = "c5a476dda242f5477a35205320affeaf2162cc2506df29bb3c40a1ee0ff7e0c7";

// ---------------------------------------------------------------------------
// crypto_box, against libsodium
// ---------------------------------------------------------------------------

#[test]
fn scalarmult_base_reproduces_libsodiums_public_keys() {
    // crypto_scalarmult_base, the spec's function for deriving a public key.
    assert_eq!(hex(&PublicKey::from_secret(&SecretKey(arr32(SK1))).0), PK1);
    assert_eq!(hex(&PublicKey::from_secret(&SecretKey(arr32(SK2))).0), PK2);
}

#[test]
fn beforenm_reproduces_libsodiums_combined_key_in_both_directions() {
    // The spec: "the Combined Key computed from (SK1, PK2) equals the one computed from
    // (SK2, PK1)". Both directions against libsodium's own output.
    let a = CombinedKey::new(&PublicKey(arr32(PK2)), &SecretKey(arr32(SK1)));
    let b = CombinedKey::new(&PublicKey(arr32(PK1)), &SecretKey(arr32(SK2)));
    assert_eq!(hex(&a.0), K12);
    assert_eq!(hex(&b.0), K12);
    assert_eq!(a, b);

    // And the combined key is NOT the raw X25519 output: it is HSalsa20(key, zero) of it.
    // If HSalsa20 were skipped, the key would be the raw shared point instead.
    let raw = x25519_dalek::StaticSecret::from(arr32(SK1))
        .diffie_hellman(&x25519_dalek::PublicKey::from(arr32(PK2)));
    assert_ne!(
        hex(raw.as_bytes()),
        K12,
        "the combined key must be HSalsa20 of the shared point, not the point itself"
    );
}

#[test]
fn seal_reproduces_libsodiums_ciphertext_byte_for_byte() {
    // The whole construction is only right if the bytes match: X25519, then HSalsa20, then
    // XSalsa20-Poly1305 with the MAC PREPENDED.
    let k = CombinedKey(arr32(K12));
    let mut nonce = [0u8; 24];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = (i + 0x40) as u8;
    }
    let pt = b"tox ping request";
    let ct = k.seal(&Nonce(nonce), pt);

    assert_eq!(
        hex(&ct),
        "0eb45bb63a9a866c225e41283750cb690112e27a34ca7ede4542235f65ef581b"
    );
    assert_eq!(ct.len(), pt.len() + 16, "the MAC adds exactly 16 bytes");

    // And the ciphertext round-trips through open.
    assert_eq!(k.open(&Nonce(nonce), &ct).unwrap(), pt);
}

#[test]
fn a_single_bit_flip_in_the_ciphertext_is_refused_by_the_mac() {
    // libsodium's own answer to the same tampered buffer was REFUSED. XSalsa20 alone would
    // happily decrypt it; the Poly1305 tag is what stops that.
    let k = CombinedKey(arr32(K12));
    let mut nonce = [0u8; 24];
    for (i, b) in nonce.iter_mut().enumerate() {
        *b = (i + 0x40) as u8;
    }
    let mut ct = k.seal(&Nonce(nonce), b"tox ping request");

    for byte in [0usize, 1, 15, 16, 20, ct.len() - 1] {
        let mut bad = ct.clone();
        bad[byte] ^= 0x01;
        assert!(
            k.open(&Nonce(nonce), &bad).is_err(),
            "a flip in byte {byte} must be refused"
        );
    }

    // A tag flip and a body flip are different failures but both are authentication.
    ct[0] ^= 0x80;
    assert_eq!(
        k.open(&Nonce(nonce), &ct),
        Err(p2pwire_tox::ToxError::AuthenticationFailed)
    );
}

#[test]
fn a_ciphertext_shorter_than_the_mac_is_refused_as_truncated() {
    let k = CombinedKey(arr32(K12));
    let nonce = Nonce([0; 24]);
    for n in 0..16 {
        assert_eq!(
            k.open(&nonce, &vec![0u8; n]),
            Err(p2pwire_tox::ToxError::Truncated),
            "length {n}"
        );
    }
}

#[test]
fn an_empty_plaintext_seals_to_exactly_sixteen_bytes() {
    // The spec: "The encrypted payload is at least 16 bytes long ... A 16 byte payload would
    // thus be the empty message."
    let k = CombinedKey(arr32(K12));
    let ct = k.seal(&Nonce([7; 24]), b"");
    assert_eq!(ct.len(), 16, "an empty message is just the MAC");
    assert_eq!(k.open(&Nonce([7; 24]), &ct).unwrap(), b"".to_vec());
}

// ---------------------------------------------------------------------------
// The nonce divergence: spec says big-endian, libsodium is little-endian
// ---------------------------------------------------------------------------

#[test]
fn increment_is_big_endian_like_the_spec_and_c_toxcore() {
    // The spec: "A nonce is incremented by interpreting it as a Big Endian number and adding
    // 1." So a nonce of 0x00..00ff ff increments to 0x00..01 00 00 - the carry moves LEFT,
    // toward index 0.
    let mut n = Nonce([0; 24]);
    n.0[22] = 0xff;
    n.0[23] = 0xff;
    n.increment();
    // bytes 22 and 23 wrap to zero and the carry lands in byte 21, which moves the carry
    // TOWARD index 0 - the big-endian direction.
    assert_eq!(&n.0[21..24], &[0x01, 0x00, 0x00], "carry into byte 21");
    assert_eq!(n.0[20], 0x00, "and no further");

    let mut n = Nonce([0; 24]);
    n.0[23] = 0x01;
    n.increment();
    assert_eq!(n.0[23], 0x02, "no carry needed");

    let mut n = Nonce([0; 24]);
    n.0[23] = 0xff;
    n.increment();
    assert_eq!(n.0[23], 0x00);
    assert_eq!(n.0[22], 0x01, "carry into byte 22");
}

#[test]
fn increment_does_not_behave_like_libsodiums_sodium_increment() {
    // libsodium's own output for the same input was 010000000000000000000000000000000000
    // 00000000ffff: the carry stayed at byte 0, because sodium_increment is little-endian.
    // This crate must NOT produce that, and the assertion is on the exact libsodium bytes so
    // the difference is recorded rather than described.
    let libsodium_answer = unhex("01000000000000000000000000000000000000000000ffff");

    let mut n = Nonce([0; 24]);
    n.0[22] = 0xff;
    n.0[23] = 0xff;
    n.increment();
    assert_ne!(
        n.0.to_vec(),
        libsodium_answer,
        "sodium_increment is little-endian; the spec and c-toxcore are not"
    );

    // And c-toxcore's own answer (carry from byte 23 downward, 0x0000ffff + 1 = 0x00010000)
    // is what we do produce: the set byte is byte 21, four bytes from the end.
    assert_eq!(&n.0[20..24], &[0x00, 0x01, 0x00, 0x00]);
}

#[test]
fn increment_wraps_to_zero_at_the_maximum() {
    // The spec: "If the nonce has the maximum value, the value after the increment is 0."
    let mut n = Nonce([0xff; 24]);
    n.increment();
    assert_eq!(n, Nonce([0; 24]));
}

#[test]
fn increment_by_carries_a_multi_byte_addend_the_way_c_toxcore_does() {
    // c-toxcore's increment_nonce_number puts the addend in the last four bytes big-endian
    // and carries upward. 0x0000_0100 added to a nonce whose last bytes are ff fe:
    //   ff fe + 01 00 = 1_00 FE -> byte 23 = 0xfe, carry 1 into byte 22 -> 0xff + 1 = 0x00
    //   carry 1 into byte 21.
    let mut n = Nonce([0; 24]);
    n.0[22] = 0xff;
    n.0[23] = 0xfe;
    n.increment_by(0x100);
    assert_eq!(n.0[23], 0xfe, "low byte unchanged");
    assert_eq!(n.0[22], 0x00, "0xff + 0x01 wrapped");
    assert_eq!(n.0[21], 0x01, "carry reached byte 21");
}

// ---------------------------------------------------------------------------
// Packed node format
// ---------------------------------------------------------------------------

fn node(transport: Transport, v6: bool, port: u16) -> NodeInfo {
    NodeInfo {
        transport,
        address: if v6 {
            HostAddress::V6([0xab; 16])
        } else {
            HostAddress::V4([192, 0, 2, 7])
        },
        port,
        public_key: [0x11; 32],
    }
}

#[test]
fn the_ip_type_values_are_the_four_the_spec_tabulates() {
    // The spec's table: 0x02 UDP v4, 0x0a UDP v6, 0x82 TCP v4, 0x8a TCP v6.
    assert_eq!(Transport::Udp.ip_type(false), 0x02);
    assert_eq!(Transport::Udp.ip_type(true), 0x0a);
    assert_eq!(Transport::Tcp.ip_type(false), 0x82);
    assert_eq!(Transport::Tcp.ip_type(true), 0x8a);
    // 130 and 138 in decimal, which the spec also spells out.
    assert_eq!(Transport::Tcp.ip_type(false), 130);
    assert_eq!(Transport::Tcp.ip_type(true), 138);
}

#[test]
fn an_ipv4_node_is_39_bytes_and_an_ipv6_node_is_51() {
    // The spec: "An IPv4 node is 39 bytes, an IPv6 node is 51 bytes."
    let v4 = node(Transport::Udp, false, 33445);
    let v6 = node(Transport::Udp, true, 33445);
    assert_eq!(v4.encode().len(), 39);
    assert_eq!(v6.encode().len(), 51);
    assert_eq!(v4.packed_len(), 39);
    assert_eq!(v6.packed_len(), 51);
}

#[test]
fn a_packed_node_round_trips_with_its_port_big_endian() {
    let n = node(Transport::Tcp, false, 33445);
    let bytes = n.encode();
    assert_eq!(bytes[0], 0x82, "TCP + IPv4");
    assert_eq!(&bytes[1..5], &[192, 0, 2, 7]);
    assert_eq!(&bytes[5..7], &33445u16.to_be_bytes(), "port is big-endian");
    let (back, used) = NodeInfo::parse(&bytes).unwrap();
    assert_eq!(used, 39);
    assert_eq!(back, n);
}

#[test]
fn the_transport_bit_is_not_part_of_the_address_family() {
    // 0x8a is TCP+IPv6: the family is 10, not 138. A reader that masks after comparing
    // instead of before sees family 138 and rejects every TCP node.
    let bytes = [0x8au8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1, 0x01, 0x02]
        .iter()
        .copied()
        .chain([0u8; 32])
        .collect::<Vec<u8>>();
    let (n, used) = NodeInfo::parse(&bytes).unwrap();
    assert_eq!(used, 51);
    assert_eq!(n.transport, Transport::Tcp);
    assert_eq!(n.address.family(), 10, "the family is 10 even though ip_type is 138");
    assert_eq!(n.port, 0x0102);
}

#[test]
fn an_unknown_address_family_is_refused() {
    let bytes = [0x05u8].iter().copied().chain([0u8; 60]).collect::<Vec<u8>>();
    assert_eq!(
        NodeInfo::parse(&bytes),
        Err(p2pwire_tox::ToxError::BadAddressFamily(5))
    );
}

#[test]
fn several_packed_nodes_concatenate_as_the_spec_says() {
    // "To store more than one node, simply append another one to the previous one."
    let a = node(Transport::Udp, false, 1);
    let b = node(Transport::Tcp, true, 2);
    let mut buf = a.encode();
    buf.extend_from_slice(&b.encode());
    let back = NodeInfo::parse_all(&buf).unwrap();
    assert_eq!(back, vec![a, b]);
}

// ---------------------------------------------------------------------------
// Nodes Response
// ---------------------------------------------------------------------------

#[test]
fn a_nodes_response_carries_its_count_then_the_nodes() {
    let r = NodesResponse {
        count: 2,
        nodes: vec![node(Transport::Udp, false, 1), node(Transport::Udp, true, 2)],
    };
    let bytes = r.encode();
    assert_eq!(bytes[0], 2, "count first");
    assert_eq!(&bytes[1..40], node(Transport::Udp, false, 1).encode().as_slice());
    let back = NodesResponse::parse(&bytes).unwrap();
    assert_eq!(back, r);

    // The spec's maximum: 4 IPv6 nodes is 1 + 51*4 = 205 bytes.
    let max = NodesResponse {
        count: 4,
        nodes: vec![node(Transport::Udp, true, 9); 4],
    };
    let mb = max.encode();
    assert_eq!(mb.len(), 1 + 51 * 4);
    assert_eq!(NodesResponse::parse(&mb).unwrap(), max);
}

#[test]
fn a_nodes_response_whose_count_disagrees_with_its_bytes_is_refused() {
    // Both directions of the lie. A reader that trusts the count drops real nodes; one that
    // trusts the bytes reads past the end.
    let one = node(Transport::Udp, false, 1);

    let mut says_two_has_one = vec![2u8];
    says_two_has_one.extend_from_slice(&one.encode());
    assert_eq!(
        NodesResponse::parse(&says_two_has_one),
        Err(p2pwire_tox::ToxError::NodeCountMismatch {
            declared: 2,
            found: 1
        })
    );

    let mut says_zero_has_one = vec![0u8];
    says_zero_has_one.extend_from_slice(&one.encode());
    assert_eq!(
        NodesResponse::parse(&says_zero_has_one),
        Err(p2pwire_tox::ToxError::NodeCountMismatch {
            declared: 0,
            found: 1
        })
    );
}

#[test]
fn a_nodes_response_declaring_more_than_four_is_refused() {
    let mut bytes = vec![5u8];
    bytes.extend_from_slice(&node(Transport::Udp, false, 1).encode());
    assert_eq!(
        NodesResponse::parse(&bytes),
        Err(p2pwire_tox::ToxError::TooManyNodes(5))
    );
}

// ---------------------------------------------------------------------------
// DHT packets and RPC
// ---------------------------------------------------------------------------

#[test]
fn a_dht_packet_is_key_nonce_ciphertext_and_the_mac_is_the_floor() {
    let dp = DhtPacket {
        sender_key: [0x22; 32],
        nonce: [0x33; 24],
        ciphertext: vec![0x44; 27 + 16],
    };
    let bytes = dp.encode();
    assert_eq!(DhtPacket::HEADER, 56, "32 + 24");
    assert_eq!(&bytes[0..32], &[0x22; 32]);
    assert_eq!(&bytes[32..56], &[0x33; 24]);
    assert_eq!(bytes.len(), 56 + 43);
    assert_eq!(DhtPacket::parse(&bytes).unwrap(), dp);

    // Fewer than the header plus a MAC is not a DHT packet at all.
    for n in [0, 55, 56, 56 + 15] {
        assert_eq!(
            DhtPacket::parse(&vec![0u8; n]),
            Err(p2pwire_tox::ToxError::Truncated),
            "length {n}"
        );
    }
}

#[test]
fn the_rpc_request_id_goes_last_not_first() {
    // The spec's table lists the payload, then the 8-byte request id. Reading the id first
    // shifts every payload by eight bytes, which is invisible until a service parses one.
    let r = Rpc {
        payload: vec![0xaa, 0xbb],
        request_id: 0x0102_0304_0506_0708,
    };
    let bytes = r.encode();
    assert_eq!(&bytes[..2], &[0xaa, 0xbb], "payload first");
    assert_eq!(
        &bytes[2..],
        &[1, 2, 3, 4, 5, 6, 7, 8],
        "request id last, big-endian"
    );
    assert_eq!(Rpc::parse(&bytes).unwrap(), r);
}

#[test]
fn an_rpc_payload_may_be_empty_and_a_short_one_is_refused() {
    let r = Rpc {
        payload: vec![],
        request_id: 7,
    };
    assert_eq!(r.encode().len(), 8);
    assert_eq!(Rpc::parse(&r.encode()).unwrap(), r);

    for n in 0..8 {
        assert_eq!(
            Rpc::parse(&vec![0u8; n]),
            Err(p2pwire_tox::ToxError::Truncated),
            "length {n}"
        );
    }
}

#[test]
fn the_ping_flag_exists_so_a_request_cannot_be_reflected_as_a_response() {
    // The spec: "The one byte boolean inside the encrypted payload is added to prevent peers
    // from creating a valid Ping Response from a Ping Request without decrypting the packet."
    assert_eq!(PingFlag::Request.byte(), 0x00);
    assert_eq!(PingFlag::Response.byte(), 0x01);
    assert_ne!(PingFlag::Request.byte(), PingFlag::Response.byte());
    assert_eq!(PingFlag::parse(0x00).unwrap(), PingFlag::Request);
    assert_eq!(PingFlag::parse(0x01).unwrap(), PingFlag::Response);
    assert_eq!(
        PingFlag::parse(0x02),
        Err(p2pwire_tox::ToxError::BadPingFlag(2))
    );
}

// ---------------------------------------------------------------------------
// Packets, bootstrap info, LAN discovery
// ---------------------------------------------------------------------------

#[test]
fn the_packet_kind_table_is_the_specs_own() {
    // Every value from the spec's exhaustive list, and nothing invented. A packet kind that
    // is wrong here is a packet that never reaches its handler.
    let expected: &[(u8, &str)] = &[
        (0x00, "Ping Request"),
        (0x01, "Ping Response"),
        (0x02, "Nodes Request"),
        (0x04, "Nodes Response"),
        (0x18, "Cookie Request"),
        (0x19, "Cookie Response"),
        (0x1a, "Crypto Handshake"),
        (0x1b, "Crypto Data"),
        (0x20, "DHT Request"),
        (0x21, "LAN Discovery"),
        (0x80, "Onion Request 0"),
        (0x81, "Onion Request 1"),
        (0x82, "Onion Request 2"),
        (0x83, "Announce Request"),
        (0x84, "Announce Response"),
        (0x85, "Onion Data Request"),
        (0x86, "Onion Data Response"),
        (0x8c, "Onion Response 3"),
        (0x8d, "Onion Response 2"),
        (0x8e, "Onion Response 1"),
        (0xf0, "Bootstrap Info"),
    ];
    assert_eq!(kind::ALL.len(), 21);
    for (i, (byte, name)) in expected.iter().enumerate() {
        assert_eq!(kind::ALL[i].0, *byte, "{name} byte");
        assert_eq!(kind::ALL[i].1, *name, "byte {byte:#04x} name");
    }
}

#[test]
fn a_packet_is_a_kind_byte_and_a_payload_with_no_length() {
    let p = Packet::new(kind::NODES_REQUEST, vec![0x77; 32]);
    let bytes = p.encode();
    assert_eq!(bytes[0], 0x02);
    assert_eq!(bytes.len(), 33);
    assert_eq!(Packet::parse(&bytes).unwrap(), p);
    // An empty payload is legal; a completely empty buffer is not.
    assert!(Packet::parse(&[0x00]).is_ok());
    assert_eq!(Packet::parse(&[]), Err(p2pwire_tox::ToxError::Truncated));
}

#[test]
fn a_bootstrap_request_is_exactly_seventy_eight_bytes() {
    // The spec: "a packet of length 78 bytes where the first byte is 0xf0. The other bytes
    // are ignored."
    let ok = Packet::new(kind::BOOTSTRAP_INFO, vec![0xcd; BOOTSTRAP_REQUEST_LEN - 1]);
    assert_eq!(ok.encode().len(), 78);
    assert!(ok.is_bootstrap_request());

    let short = Packet::new(kind::BOOTSTRAP_INFO, vec![0xcd; 76]);
    assert!(!short.is_bootstrap_request(), "77 bytes is not 78");

    let long = Packet::new(kind::BOOTSTRAP_INFO, vec![0xcd; BOOTSTRAP_REQUEST_LEN]);
    assert!(!long.is_bootstrap_request(), "79 bytes is not 78");
}

#[test]
fn the_lan_discovery_type_byte_is_thirty_three_which_equals_0x21_in_decimal() {
    // The spec calls the type `uint8_t (33)` and the packet kind for LAN discovery is 0x21.
    // Those are the same number written two ways, which is exactly the coincidence that
    // produces a bug when someone "corrects" one of them to 0x33.
    assert_eq!(LanDiscovery::TYPE_BYTE, 33);
    assert_eq!(LanDiscovery::TYPE_BYTE, kind::LAN_DISCOVERY);
    assert_ne!(LanDiscovery::TYPE_BYTE, 0x33);

    let d = LanDiscovery {
        public_key: [0x99; 32],
    };
    let bytes = d.encode();
    assert_eq!(bytes.len(), 33);
    assert_eq!(bytes[0], 33);
    assert_eq!(LanDiscovery::parse(&bytes).unwrap(), d);
}

#[test]
fn the_lan_discovery_type_byte_is_hex_21_which_is_decimal_33() {
    // The trap in full: the spec calls the wire byte `uint8_t (33)` and the packet-kind
    // table lists LAN discovery as `0x21`. 0x21 IS 33, so those are the same byte written
    // in two bases - not two different constants. A "fix" that changed one to 0x33 would
    // break every LAN discovery packet, so the equality is asserted, not assumed.
    assert_eq!(0x21, 33);
    assert_eq!(LanDiscovery::TYPE_BYTE, 0x21);
    assert_eq!(kind::LAN_DISCOVERY, 0x21);
}

#[test]
fn a_lan_discovery_packet_with_a_different_type_byte_is_refused() {
    // 0x33 is the mistake this test exists to catch: it is what someone writes if they read
    // "33" as hex.
    for wrong in [0x00u8, 0x20, 0x22, 0x33] {
        let mut bytes = vec![wrong];
        bytes.extend_from_slice(&[0x99; 32]);
        assert_eq!(
            LanDiscovery::parse(&bytes),
            Err(p2pwire_tox::ToxError::BadLanDiscoveryType(wrong)),
            "byte {wrong:#04x}"
        );
    }
}
