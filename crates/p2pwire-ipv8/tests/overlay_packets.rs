//! IPv8's overlay packet framing, as used by Tribler.
//!
//! Tribler has no transport protocol of its own: its content-discovery, tunnels and DHT all run
//! over IPv8, which multiplexes many *communities* onto one UDP port by prefixing every packet with
//! a community identity.
//!
//! # The packet
//!
//! ```text
//!  0        1        2                       22  23         ...
//!  +--------+--------+-----------------------+---+-----------+----------+-----------+
//!  | 0x00   | version|    community_id       | id| auth      | dist     | payload   | sig
//!  +--------+--------+-----------------------+---+-----------+----------+-----------+
//!   1 byte   1 byte         20 bytes          1   varlenH     Q (u64)     ...
//! ```
//!
//! `_prefix = b"\x00" + self.version + self.community_id` is 22 bytes, the message id is byte 22,
//! and the dispatcher hands the rest to a handler at **offset 23** - which
//! `_ez_unpack_auth`'s `unpack_serializable(..., offset=23)` states outright.
//!
//! # The traps
//!
//! * **Everything is big-endian.** `serialization.py` builds its packers from `struct` format
//!   strings that all begin with `>`: `"H": DefaultStruct(">H")`, `"Q": DefaultStruct(">Q")`,
//!   `"varlenH": VarLen(">H")`. Little-endian would misread the Lamport stamp and every length.
//! * **The community prefix is checked, not parsed.** `if self._prefix != data[:22]` - a packet for
//!   another community is not a malformed packet, it is somebody else's.
//! * **The signature is the tail**, and its length depends on the key, so it cannot be found by
//!   scanning: `_verify_signature` does `remainder = data[2 + len(auth.public_key_bin):-signature_length]`
//!   with the length taken from the key.
//! * **The auth block's length is inside it** (`varlenH`: a big-endian `uint16` then the key), so
//!   the dist and payload start at a position that is not fixed.
//!
//! # Not implemented
//!
//! The crypto (Ed25519 signing, the `libsodium`-backed curve25519 keys, the tunnel layers), the
//! individual communities' payloads, and the serialization format registry beyond the four shapes
//! this crate needs.
//!
//! Sources: `ipv8/community.py`, `ipv8/lazy_community.py`, `ipv8/messaging/serialization.py`,
//! `ipv8/messaging/payload_headers.py` and `ipv8/keyvault/` in
//! <https://github.com/Tribler/py-ipv8>.

use p2pwire_ipv8::{
    parse_packet, serialise_packet, split_signature, Ipv8Error, PacketPrefix, COMMUNITY_ID_LEN,
    MSG_ID_OFFSET, PREFIX_LEN,
};

const TUNNEL_COMMUNITY: [u8; 20] = [
    0x81, 0xde, 0xd0, 0x73, 0x32, 0xbd, 0xc7, 0x75, 0xaa, 0x5a, 0x46, 0xf9, 0x6d, 0xe9, 0xf8, 0xf3,
    0x90, 0xbb, 0xc9, 0xf3,
];

#[test]
fn the_prefix_is_a_zero_a_version_and_a_twenty_byte_community_id() {
    // `_prefix = b"\x00" + self.version + self.community_id` with `version = b"\x02"` and a
    // community_id unhexlified from 40 hex characters.
    let p = PacketPrefix::new(2, TUNNEL_COMMUNITY);
    let bytes = p.to_bytes();
    assert_eq!(bytes.len(), PREFIX_LEN);
    assert_eq!(PREFIX_LEN, 22);
    assert_eq!(bytes[0], 0x00, "the leading zero");
    assert_eq!(bytes[1], 0x02, "the version");
    assert_eq!(&bytes[2..], &TUNNEL_COMMUNITY);
    assert_eq!(COMMUNITY_ID_LEN, 20);

    // Parsing gives it back.
    let back = PacketPrefix::from_bytes(&bytes).unwrap();
    assert_eq!(back.version, 2);
    assert_eq!(back.community_id, TUNNEL_COMMUNITY);
}

#[test]
fn the_message_id_is_byte_22_and_the_body_starts_at_23() {
    // community.py: `msg_id = data[22]`, and the handlers unpack at `offset=23`.
    assert_eq!(MSG_ID_OFFSET, 22);
    let packet = serialise_packet(
        &PacketPrefix::new(2, TUNNEL_COMMUNITY),
        246, // IntroductionRequestPayload.msg_id
        b"\xde\xad\xbe\xef",
        None,
    )
    .unwrap();
    assert_eq!(packet[22], 246);
    assert_eq!(&packet[23..], b"\xde\xad\xbe\xef");

    let parsed = parse_packet(&packet).unwrap();
    assert_eq!(parsed.msg_id, 246);
    assert_eq!(parsed.body, b"\xde\xad\xbe\xef");
}

#[test]
fn the_community_prefix_is_checked_not_parsed() {
    // `if self._prefix != data[:22]` - a packet from another community is refused as foreign, not
    // treated as a malformed packet from this one. That distinction matters for a dispatcher: the
    // first is noise, the second is a peer bug.
    let packet = serialise_packet(
        &PacketPrefix::new(2, TUNNEL_COMMUNITY),
        246,
        b"body",
        None,
    )
    .unwrap();

    let mut other = [TUNNEL_COMMUNITY[0] ^ 0xFF, TUNNEL_COMMUNITY[1], 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];

    let parsed = parse_packet(&packet).unwrap();
    assert!(parsed.matches(&PacketPrefix::new(2, TUNNEL_COMMUNITY)));
    assert!(!parsed.matches(&PacketPrefix::new(2, other)));
    // The version is part of the prefix, so a version bump makes it foreign too.
    assert!(!parsed.matches(&PacketPrefix::new(3, TUNNEL_COMMUNITY)));

    // And the leading zero is load-bearing: a prefix without it is 21 bytes and shifts everything.
    other = TUNNEL_COMMUNITY;
    let mut short = PacketPrefix::new(2, other);
    short.leading_zero = 0x01;
    assert!(!parsed.matches(&short));
}

#[test]
fn integers_in_the_body_are_big_endian() {
    // serialization.py's packers are all `>`: `"Q": DefaultStruct(">Q")`, `"H":
    // DefaultStruct(">H")`, `"varlenH": VarLen(">H")`. The distribution payload's Lamport stamp is
    // a `Q`, so getting this wrong misreads every timestamp on the wire.
    let stamp = p2pwire_ipv8::put_u64(0x0102030405060708);
    assert_eq!(stamp, [1, 2, 3, 4, 5, 6, 7, 8]);
    assert_eq!(p2pwire_ipv8::get_u64(&stamp).unwrap(), 0x0102030405060708);

    // A varlenH: a big-endian uint16 length then the bytes.
    let varlen = p2pwire_ipv8::put_varlen_h(b"keybytes").unwrap();
    assert_eq!(&varlen[..2], &[0x00, 0x08]);
    assert_eq!(&varlen[2..], b"keybytes");
    let (key, used) = p2pwire_ipv8::get_varlen_h(&varlen).unwrap();
    assert_eq!(key, b"keybytes");
    assert_eq!(used, 10);
}

#[test]
fn a_varlen_h_that_overruns_its_buffer_is_refused() {
    // A uint16 length of 8 with 3 bytes behind it. Reading it anyway would hand back whatever
    // followed in the datagram - the classic length-prefix overread, and here it would also make
    // the auth block's end (and so the Lamport stamp and payload) land in the wrong place.
    assert_eq!(
        p2pwire_ipv8::get_varlen_h(&[0x00, 0x08, b'a', b'b', b'c']),
        Err(Ipv8Error::LengthOverrun)
    );
    // Too short even for the length prefix.
    assert_eq!(p2pwire_ipv8::get_varlen_h(&[0x00]), Err(Ipv8Error::Truncated));
    assert_eq!(p2pwire_ipv8::get_varlen_h(&[]), Err(Ipv8Error::Truncated));
}

#[test]
fn a_varlen_h_longer_than_a_uint16_is_refused_rather_than_wrapped() {
    // put_varlen_h takes a uint16 length, so 65,536 bytes would declare 0 and the reader would
    // take the next 65,536 bytes as the following fields.
    assert!(p2pwire_ipv8::put_varlen_h(&vec![0u8; u16::MAX as usize]).is_ok());
    assert_eq!(
        p2pwire_ipv8::put_varlen_h(&vec![0u8; u16::MAX as usize + 1]),
        Err(Ipv8Error::StringTooLong)
    );
}

#[test]
fn the_auth_block_ends_where_its_length_says_so_the_body_follows() {
    // The auth payload is `varlenH`, so the distribution stamp and the message payload start at a
    // position that depends on the key's length - not at a fixed offset. A crate that assumed
    // "232-byte public key" would break on any other key type.
    let public_key = [0xABu8; 74];
    let body = p2pwire_ipv8::pack_auth_and_dist(&public_key, 1234, b"payload").unwrap();

    assert_eq!(&body[..2], &[0x00, 74], "the key's length");
    assert_eq!(&body[2..2 + 74], &public_key[..]);
    // The Lamport stamp follows, big-endian.
    assert_eq!(&body[76..84], &[0, 0, 0, 0, 0, 0, 0x04, 0xD2]);
    assert_eq!(&body[84..], b"payload");

    let split = p2pwire_ipv8::unpack_auth_and_dist(&body).unwrap();
    assert_eq!(split.public_key, &public_key[..]);
    assert_eq!(split.global_time, 1234);
    assert_eq!(split.payload, b"payload");
    assert_eq!(split.used, body.len());
}

#[test]
fn the_signature_is_the_tail_and_is_found_by_its_length_not_by_scanning() {
    // `_verify_signature`: `remainder = data[2 + len(auth.public_key_bin):-signature_length]`. The
    // length comes from the key, so a parser has to be told it.
    let packet = serialise_packet(
        &PacketPrefix::new(2, TUNNEL_COMMUNITY),
        1,
        b"\x00\x01body",
        Some(&[0xEEu8; 64][..]),
    )
    .unwrap();

    // parse_packet cannot split them: without the key's length there is no way to know where the
    // body ends, so it returns everything after the message id and no signature.
    let parsed = parse_packet(&packet).unwrap();
    assert_eq!(parsed.body.len(), 6 + 64);
    assert_eq!(parsed.signature, None);

    // With the length supplied, the split is exact - the signature is the last 64 bytes, whatever
    // the body happens to contain. Note body[0..2] is 0x0001, which a scanning parser could
    // mistake for a signature start.
    let (body, sig) = p2pwire_ipv8::split_signature(parsed.body, 64).unwrap();
    assert_eq!(body, b"\x00\x01body");
    assert_eq!(sig, &[0xEEu8; 64][..]);

    // A packet whose signature is missing is not a packet with an empty signature: splitting a
    // 6-byte body as though it carried 64 would have to invent 58 bytes.
    let unsigned = serialise_packet(&PacketPrefix::new(2, TUNNEL_COMMUNITY), 1, b"body", None).unwrap();
    let parsed = parse_packet(&unsigned).unwrap();
    assert_eq!(split_signature(parsed.body, 64), Err(Ipv8Error::Truncated));
}

#[test]
fn a_packet_shorter_than_its_prefix_is_refused() {
    assert_eq!(parse_packet(&[]), Err(Ipv8Error::Truncated));
    assert_eq!(parse_packet(&[0u8; 21]), Err(Ipv8Error::Truncated));
    // Exactly the prefix and the message id, no body, is legal.
    let mut bare = PacketPrefix::new(2, TUNNEL_COMMUNITY).to_bytes().to_vec();
    bare.push(7);
    let p = parse_packet(&bare).unwrap();
    assert_eq!(p.msg_id, 7);
    assert!(p.body.is_empty());
    // A prefix alone has no message id.
    assert_eq!(
        parse_packet(&PacketPrefix::new(2, TUNNEL_COMMUNITY).to_bytes()),
        Err(Ipv8Error::Truncated)
    );
}

#[test]
fn a_prefix_without_its_leading_zero_is_refused_at_construction() {
    // The zero is the first byte of every IPv8 packet; a "prefix" that does not carry it is not a
    // prefix, and accepting one would shift the community id by a byte.
    let mut p = PacketPrefix::new(2, TUNNEL_COMMUNITY);
    p.leading_zero = 0x42;
    assert_eq!(p.to_bytes_checked(), Err(Ipv8Error::MissingLeadingZero));
}
