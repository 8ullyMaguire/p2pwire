//! I2NP: the I2P Network Protocol, its three message-header formats and the message types.
//!
//! I2P is a garlic-routed anonymising network, and its file-sharing traffic - I2PSnark torrents,
//! the network database's RouterInfo and LeaseSet stores - all travels as I2NP messages. The
//! header is where the protocol's most transferable detail lives: **three different formats for
//! the same header**, and a checksum that the standard format carries and the short ones do not.
//!
//! # The three formats
//!
//! * **Standard, 16 bytes**: type (1) + message id (4) + expiration (8) + size (2) + checksum (1).
//!   Used over TCP and inside Data, TunnelData, TunnelGateway and GarlicClove.
//! * **Short SSU, 5 bytes**: type (1) + expiration **in seconds** (4). Obsolete; the message id,
//!   size and checksum come from the SSU data packet.
//! * **Short NTCP2/SSU2/ECIES, 9 bytes**: type (1) + message id (4) + expiration **in seconds** (4).
//!   Size and checksum come from the encapsulation.
//!
//! The trap is the two expiration units: 8 bytes of **milliseconds** in the standard header
//! against 4 bytes of **seconds** in both short ones. A parser that treats them alike is off by a
//! factor of 1000 in one direction or gets a 2106 wraparound in the other.
//!
//! # Endianness
//!
//! "1 to 8 bytes in network byte order (big endian) representing an unsigned integer." Every
//! multi-byte field in the header is therefore big-endian, which is the opposite of what the eD2K,
//! Gnutella-ish and Syncthing crates in this workspace do - so it is asserted rather than assumed.
//!
//! # Source
//!
//! <https://i2p.net/spec/i2np> and
//! <https://i2p.net/en/docs/specs/common-structures/>.

use p2pwire_i2p::{
    checksum, parse_header, write_header, HeaderFormat, I2npError, MessageType, I2NP_HEADER_LEN,
};

// ---------------------------------------------------------------------------
// the standard header
// ---------------------------------------------------------------------------

#[test]
fn the_standard_header_is_sixteen_bytes_and_big_endian() {
    // The spec's own byte diagram: type(1) msg_id(4) expiration(8) size(2) checksum(1).
    // Big-endian everywhere, per common-structures: "network byte order (big endian)".
    let mut hdr = [0u8; I2NP_HEADER_LEN];
    hdr[0] = 1; // DatabaseStore
    hdr[1..5].copy_from_slice(&0xDEADBEEFu32.to_be_bytes());
    hdr[5..13].copy_from_slice(&1_700_000_000_000u64.to_be_bytes()); // ms
    hdr[13..15].copy_from_slice(&300u16.to_be_bytes());
    hdr[15] = 0x42;

    let h = parse_header(&hdr, HeaderFormat::Standard).unwrap();
    assert_eq!(h.msg_type, MessageType::DatabaseStore);
    assert_eq!(h.message_id, 0xDEADBEEF);
    assert_eq!(h.expiration, 1_700_000_000_000);
    assert!(!h.expiration_is_seconds, "the standard header is milliseconds");
    assert_eq!(h.size, Some(300));
    assert_eq!(h.checksum, Some(0x42));
}

#[test]
fn the_short_header_expiration_is_seconds_not_milliseconds() {
    // "The short formats use a 4 byte expiration in seconds instead of an 8 byte expiration in
    // milliseconds." The same instant is a 13-digit number of milliseconds and a 10-digit number
    // of seconds; a parser that stored both as-is would put the short ones in 1970.
    let mut hdr = [0u8; 9];
    hdr[0] = 20; // Data
    hdr[1..5].copy_from_slice(&7u32.to_be_bytes());
    hdr[5..9].copy_from_slice(&1_700_000_000u32.to_be_bytes());

    let h = parse_header(&hdr, HeaderFormat::ShortNtcp2).unwrap();
    assert_eq!(h.msg_type, MessageType::Data);
    assert!(h.expiration_is_seconds);
    assert_eq!(h.expiration, 1_700_000_000, "seconds, unmultiplied");
    assert_eq!(h.size, None, "the short format carries no size");
    assert_eq!(h.checksum, None, "and no checksum");
}

#[test]
fn the_obsolete_ssu_short_header_has_no_message_id() {
    // 5 bytes: type + 4-byte seconds expiration, and nothing else. This is the format whose
    // message id comes from the SSU packet, so a parser that read one here would consume
    // four bytes of expiration as an id and shift everything after it.
    let mut hdr = [0u8; 5];
    hdr[0] = 10; // DeliveryStatus
    hdr[1..5].copy_from_slice(&1_700_000_000u32.to_be_bytes());

    let h = parse_header(&hdr, HeaderFormat::ShortSsu).unwrap();
    assert_eq!(h.msg_type, MessageType::DeliveryStatus);
    assert_eq!(h.expiration, 1_700_000_000);
    assert!(h.expiration_is_seconds);
    assert_eq!(h.size, None);
    assert_eq!(h.checksum, None);
}

#[test]
fn each_format_refuses_a_buffer_that_is_too_short_for_it() {
    // Accepting a truncated header would mean reading the payload as header fields.
    for (fmt, len) in [
        (HeaderFormat::Standard, 16usize),
        (HeaderFormat::ShortNtcp2, 9),
        (HeaderFormat::ShortSsu, 5),
    ] {
        let short = vec![0u8; len - 1];
        assert_eq!(
            parse_header(&short, fmt),
            Err(I2npError::HeaderTooShort),
            "{fmt:?} needs {len} bytes"
        );
        // One byte less than the OTHER formats' needs is fine for this one; the check is
        // per-format, not a global minimum.
        let exact = vec![0u8; len];
        assert!(parse_header(&exact, fmt).is_ok(), "{fmt:?} at exactly {len} bytes");
    }
}

#[test]
fn a_standard_header_round_trips_through_write() {
    let h = p2pwire_i2p::Header {
        msg_type: MessageType::TunnelGateway,
        message_id: 0x01020304,
        has_message_id: true,
        expiration: 1_700_000_000_000,
        expiration_is_seconds: false,
        size: Some(1024),
        checksum: Some(0xAB),
    };
    let bytes = write_header(&h).unwrap();
    assert_eq!(bytes.len(), 16);
    assert_eq!(&bytes[1..5], &[1, 2, 3, 4], "message id, big-endian");
    let back = parse_header(&bytes, HeaderFormat::Standard).unwrap();
    assert_eq!(back, h);
}

#[test]
fn a_short_header_round_trips_in_nine_bytes() {
    let h = p2pwire_i2p::Header {
        msg_type: MessageType::Garlic,
        message_id: 99,
        has_message_id: true,
        expiration: 1_700_000_000,
        expiration_is_seconds: true,
        size: None,
        checksum: None,
    };
    let bytes = write_header(&h).unwrap();
    assert_eq!(bytes.len(), 9, "short format: type + id + seconds");
    assert_eq!(parse_header(&bytes, HeaderFormat::ShortNtcp2).unwrap(), h);

    // Writing a short header for an SSU packet is the same bytes minus the id.
    let ssu = write_header(&p2pwire_i2p::Header {
        expiration_is_seconds: true,
        ..h.with_type(MessageType::Garlic)
    })
    .unwrap();
    assert_eq!(ssu.len(), 9);
}

#[test]
fn a_header_claiming_milliseconds_cannot_be_written_in_a_short_format() {
    // The units are a property of the FORMAT, not of the value, so a Header carrying milliseconds
    // cannot be serialised short: doing so would divide the time by 1000 silently.
    let h = p2pwire_i2p::Header {
        msg_type: MessageType::Data,
        message_id: 1,
        has_message_id: true,
        expiration: 1_700_000_000_000,
        expiration_is_seconds: false,
        size: Some(0),
        checksum: Some(0),
    };
    assert_eq!(write_header_short(&h), Err(I2npError::ExpirationUnitMismatch));
}

fn write_header_short(h: &p2pwire_i2p::Header) -> Result<Vec<u8>, I2npError> {
    p2pwire_i2p::write_header_as(h, HeaderFormat::ShortNtcp2)
}

// ---------------------------------------------------------------------------
// the checksum
// ---------------------------------------------------------------------------

#[test]
fn the_checksum_is_the_first_byte_of_the_payloads_sha256() {
    // "chks :: checksum of the payload, SHA256 hash truncated to the first byte".
    // Pinned against the known SHA-256 of the empty string and of "abc", so this is a real
    // assertion about SHA-256 rather than a self-consistency check.
    assert_eq!(checksum(b""), 0xe3, "sha256(\"\") starts e3b0c442");
    assert_eq!(checksum(b"abc"), 0xba, "sha256(\"abc\") starts ba7816bf");
}

#[test]
fn a_datastore_whose_checksum_mismatches_is_refused_when_asked() {
    // The checksum exists to catch a corrupted payload. It is only useful if something checks it,
    // and the spec notes verification is disabled in places for compatibility - so this crate
    // makes it a separate, explicit call rather than silently skipping it.
    let payload = b"router info bytes";
    let ok = checksum(payload);
    assert!(p2pwire_i2p::verify_checksum(payload, ok));
    assert!(!p2pwire_i2p::verify_checksum(payload, ok.wrapping_add(1)));
    assert_eq!(
        p2pwire_i2p::require_checksum(payload, ok.wrapping_add(1)),
        Err(I2npError::ChecksumMismatch)
    );
}

// ---------------------------------------------------------------------------
// message types
// ---------------------------------------------------------------------------

#[test]
fn the_message_type_numbers_are_the_specs_table() {
    // The spec's table, verbatim. Two of these are easy to get wrong from memory: DeliveryStatus
    // is 10, not 4 or 5, and Data is 20, wedged between TunnelGateway and the tunnel-build range.
    for (n, t) in [
        (0u8, MessageType::Reserved),
        (1, MessageType::DatabaseStore),
        (2, MessageType::DatabaseLookup),
        (3, MessageType::DatabaseSearchReply),
        (10, MessageType::DeliveryStatus),
        (11, MessageType::Garlic),
        (18, MessageType::TunnelData),
        (19, MessageType::TunnelGateway),
        (20, MessageType::Data),
        (21, MessageType::TunnelBuild),
        (22, MessageType::TunnelBuildReply),
        (23, MessageType::VariableTunnelBuild),
        (24, MessageType::VariableTunnelBuildReply),
        (25, MessageType::ShortTunnelBuild),
        (26, MessageType::OutboundTunnelBuildReply),
        (255, MessageType::FutureExpansion),
    ] {
        assert_eq!(MessageType::from_u8(n), t, "type {n}");
        assert_eq!(t.to_u8(), n, "{t:?} back to {n}");
    }
}

#[test]
fn the_experimental_range_is_a_range_not_a_list() {
    // "Reserved for experimental messages | 224-254". No named message lives there, and a crate
    // that invented names for those numbers would refuse a legal experimental message.
    for n in 224u8..=254 {
        assert_eq!(MessageType::from_u8(n), MessageType::Experimental, "{n}");
    }
    // The boundaries: 223 is not experimental, and 255 is future expansion, not experimental.
    assert_ne!(MessageType::from_u8(223), MessageType::Experimental);
    assert_ne!(MessageType::from_u8(255), MessageType::Experimental);
}

// ---------------------------------------------------------------------------
// TunnelData, the message that carries the traffic
// ---------------------------------------------------------------------------

#[test]
fn tunnel_data_is_a_four_byte_tunnel_id_and_exactly_1024_bytes() {
    // "data :: 1024 bytes, payload data.. fixed to 1024 bytes". Fixed is the load-bearing word: a
    // variable-length tunnel data message cannot be padded to a constant size, which is the whole
    // point of the fixed length.
    let body = vec![0x5Au8; 1024];
    let msg = p2pwire_i2p::TunnelData::parse(&body, 1234).unwrap();
    assert_eq!(msg.tunnel_id, 0x000004D2);
    assert_eq!(msg.data.len(), 1024);

    // 1023 or 1025 is not a TunnelData.
    assert!(p2pwire_i2p::TunnelData::parse(&body[..1023], 1234).is_err());
    let mut long = body.clone();
    long.push(0);
    assert!(p2pwire_i2p::TunnelData::parse(&long, 1234).is_err());
}

#[test]
fn a_tunnel_gateway_carries_a_16_bit_length_and_a_full_standard_header_inside() {
    // "The payload is an I2NP message with a standard 16-byte header." So the inner message's
    // header comes back out of TunnelGateway::parse, 16 bytes and all.
    let mut inner = vec![0u8; 16];
    inner[0] = 1; // DatabaseStore
    inner[1..5].copy_from_slice(&42u32.to_be_bytes());
    inner[5..13].copy_from_slice(&1_700_000_000_000u64.to_be_bytes());
    inner[13..15].copy_from_slice(&3u16.to_be_bytes());
    inner[15] = 0x11;

    let mut body = Vec::new();
    body.extend_from_slice(&777u32.to_be_bytes()); // tunnel id
    body.extend_from_slice(&(inner.len() as u16).to_be_bytes());
    body.extend_from_slice(&inner);

    let gw = p2pwire_i2p::TunnelGateway::parse(&body).unwrap();
    assert_eq!(gw.tunnel_id, 777);
    assert_eq!(gw.length, 16);
    let inner_hdr = parse_header(gw.payload, HeaderFormat::Standard).unwrap();
    assert_eq!(inner_hdr.msg_type, MessageType::DatabaseStore);
    assert_eq!(inner_hdr.message_id, 42);
}

#[test]
fn a_tunnel_gateways_declared_length_must_match_what_follows() {
    // A length field that disagrees with the buffer is either truncation or smuggling; both are
    // refused rather than truncated to the shorter of the two.
    let mut body = Vec::new();
    body.extend_from_slice(&777u32.to_be_bytes());
    body.extend_from_slice(&100u16.to_be_bytes()); // claims 100
    body.extend_from_slice(&[0u8; 10]); // supplies 10
    assert_eq!(
        p2pwire_i2p::TunnelGateway::parse(&body),
        Err(I2npError::LengthMismatch)
    );
}

#[test]
fn a_header_carrying_size_or_checksum_cannot_be_written_short_and_vice_versa() {
    // The formats differ in what they CARRY, not only in length. Writing a header with a size
    // into a 9-byte short format would silently drop the size; writing one without into the
    // standard format would invent a size of zero and a checksum of zero, which is not a message
    // any peer sent.
    let standard = p2pwire_i2p::Header {
        msg_type: MessageType::Data,
        message_id: 1,
        has_message_id: true,
        expiration: 1_700_000_000_000,
        expiration_is_seconds: false,
        size: Some(10),
        checksum: Some(1),
    };
    assert_eq!(
        p2pwire_i2p::write_header_as(&standard, HeaderFormat::ShortNtcp2),
        Err(I2npError::ExpirationUnitMismatch),
        "the unit check fires first for a millisecond header"
    );

    let short = p2pwire_i2p::Header {
        expiration_is_seconds: true,
        ..standard
    };
    assert_eq!(
        p2pwire_i2p::write_header_as(&short, HeaderFormat::ShortNtcp2),
        Err(I2npError::FormatMismatch),
        "a seconds header that still carries size and checksum does not fit the short format"
    );

    // And the reverse: a header with no size asked to be written standard.
    let no_size = p2pwire_i2p::Header {
        msg_type: MessageType::Data,
        message_id: 1,
        has_message_id: true,
        expiration: 1_700_000_000_000,
        expiration_is_seconds: false,
        size: None,
        checksum: None,
    };
    assert_eq!(
        p2pwire_i2p::write_header_as(&no_size, HeaderFormat::Standard),
        Err(I2npError::FormatMismatch)
    );
}

#[test]
fn a_tunnel_gateway_shorter_than_its_declared_length_is_refused_too() {
    // The other direction from the length test above: claims 2, supplies 10. Truncating to the
    // declared length would hand back a two-byte "payload" that is not an I2NP message; keeping
    // all ten would smuggle eight bytes past the length field.
    let mut body = Vec::new();
    body.extend_from_slice(&777u32.to_be_bytes());
    body.extend_from_slice(&2u16.to_be_bytes());
    body.extend_from_slice(&[0u8; 10]);
    assert_eq!(
        p2pwire_i2p::TunnelGateway::parse(&body),
        Err(I2npError::LengthMismatch)
    );
}

#[test]
fn tunnel_ids_are_nonzero() {
    // "tunnelId :: 4 byte TunnelId, identifies the tunnel this message is directed at, nonzero."
    // Zero is not a valid tunnel id, and accepting it would build a route to nowhere.
    let body = vec![0u8; 1024];
    assert_eq!(p2pwire_i2p::TunnelData::parse(&body, 0), Err(I2npError::ZeroTunnelId));
    let mut gw = Vec::new();
    gw.extend_from_slice(&0u32.to_be_bytes());
    gw.extend_from_slice(&0u16.to_be_bytes());
    assert_eq!(p2pwire_i2p::TunnelGateway::parse(&gw), Err(I2npError::ZeroTunnelId));
}
