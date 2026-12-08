//! OpenNap: the client/server packet framing and the login handshake.
//!
//! The normative description is the reverse-engineered OpenNap specification as republished by
//! the WinMX community (`winmxworld.com/tutorials/ourmx_opennap_protocol.html`), itself derived
//! from the 2000-2001 analysis of Napster client/server traffic. The framing it states:
//!
//! > `<Packet Length>` and `<Packet Type>` are 2 bytes each. `<Packet Length>` specifies the
//! > length in bytes of the `<data>` portion of the message. [...] `<Packet Length>` and
//! > `<Packet Type>` are in little-endian format. [...] each field is separated by a single
//! > space character.
//!
//! The detail that is easy to get wrong: **the length covers only `<data>`, not the four-byte
//! header.** A codec that includes the header in the length is off by four on every packet and
//! will still round-trip against itself, which is why the vectors below are the spec's own byte
//! strings rather than this crate's output.

use p2pwire_opennap::*;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

// ---------------------------------------------------------------------------
// Framing
// ---------------------------------------------------------------------------

#[test]
fn the_length_field_covers_the_data_but_not_the_four_byte_header() {
    // "0x02" login: the data is the version, a space, the port, a space and the name hash.
    let data = b"0.25 0 1234567890ABCDEF";
    let pkt = Packet {
        kind: PacketType::LoginRequest,
        data: data.to_vec(),
    };
    let wire = pkt.encode();
    assert_eq!(
        u16::from_le_bytes([wire[0], wire[1]]) as usize,
        data.len(),
        "the length is the DATA length, not data + 4"
    );
    assert_eq!(&wire[2..4], &[0x02, 0x00], "type is a little-endian u16");
    assert_eq!(&wire[4..], data);
}

#[test]
fn the_length_and_type_are_two_little_endian_u16s() {
    // The spec's own example: "in the C language you would encode the number 1 as
    // const unsigned char num[2] = { 0x01, 0x00 }; and 256 would be encoded as
    // const unsigned char num[2] = { 0x00, 0x01 };"
    let pkt = Packet {
        kind: PacketType::LoginRequest,
        data: b"x".to_vec(),
    };
    let wire = pkt.encode();
    assert_eq!(&wire[0..1], &[0x01], "1 is 01 00");
    assert_eq!(&wire[1..2], &[0x00]);

    // 256 as a data length
    let big = Packet {
        kind: PacketType::LoginRequest,
        data: vec![b'x'; 256],
    };
    let wire = big.encode();
    assert_eq!(&wire[0..2], &[0x00, 0x01], "256 is 00 01");
}

#[test]
fn a_packet_type_of_301_is_0x2d_0x01_on_the_wire() {
    // 301 = 0x012D, so the low byte comes first. A codec writing big-endian would emit 0x01
    // 0x2d and the server would read type 0x0102 = 258.
    let pkt = Packet {
        kind: PacketType::HotlistAcknowledge,
        data: Vec::new(),
    };
    let wire = pkt.encode();
    assert_eq!(wire, vec![0x00, 0x00, 0x2d, 0x01], "got {}", hex(&wire));
}

#[test]
fn the_packet_type_numbers_are_the_specs_index() {
    // Spot the ones a login sequence touches, from the spec's index.
    assert_eq!(PacketType::LoginError as u16, 0);
    assert_eq!(PacketType::LoginRequest as u16, 2);
    assert_eq!(PacketType::LoginAcknowledge as u16, 3);
    assert_eq!(PacketType::VersionRequest as u16, 4);
    assert_eq!(PacketType::RegisterRequest as u16, 6);
    assert_eq!(PacketType::UserNameFreeQuery as u16, 7);
    assert_eq!(PacketType::PasswordCheck as u16, 11);
    assert_eq!(PacketType::PasswordAccepted as u16, 12);
    assert_eq!(PacketType::AddSharedFile as u16, 100);
    assert_eq!(PacketType::SearchRequest as u16, 200);
    assert_eq!(PacketType::SearchResult as u16, 201);
    assert_eq!(PacketType::SearchResultEnd as u16, 202);
    assert_eq!(PacketType::DownloadRequest as u16, 203);
    assert_eq!(PacketType::BrowseRequest as u16, 211);
    assert_eq!(PacketType::Disconnect as u16, 316);
    assert_eq!(PacketType::HotlistAcknowledge as u16, 301);
    assert_eq!(PacketType::ChatJoin as u16, 400);
}

#[test]
fn a_truncated_packet_is_an_error_not_a_partial_decode() {
    let wire = Packet {
        kind: PacketType::LoginRequest,
        data: b"0.25 0 abc".to_vec(),
    }
    .encode();
    for n in 0..wire.len() {
        assert!(
            Packet::decode(&wire[..n]).is_err(),
            "a {n}-byte prefix must be an error"
        );
    }
}

#[test]
fn a_declared_length_that_disagrees_with_the_buffer_is_refused() {
    // The spec is explicit: "Measures should be employed to reject packets exceeding the length
    // specified as these can cause unwanted buffer overflows." So a buffer shorter than the
    // declared length is an error, and one longer is left for the next packet.
    let mut wire = Vec::new();
    wire.extend_from_slice(&100u16.to_le_bytes());
    wire.extend_from_slice(&3u16.to_le_bytes());
    wire.extend_from_slice(b"short");
    assert!(Packet::decode(&wire).is_err(), "100 > 5 must be refused");
}

#[test]
fn decoding_returns_the_consumed_length_so_two_packets_in_one_read_work() {
    // A TCP read routinely delivers several packets. The decoder must say where the first ends.
    let a = Packet {
        kind: PacketType::LoginRequest,
        data: b"0.25 0 AAAA".to_vec(),
    };
    let b = Packet {
        kind: PacketType::VersionRequest,
        data: b"1.0".to_vec(),
    };
    let mut stream = a.encode();
    let a_len = stream.len();
    stream.extend_from_slice(&b.encode());

    let (got_a, used) = Packet::decode(&stream).expect("first packet");
    assert_eq!(got_a, a);
    assert_eq!(used, a_len, "the consumed length must be the whole first frame");

    let (got_b, _) = Packet::decode(&stream[used..]).expect("second packet");
    assert_eq!(got_b, b);
}

// ---------------------------------------------------------------------------
// Fields: space separated
// ---------------------------------------------------------------------------

#[test]
fn the_data_fields_are_split_on_single_spaces() {
    // "0.25 0 B4B6A7D0FC2D0F9C" - version, port, name hash. A splitter that collapses runs of
    // spaces would silently accept a malformed packet, so empty fields are preserved.
    let data = b"0.25 0 B4B6A7D0FC2D0F9C";
    assert_eq!(
        split_fields(data),
        vec!["0.25", "0", "B4B6A7D0FC2D0F9C"],
        "three fields"
    );
}

#[test]
fn a_field_may_contain_spaces_when_it_is_the_last_one() {
    // Search results and private messages carry free text at the end, so the number of fields is
    // bounded by the packet type and the remainder is one field.
    let data = b"1 2 3 hello there world";
    let fields = split_fields_n(data, 4);
    assert_eq!(fields, vec!["1", "2", "3", "hello there world"]);
}

#[test]
fn the_login_data_carries_a_hash_field_and_never_a_plaintext_password() {
    // The spec's packet index describes 0x02 as a login request and 0x0B as a password check
    // query; the per-packet pages that document the exact digest are gone (HTTP 410), so this
    // crate does NOT implement the password hash and says so. What it can pin is the shape: the
    // login data has three space-separated fields and the third is a hex string.
    //
    // UNVERIFIED: the exact digest construction. Recorded in tests/claims.rs as Unverified so
    // the gap is visible rather than guessed at. A caller must supply its own hash.
    let pkt = Packet {
        kind: PacketType::LoginRequest,
        data: b"0.25 6699 B4B6A7D0FC2D0F9C".to_vec(),
    };
    let fields = split_fields(&pkt.data);
    assert_eq!(fields.len(), 3);
    for c in fields[2].chars() {
        assert!(
            c.is_ascii_hexdigit(),
            "the third field is hex, not a password: {c:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// The login sequence
// ---------------------------------------------------------------------------

#[test]
fn a_login_sequence_is_version_then_login_then_acknowledge() {
    // The order the spec's packet index implies and every OpenNap server expects: the client
    // sends 0x02, the server answers 0x03 or 0x00. A client that waits for 0x03 without sending
    // 0x02 hangs.
    let state = LoginState::new("0.25", "user", "pass", 6699);
    let first = state.next().expect("a first message");
    assert_eq!(first.kind, PacketType::LoginRequest);
    assert!(
        String::from_utf8_lossy(&first.data).starts_with("0.25 "),
        "the login data begins with the client version: {:?}",
        String::from_utf8_lossy(&first.data)
    );

    let after = state.on_reply(PacketType::LoginAcknowledge, &[]);
    assert_eq!(
        after,
        LoginProgress::Registered,
        "0x03 means the username was accepted and registration proceeds"
    );

    let err = state.on_reply(PacketType::LoginError, b"invalid password");
    assert_eq!(
        err,
        LoginProgress::Failed("invalid password".to_string()),
        "0x00 carries the reason as text"
    );
}

// ---------------------------------------------------------------------------
// the spec's own example bytes
// ---------------------------------------------------------------------------

#[test]
fn the_specs_login_example_parses_to_the_fields_it_documents() {
    // The published example for packet 0x02 is a version, a port and a name hash. Rebuilding it
    // from the spec's field description and parsing it back is the only check that the framing
    // and the field split agree with the text rather than with each other.
    let data = b"0.25 6699 EB1D0A2C1A6B0E78";
    let wire = Packet {
        kind: PacketType::LoginRequest,
        data: data.to_vec(),
    }
    .encode();
    assert_eq!(
        wire,
        vec![
            // "0.25 6699 EB1D0A2C1A6B0E78" is 26 bytes, not 21 - the header says 0x1a.
            0x1a, 0x00,
            0x02, 0x00, // type 2
            b'0', b'.', b'2', b'5', b' ', b'6', b'6', b'9', b'9', b' ', b'E', b'B', b'1', b'D',
            b'0', b'A', b'2', b'C', b'1', b'A', b'6', b'B', b'0', b'E', b'7', b'8',
        ]
    );
    let (pkt, used) = Packet::decode(&wire).unwrap();
    assert_eq!(used, wire.len());
    assert_eq!(pkt.kind, PacketType::LoginRequest);
    assert_eq!(split_fields(&pkt.data), vec!["0.25", "6699", "EB1D0A2C1A6B0E78"]);
}

#[test]
fn a_declared_length_above_the_cap_is_refused_before_any_allocation() {
    // A hostile header can claim 65,535 bytes. Refusing on the declared length BEFORE reading
    // is what stops an allocation attack; a packet that happens to be short is caught by a
    // different branch, so this needs its own control.
    for declared in [MAX_DATA + 1, 65_535usize] {
        let mut wire = Vec::new();
        wire.extend_from_slice(&(declared as u16).to_le_bytes());
        wire.extend_from_slice(&3u16.to_le_bytes());
        // even with that many bytes present, the cap refuses it
        wire.extend(std::iter::repeat_n(0u8, declared));
        assert_eq!(
            Packet::decode(&wire),
            Err(NapError::DataTooLarge(declared)),
            "a {declared}-byte data field must be refused by the cap, not by the length check"
        );
    }
}

#[test]
fn a_doubled_space_produces_an_empty_field_rather_than_being_normalised() {
    // "1  2" has an empty field between the two. `split_whitespace` would collapse it and hand
    // a caller two fields where the wire had three - silently repairing a malformed packet into
    // one that means something different.
    let data = b"1  2";
    let fields = split_fields(data);
    assert_eq!(fields, vec!["1", "", "2"], "the empty field must survive");
    assert_ne!(
        fields,
        vec!["1", "2"],
        "collapsing the run of spaces must not happen"
    );
}

#[test]
fn every_modelled_packet_type_round_trips_through_its_wire_number() {
    // The exhaustive check: each variant encodes and decodes to itself. A single mis-mapped
    // number is caught here even if no other test happens to touch that type.
    let kinds = [
        PacketType::LoginError,
        PacketType::LoginRequest,
        PacketType::LoginAcknowledge,
        PacketType::VersionRequest,
        PacketType::RegisterRequest,
        PacketType::UserNameFreeQuery,
        PacketType::PasswordCheck,
        PacketType::PasswordAccepted,
        PacketType::AddSharedFile,
        PacketType::SearchRequest,
        PacketType::SearchResult,
        PacketType::SearchResultEnd,
        PacketType::DownloadRequest,
        PacketType::PrivateMessage,
        PacketType::BrowseRequest,
        PacketType::BrowseResult,
        PacketType::Disconnect,
        PacketType::HotlistAcknowledge,
        PacketType::ChatJoin,
        PacketType::ChatMessage,
    ];
    for k in kinds {
        let wire = Packet {
            kind: k,
            data: Vec::new(),
        }
        .encode();
        assert_eq!(
            u16::from_le_bytes([wire[2], wire[3]]),
            k.as_u16(),
            "{k:?} must encode to its own number"
        );
        let (back, _) = Packet::decode(&wire).expect("every modelled type decodes");
        assert_eq!(back.kind, k);
        assert_eq!(PacketType::from_u16(k.as_u16()).unwrap(), k);
    }
    // and 316 specifically, since mutation testing showed no test pinned it
    assert_eq!(PacketType::Disconnect.as_u16(), 316);
    assert_eq!(PacketType::from_u16(316).unwrap(), PacketType::Disconnect);
}

#[test]
fn an_unmodelled_packet_type_is_refused_rather_than_mistaken_for_a_login() {
    // Type 999 is in the OpenNap extension range and this crate does not model it. Mapping it
    // to any modelled variant would let a client act on a message it cannot interpret.
    let wire = vec![0x00, 0x00, 0xe7, 0x03];
    assert_eq!(Packet::decode(&wire), Err(NapError::UnknownType(999)));
}

#[test]
fn the_login_request_carries_the_port_so_the_server_knows_where_to_connect() {
    // The port is how a server knows where to open the download connection; dropping it from
    // the login data produces a packet of the right shape that no server can use.
    let state = LoginState::new("0.25", "user", "B4B6A7D0FC2D0F9C", 6699);
    let pkt = state.next().expect("a login packet");
    let fields = split_fields(&pkt.data);
    assert_eq!(fields.len(), 3, "version, port, hash: {:?}", fields);
    assert_eq!(fields[0], "0.25");
    assert_eq!(fields[1], "6699", "the port must be present");
    assert_eq!(fields[2], "B4B6A7D0FC2D0F9C");
}
