//! OpenFT's packet framing.
//!
//! OpenFT is giFT's own network — giFT being the daemon that fronted several file-sharing networks
//! behind one API. OpenFT is the one it authored: a fully decentralised index where nodes are
//! ranked by uptime and searches are flooded through a per-session bloom filter.
//!
//! # The packet
//!
//! ```text
//!  0      2      4              4+len
//!  +------+------+---------------+
//!  | len  | cmd  |    payload    |
//!  +------+------+---------------+
//!   u16 BE  u16 BE
//! ```
//!
//! `FT_PACKET_HEADER` is 4 and `len` **excludes** it: `ft_packet_serialize` writes `htons(len)`
//! then `htons(cmd)`, and `s_len = FT_PACKET_HEADER + ft_packet_length(packet)`.
//!
//! # The traps
//!
//! * **Both fields are big-endian** - `htons` on each, and `net_get16(..., TRUE)` on the way in.
//! * **The command word carries a flag in bit 15.** `FT_PACKET_STREAM (1 << 15)` marks a packet
//!   whose payload is part of a byte stream rather than a message, and `FT_COMMAND_MASK` is
//!   `~FT_PACKET_STREAM`, so the command is the low 15 bits. A crate that read the whole word as a
//!   command would see command 0x8000-and-something instead of the real one.
//! * **`FT_PACKET_MAX` is 65279, not 65535.** `ft_packet_unserialize` refuses `len > FT_PACKET_MAX`
//!   and `len + FT_PACKET_HEADER > data_len`, so the top 257 values of the 16-bit range are illegal
//!   on the wire and a sender that used them would be dropped.
//!
//! # Not implemented
//!
//! The bloom-filter search routing, the node cache and its ranking, the zlib stream compression
//! negotiated by `FT_NODECAP_*`, and every command's payload layout.
//!
//! Sources: `src/ft_packet.c`, `src/ft_packet.h`, `src/ft_protocol.h` and `src/proto/` from
//! giFT OpenFT 0.2.1.6, read from Debian's source archive
//! (<https://sources.debian.org/src/gift-openft/>) because `openft.sourceforge.net` is gone and
//! `github.com/giFT/openft` returns 404.

use p2pwire_openft::{
    command, deserialise_packet, serialise_packet, Command, OpenftError, FT_PACKET_HEADER,
    FT_PACKET_MAX,
};

#[test]
fn the_header_is_a_big_endian_length_then_a_big_endian_command() {
    // ft_packet_serialize: len = htons(...); cmd = htons(...); memcpy(len) then memcpy(cmd).
    // Both are htons, so both are big-endian - and len EXCLUDES the 4-byte header.
    let packet = serialise_packet(Command::VersionRequest, &[]).unwrap();
    assert_eq!(packet, [0x00, 0x00, 0x00, 0x00]);
    assert_eq!(packet.len(), FT_PACKET_HEADER);

    // A 300-byte payload is 0x012C, big-endian, and the packet is 304 bytes.
    let packet = serialise_packet(Command::VersionRequest, &[0u8; 300]).unwrap();
    assert_eq!(&packet[..4], &[0x01, 0x2C, 0x00, 0x00]);
    assert_eq!(packet.len(), 304);
    assert_eq!(&packet[2..4], &[0x00, 0x00], "VersionRequest is command 0");

    // Little-endian would put the length's bytes the other way round, so 300 would read as
    // 11,265 - and the command word would be mangled too.
    let len = u16::from_be_bytes([packet[0], packet[1]]);
    assert_eq!(len, 300);
}

#[test]
fn the_length_excludes_the_header() {
    // This is the difference from RetroShare (whose size includes the header) and the Ares and
    // NNTP conventions. ft_packet_serialize's s_len is FT_PACKET_HEADER + ft_packet_length, so the
    // field itself is the payload alone.
    let payload = b"hello";
    let packet = serialise_packet(Command::VersionRequest, payload).unwrap();
    assert_eq!(&packet[..2], &[0x00, 0x05], "5, the payload");
    assert_eq!(packet.len(), 9, "but 4 + 5 on the wire");
}

#[test]
fn bit_fifteen_is_a_stream_flag_and_the_command_is_the_low_fifteen_bits() {
    // ft_packet.h: FT_PACKET_STREAM (1 << 15), "OR'd with command to indicate that the data stream
    // in the packet actually belongs to a stream". ft_packet.c: FT_COMMAND_MASK is
    // ~((uint16_t)FT_PACKET_STREAM) and FT_FLAGS_MASK is ~FT_COMMAND_MASK.
    assert_eq!(command::FT_PACKET_STREAM, 0x8000);
    assert_eq!(command::FT_COMMAND_MASK, 0x7FFF);

    // A streamed packet keeps its command in the low bits.
    let packet = serialise_packet(Command::SearchRequest, b"x").unwrap();
    let cmd = u16::from_be_bytes([packet[2], packet[3]]);
    assert_eq!(cmd & command::FT_COMMAND_MASK, Command::SearchRequest.as_u16());
    assert_eq!(cmd & command::FT_FLAGS_MASK, 0, "not a stream packet");

    // And marking it streamed sets bit 15 without touching the command.
    let streamed = serialise_streamed_packet(Command::SearchRequest, b"x").unwrap();
    let cmd = u16::from_be_bytes([streamed[2], streamed[3]]);
    assert_eq!(cmd & command::FT_FLAGS_MASK, command::FT_PACKET_STREAM);
    assert_eq!(
        cmd & command::FT_COMMAND_MASK,
        Command::SearchRequest.as_u16(),
        "the command survives the flag"
    );

    // Parsing strips the flag either way.
    let parsed = deserialise_packet(&streamed).unwrap();
    assert_eq!(parsed.command, Command::SearchRequest);
    assert!(parsed.stream);
    let parsed = deserialise_packet(&packet).unwrap();
    assert!(!parsed.stream);
}

#[test]
fn the_payload_ceiling_is_65279_not_65535() {
    // ft_packet.h: FT_PACKET_MAX 65279, "maximum data size in a packet".
    // ft_packet_unserialize: 'if (len > FT_PACKET_MAX || len + FT_PACKET_HEADER > data_len) return
    // NULL;'. So 65279 bytes is legal and 65280 is not - a sender using the top 257 values of the
    // 16-bit range would be refused by every peer.
    assert_eq!(FT_PACKET_MAX, 65279);
    assert!(serialise_packet(Command::VersionRequest, &vec![0u8; FT_PACKET_MAX as usize]).is_ok());
    assert_eq!(
        serialise_packet(Command::VersionRequest, &vec![0u8; FT_PACKET_MAX as usize + 1]),
        Err(OpenftError::PayloadTooLarge)
    );

    // And the decode side refuses the same values before allocating.
    let mut raw = vec![0u8; 4];
    raw[2..].copy_from_slice(&0u16.to_be_bytes());
    for bad in [FT_PACKET_MAX + 1, 65535] {
        raw[..2].copy_from_slice(&bad.to_be_bytes());
        assert_eq!(deserialise_packet(&raw), Err(OpenftError::PayloadTooLarge));
    }
    raw[..2].copy_from_slice(&FT_PACKET_MAX.to_be_bytes());
    assert_eq!(deserialise_packet(&raw), Err(OpenftError::Truncated), "65279 is legal but absent");
}

#[test]
fn a_truncated_packet_is_refused_rather_than_partially_read() {
    // 'if (len + FT_PACKET_HEADER > data_len) return NULL'
    let packet = serialise_packet(Command::VersionRequest, &[7u8; 40]).unwrap();
    assert_eq!(
        deserialise_packet(&packet[..packet.len() - 1]),
        Err(OpenftError::Truncated)
    );
    // Shorter than the header at all.
    assert_eq!(deserialise_packet(&[]), Err(OpenftError::Truncated));
    assert_eq!(deserialise_packet(&[0u8; 3]), Err(OpenftError::Truncated));
    // Trailing bytes after the declared length are not consumed: the stream holds more packets.
    let mut longer = packet.clone();
    longer.extend_from_slice(&[0xFF; 10]);
    let parsed = deserialise_packet(&longer).unwrap();
    assert_eq!(parsed.payload.len(), 40);
    assert_eq!(parsed.consumed, 44);
}

#[test]
fn several_packets_in_one_buffer_are_split_by_their_lengths() {
    // OpenFT multiplexes streamed and ordinary packets, so the reader must honour the declared
    // length rather than draining the buffer.
    let mut both = serialise_packet(Command::VersionRequest, b"one").unwrap();
    both.extend_from_slice(&serialise_packet(Command::PingRequest, b"two!").unwrap());

    let first = deserialise_packet(&both).unwrap();
    assert_eq!(first.command, Command::VersionRequest);
    assert_eq!(first.payload, b"one");
    let second = deserialise_packet(&both[first.consumed..]).unwrap();
    assert_eq!(second.command, Command::PingRequest);
    assert_eq!(second.payload, b"two!");
}

#[test]
fn the_handshake_commands_have_the_source_s_ordinals() {
    // ft_protocol.h's enum, in order: FT_VERSION_REQUEST = 0, then RESPONSE, NODEINFO_*,
    // NODELIST_*, NODECAP_*, PING_*, SESSION_*. A crate that renumbered them would begin a session
    // where the peer expects a version exchange.
    assert_eq!(Command::VersionRequest.as_u16(), 0);
    assert_eq!(Command::VersionResponse.as_u16(), 1);
    assert_eq!(Command::NodeinfoRequest.as_u16(), 2);
    assert_eq!(Command::NodeinfoResponse.as_u16(), 3);
    assert_eq!(Command::NodelistRequest.as_u16(), 4);
    assert_eq!(Command::NodelistResponse.as_u16(), 5);
    assert_eq!(Command::NodecapRequest.as_u16(), 6);
    assert_eq!(Command::NodecapResponse.as_u16(), 7);
    assert_eq!(Command::PingRequest.as_u16(), 8);
    assert_eq!(Command::PingResponse.as_u16(), 9);
    assert_eq!(Command::SessionRequest.as_u16(), 10);
    assert_eq!(Command::SessionResponse.as_u16(), 11);
    assert_eq!(Command::AcceptTestResponse.as_u16(), 12);

    // The three later groups start at their own round numbers, not after the handshake.
    assert_eq!(Command::ChildRequest.as_u16(), 100);
    assert_eq!(Command::StatsDigestAdd.as_u16(), 100 + 9);
    assert_eq!(Command::SearchRequest.as_u16(), 200);
    assert_eq!(Command::BrowseResponse.as_u16(), 203);
    assert_eq!(Command::PushRequest.as_u16(), 300);
    assert_eq!(Command::PushFwdResponse.as_u16(), 302);
}

#[test]
fn every_command_round_trips_through_its_value() {
    // The table above pins the values one by one, but nothing there distinguishes two commands
    // that happen to be adjacent - a lookup mapping 115 to PromoteRequest would still produce a
    // packet, just the wrong one. This walks the whole vocabulaary.
    let all = [
        Command::VersionRequest, Command::VersionResponse, Command::NodeinfoRequest,
        Command::NodeinfoResponse, Command::NodelistRequest, Command::NodelistResponse,
        Command::NodecapRequest, Command::NodecapResponse, Command::PingRequest,
        Command::PingResponse, Command::SessionRequest, Command::SessionResponse,
        Command::AcceptTestResponse, Command::ChildRequest, Command::ChildResponse,
        Command::ChildProp, Command::ShareSyncBegin, Command::ShareSyncEnd,
        Command::ShareAddRequest, Command::ShareAddError, Command::ShareRemoveRequest,
        Command::ShareRemoveError, Command::StatsDigestAdd, Command::StatsDigestRemove,
        Command::StatsRequest, Command::StatsResponse, Command::FilterSync,
        Command::PromoteRequest, Command::PromoteResponse, Command::SearchRequest,
        Command::SearchResponse, Command::BrowseRequest, Command::BrowseResponse,
        Command::PushRequest, Command::PushFwdRequest, Command::PushFwdResponse,
    ];
    for cmd in all {
        let packet = serialise_packet(cmd, b"").unwrap();
        let parsed = deserialise_packet(&packet).unwrap();
        assert_eq!(parsed.command, cmd, "{cmd:?} ({}) did not round-trip", cmd.as_u16());
        // And the value itself is unique across the set.
        let same: Vec<_> = all.iter().filter(|c| c.as_u16() == cmd.as_u16()).collect();
        assert_eq!(same.len(), 1, "{cmd:?} shares its value");
    }
    assert_eq!(all.len(), 36);
}

fn serialise_streamed_packet(cmd: Command, payload: &[u8]) -> Result<Vec<u8>, OpenftError> {
    p2pwire_openft::serialise_packet_with_flags(cmd, command::FT_PACKET_STREAM, payload)
}
