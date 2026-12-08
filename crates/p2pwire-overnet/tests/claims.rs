//! What this crate claims about Overnet, and what proves each claim.
//!
//! Overnet has **no published specification**. The artefact is MLDonkey's source
//! at <https://github.com/ygrek/mldonkey>:
//!
//! * `src/networks/donkey/donkeyProtoOvernet.ml` — `udp_send` (the `0xE3`
//!   envelope), the receive guard (`len < 2 || pbuf.[0] <> 227`), `parse` (the
//!   opcode dispatch), `write` (the encoder), `buf_peer`/`get_peer`.
//! * `src/utils/net/littleEndian.ml` — `buf_int16`, `get_int16`, `buf_list16`,
//!   `buf_ip`, `buf_md4`.
//! * `src/utils/net/anyEndian.ml` — `buf_list8` / `get_list8`, which opcode 15
//!   uses instead of `buf_list16`.
//!
//! No Overnet node is running here and the original network is gone, so **nothing
//! in this crate is Measured against a live peer**. The 18-datagram agreement
//! recorded below is between two *transcriptions of the same source*, which
//! catches a field transposed in my reading but cannot make a wrong reading right.
//! That distinction is the point of writing it down.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn overnet_claims_are_backed_by_mldonkeys_source() {
    let claims = vec![
        Claim::new(
            "overnet.envelope",
            "a datagram is 0xE3, then a one-byte opcode, then the body; the body starts at its \
             own offset 0, not at the datagram's offset 2",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "donkeyProtoOvernet.ml `udp_send`: 'buf_int8 udp_buf 227; write udp_buf msg', with the \
             debug line printing 'get_uint8 s 1' as the op; the receive guard 'if len < 2 || \
             int_of_char pbuf.[0] <> 227' and the dispatch 'parse ip port (int_of_char pbuf.[1]) \
             (String.sub pbuf 2 (len-2))'",
        ))
        .with(Evidence::probe(
            "the_envelope_is_magic_227_then_the_opcode, \
             a_datagram_shorter_than_two_bytes_is_refused and \
             a_datagram_whose_first_byte_is_not_227_is_refused; changing the magic to 0xE2, \
             accepting a one-byte datagram, and dropping the length guard are all caught",
        )),
        Claim::new(
            "overnet.peer_record",
            "a peer is 23 bytes: a 16-byte md4, a 4-byte ip, a u16 LE port and a kind byte",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "donkeyProtoOvernet.ml `buf_peer`: 'buf_md4 buf p.peer_md4; buf_ip buf p.peer_ip; \
             buf_int16 buf p.peer_port; buf_int8 buf p.peer_kind'; `get_peer` returns 'pos + 23'",
        ))
        .with(Evidence::probe(
            "a_peer_is_23_bytes_and_the_kind_byte_is_last and a_truncated_peer_is_refused, which \
             walks all 23 truncation lengths; dropping the kind byte from the writer is caught by \
             six tests",
        )),
        Claim::new(
            "overnet.port_is_unsigned_little_endian",
            "ports and every other int16 are little-endian and read unsigned, so 40000 is 40000",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "littleEndian.ml `buf_int16` writes 'i land 255' then 'i lsr 8 land 255'; `get_int16` \
             is 'c1 lor (c2 lsl 8)' — an unsigned reconstruction despite the name",
        ))
        .with(Evidence::probe(
            "the_port_is_unsigned_little_endian_so_40000_is_not_negative pins 40000 as [0x40, 0x9C]; \
             reading or writing the port big-endian is caught, as is the firewall port",
        )),
        Claim::new(
            "overnet.peer_count_width_is_per_message",
            "opcode 11 counts its peers with a u16 LE prefix and opcode 15 with a single byte",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "donkeyProtoOvernet.ml `write` for OvernetConnectReply uses 'buf_list16 buf_peer buf \
             peers' while OvernetSearchReply uses 'buf_list8 buf_peer buf peers'; \
             littleEndian.ml `buf_list16` writes 'buf_int16 b len', anyEndian.ml `buf_list8` writes \
             'buf_int8 b len'",
        ))
        .with(Evidence::probe(
            "connect_reply_counts_its_peers_with_a_little_endian_u16 (2 and 300 peers) and \
             search_reply_counts_its_peers_with_a_single_byte; reading the search-reply count as a \
             u16 is caught",
        )),
        Claim::new(
            "overnet.kind_is_written_but_never_trusted",
            "the wire carries a kind byte that MLDonkey's decoder ignores and replaces with a \
             hardcoded 3; this crate preserves the received byte instead of inventing one",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "donkeyProtoOvernet.ml `get_peer`: '(* let kind = get_uint8 s (pos+22) in *)' followed \
             by 'peer_kind = 3'; the same read is commented out in the opcode 10 and 12 cases of \
             `parse`",
        ))
        .with(Evidence::probe(
            "a_peer_is_23_bytes_and_the_kind_byte_is_last round-trips kind = 9, which a decoder \
             that normalised to 3 could not do",
        )),
        Claim::new(
            "overnet.opcode_table",
            "opcodes 10, 11, 12, 13, 14, 15, 16, 18, 20, 21, 24, 25, 26, 27, 28, 29 and 33 are \
             modelled with the layouts below; anything else is refused",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "donkeyProtoOvernet.ml `write`, case by case: 10/12 md4+ip+int16+int8; 11 list16 of raw \
             peers; 13 no body; 14 int8 kind + md4; 15 md4 + list8 of peers; 16 md4 + int8 0 + \
             int16 min + int16 max; 18/20 md4; 21 peer; 24 md4+int16; 25/26 md4; 27 int16; 28 ip; \
             29 no body; 33 peer",
        ))
        .with(Evidence::probe(
            "every_message_round_trips_through_its_datagram walks all of them through the \
             datagram, and an_unknown_opcode_is_refused_rather_than_guessed pins the refusal; \
             swapping the kind and md4 offsets in a Search, and swapping min and max in \
             GetSearchResults, are both caught",
        )),
        Claim::new(
            "overnet.two_transcriptions_agree",
            "18 datagrams encoded by this crate are byte-identical to a second, independent \
             transcription of MLDonkey's `write` path",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "crates/p2pwire-overnet/examples/print_datagrams.rs (Rust) against \
             overnet_writer.py, a Python transcription of buf_int8/buf_int16/buf_peer/buf_list16/\
             buf_list8/frame rebuilt from littleEndian.ml and donkeyProtoOvernet.ml; `diff` \
             reports no difference across Connect, ConnectReply, Publicize, Publicized, Search, \
             SearchReply, GetSearchResults, NoResult, Published, Unknown21, FirewallConnection, \
             ACK, NACK, GetMyIp, GetMyIpResult, GetMyIpDone and PeerNotFound",
        ))
        .with(Evidence::probe(
            "`diff ov_py.txt ov_rust.txt` printed nothing and 'IDENTICAL: 18 datagrams'",
        )),
        Claim::new(
            "overnet.trailing_bytes_are_refused",
            "a body longer than its opcode's layout is refused rather than read through — a \
             deliberate divergence from MLDonkey, which reads fixed offsets and drops the rest",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "donkeyProtoOvernet.ml `parse` reads fixed offsets and never consults the body length \
             after the envelope check, so a longer body is silently accepted there; this crate's \
             `exact` helper refuses it so a half-understood packet is never presented as decoded",
        ))
        .with(Evidence::probe(
            "trailing_bytes_after_a_fixed_body_are_refused and \
             publicized_and_getmyipdone_carry_no_body_at_all; removing the upper bound is caught",
        )),
        Claim::new(
            "overnet.magic_is_transport_scoped",
            "0xE3 identifies an Overnet datagram only on UDP; the same first byte opens MLDonkey's \
             ed2k TCP file-transfer request, which is a different protocol",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "donkeyMftp.ml `read_request`: 'let c = int_of_char (input_char ic) in assert (c = 227); \
             let len32 = read_uint64_32 ic in' — a u32 LE length after the magic, where Overnet has \
             a one-byte opcode",
        ))
        .with(Evidence::probe(
            "a_datagram_whose_first_byte_is_not_227_is_refused carries the comment and the 0xE4 \
             control; there is no code path in this crate that could confuse the two framings",
        )),
        Claim::new(
            "overnet.what_is_not_here",
            "UNVERIFIED, not implemented: no live Overnet peer was contacted, so every layout above \
             is DERIVED from one source and has never been observed on a wire. Opcodes 17 and 19 \
             append an emule tag list (`buf_tags` in donkeyMftp.ml) that no crate in this workspace \
             models yet, so their bodies are preserved verbatim and marked \
             TagBodiesUnsupported rather than parsed. The `kind` semantics MLDonkey hardcodes to 3, \
             the 21 'unknown' opcode's meaning, and whether opcode 16's kind byte is always 0 are \
             all unestablished.",
            Tier::Unverified,
        ),
    ];

    for c in &claims {
        c.validate()
            .unwrap_or_else(|e| panic!("claim {} violates the evidence rule: {e}", c.id));
    }

    let unverified: Vec<&str> = claims
        .iter()
        .filter(|c| c.tier == Tier::Unverified)
        .map(|c| c.id.as_str())
        .collect();
    assert_eq!(unverified, vec!["overnet.what_is_not_here"]);
}
