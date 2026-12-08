//! What this crate claims about the WebTorrent tracker protocol, and what proves each claim.
//!
//! The artefact is `bittorrent-tracker`, the reference implementation the WebTorrent project names:
//! `lib/client/websocket-tracker.js`, `lib/server/parse-websocket.js`, `lib/common.js` from
//! <https://github.com/webtorrent/bittorrent-tracker>.
//!
//! WebTorrent's file transfer runs over WebRTC data channels, so there is no WebTorrent peer wire
//! protocol to pin - the specification that exists is this tracker signalling channel, plus SDP and
//! ICE which are W3C/RFC artefacts. Nothing here is Measured against a live tracker.

use p2pwire_core::evidence::{Claim, Evidence, Tier};

#[test]
fn webtorrent_claims_are_backed_by_bittorrent_trackers_source() {
    let claims = vec![
        Claim::new(
            "webtorrent.ids_are_twenty_raw_bytes_in_a_json_string",
            "info_hash, peer_id, to_peer_id and offer_id are 20-character JSON strings of raw \
             bytes, never hex",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "parse-websocket.js: 'if (typeof params.info_hash !== \'string\' || \
             params.info_hash.length !== 20) throw new Error(\'invalid info_hash\')' - a LENGTH \
             check on the JS string - then 'params.info_hash = bin2hex(params.info_hash)'. The same \
             for peer_id and (with answer) to_peer_id; an offer id is 'hex2bin(offerId)' on the \
             way out and 'bin2hex(data.offer_id)' on the way in",
        ))
        .with(Evidence::probe(
            "an_info_hash_is_twenty_bytes_of_string_not_forty_hex_characters: 40 hex characters are \
             refused, and the test shows 20 hex characters are accepted because they are a \
             different 20 bytes. a_character_above_a_byte_cannot_name_an_info_hash closes the \
             non-ASCII case, and the length-must-be-exactly-20 and no-short-id mutants are caught",
        )),
        Claim::new(
            "webtorrent.length_means_characters_not_utf8_bytes",
            "the 20-length check counts JavaScript string length (UTF-16 code units), so a byte \
             above 0x7F occupies one character but two-or-more UTF-8 bytes on the wire",
            Tier::Measured,
        )
        .with(Evidence::probe(
            "The crate's own run: the first implementation counted `&str` bytes and the test \
             failed with `left: 40 right: 20` for a 20-byte info hash of 0x01..0x67, and \
             `left: 28` for the scrape list - the harness measured the discrepancy rather than \
             assuming it. After the fix the same assertion passes while asserting the UTF-8 form \
             is longer",
        ))
        .with(Evidence::spec(
            "JavaScript's String.length counts UTF-16 code units; a binary string of 20 bytes has \
             length 20 whatever those bytes are",
        )),
        Claim::new(
            "webtorrent.two_actions",
            "a request's action is `announce` or `scrape`, and anything else is an error",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "parse-websocket.js: 'if (params.action === \'announce\') ... else if (params.action \
             === \'scrape\') ... else throw new Error(`invalid action in WS request: \
             ${params.action}`)'",
        ))
        .with(Evidence::probe(
            "an_unknown_action_is_refused_rather_than_ignored; defaulting an unknown action to \
             Announce, and turning bad JSON into a null value, are both caught",
        )),
        Claim::new(
            "webtorrent.scrape_takes_a_list",
            "a scrape's info_hash may be a bare string, which is wrapped into a one-element list",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "parse-websocket.js: 'if (typeof params.info_hash === \'string\') params.info_hash = \
             [params.info_hash]'",
        ))
        .with(Evidence::probe(
            "a_scrape_takes_a_list_but_an_announce_takes_one",
        )),
        Claim::new(
            "webtorrent.answer_relay",
            "an answer carries to_peer_id and offer_id so the tracker can route it back to the \
             offerer, and an offer relay carries offer_id and the offerer's peer_id",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "parse-websocket.js: 'if (params.answer) { if (typeof params.to_peer_id !== \'string\' || \
             params.to_peer_id.length !== 20) throw ... }'; websocket-tracker.js responds to an \
             offer with 'to_peer_id: data.peer_id, answer, offer_id: data.offer_id'",
        ))
        .with(Evidence::probe(
            "an_answer_carries_to_peer_id_and_offer_id and \
             an_offer_is_relayed_with_its_offer_id_and_the_offerers_peer_id",
        )),
        Claim::new(
            "webtorrent.response_keys_have_spaces",
            "a response spells its keys `tracker id` and `min interval`, not the request's \
             `trackerid`",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "websocket-tracker.js: \"const trackerId = data['tracker id']\" and \"const interval = \
             data.interval || data['min interval']\"",
        ))
        .with(Evidence::probe(
            "the_response_keys_are_not_the_request_keys; using the request spelling is caught",
        )),
        Claim::new(
            "webtorrent.compact_is_minus_one",
            "a websocket announce response sets compact to -1 because it sends full peer objects",
            Tier::Derived,
        )
        .with(Evidence::spec(
            "parse-websocket.js: 'params.compact = -1 // return full peer objects (used for \
             websocket responses)'",
        ))
        .with(Evidence::probe(
            "the_response_keys_are_not_the_request_keys asserts compact == -1; both 0 and 1 are \
             caught",
        )),
        Claim::new(
            "webtorrent.what_is_not_here",
            "UNVERIFIED, not implemented: WebRTC itself (RTCPeerConnection, SDP, ICE), the HTTP and \
             UDP tracker variants, and swarm policy. No live tracker was contacted, so nothing here \
             is Measured against a running server; the crate pins the message shapes from the \
             reference implementation only.",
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
    assert_eq!(unverified, vec!["webtorrent.what_is_not_here"]);
}
