//! The WebTorrent WebSocket tracker protocol.
//!
//! WebTorrent's distinguishing idea is that the file transfer runs over **WebRTC data channels**,
//! so a browser is a full BitTorrent peer with no peer wire protocol of its own. What remains to
//! specify is discovery: a WebSocket tracker relays WebRTC offers and answers between peers.
//!
//! # Messages
//!
//! Every message is a JSON object with an `action` of `"announce"` or `"scrape"`.
//!
//! ```json
//! {"action":"announce","info_hash":"<20 raw chars>","peer_id":"<20 raw chars>",
//!  "offers":[{"offer":{…},"offer_id":"<20 raw chars>"}],"numwant":10,"left":0,"event":"started"}
//! ```
//!
//! # `info_hash` and `peer_id` are raw bytes in a JSON string
//!
//! Not hex. `lib/server/parse-websocket.js` checks the *string length*:
//!
//! ```js
//! if (typeof params.info_hash !== 'string' || params.info_hash.length !== 20) {
//!   throw new Error('invalid info_hash')
//! }
//! params.info_hash = bin2hex(params.info_hash)
//! ```
//!
//! So forty hex characters are refused as too long, and twenty hex characters are accepted but
//! name a different torrent. [`InfoHash`] therefore holds bytes and refuses anything that is not
//! twenty of them.
//!
//! # Response keys are spelled differently
//!
//! Clients read `data['tracker id']` and `data['min interval']` - with spaces - while requests send
//! `trackerid`. A response using the request spelling is ignored.
//!
//! # Not implemented
//!
//! WebRTC itself, the HTTP and UDP tracker variants, and swarm policy.
//!
//! Sources: `lib/client/websocket-tracker.js`, `lib/server/parse-websocket.js` and
//! `lib/common.js` in <https://github.com/webtorrent/bittorrent-tracker>.

#![deny(missing_docs)]

use std::fmt;

use serde_json::{json, Map, Value};

/// The length of an info hash, a peer id, and an offer id: 20 bytes.
pub const ID_LEN: usize = 20;

/// `params.compact = -1` - the websocket protocol always sends full peer objects.
pub const WS_COMPACT: i64 = -1;

// ---------------------------------------------------------------------------
// errors
// ---------------------------------------------------------------------------

/// Why a message could not be built or read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WebtorrentError {
    /// The bytes are not JSON.
    BadJson,
    /// The `action` is missing or not `announce`/`scrape`.
    UnknownAction,
    /// An id field is not exactly 20 bytes.
    BadFieldLength,
    /// A field has the wrong type.
    BadFieldType,
}

impl fmt::Display for WebtorrentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            WebtorrentError::BadJson => f.write_str("the message is not valid JSON"),
            WebtorrentError::UnknownAction => {
                f.write_str("the action must be `announce` or `scrape`")
            }
            WebtorrentError::BadFieldLength => {
                write!(f, "an info hash, peer id and offer id are {ID_LEN} bytes")
            }
            WebtorrentError::BadFieldType => f.write_str("a field has the wrong type"),
        }
    }
}

impl std::error::Error for WebtorrentError {}

// ---------------------------------------------------------------------------
// the ids
// ---------------------------------------------------------------------------

/// Turn a JSON string into 20 bytes, one per character.
///
/// The reference's check is `params.info_hash.length !== 20` on a **JavaScript string**, whose
/// length counts UTF-16 code units - one per byte for a binary string. On the wire that string is
/// UTF-8, so a byte of 0xAA arrives as two UTF-8 bytes but one character. Counting the Rust `&str`'s
/// bytes would refuse legal values; `chars().count()` is what matches, and each character must fit
/// in a byte or it cannot have come from a binary string.
fn chars_to_id(s: &str) -> Result<[u8; ID_LEN], WebtorrentError> {
    let mut out = [0u8; ID_LEN];
    let mut n = 0usize;
    for ch in s.chars() {
        let cp = ch as u32;
        if cp > 0xFF || n == ID_LEN {
            return Err(WebtorrentError::BadFieldLength);
        }
        out[n] = cp as u8;
        n += 1;
    }
    if n != ID_LEN {
        return Err(WebtorrentError::BadFieldLength);
    }
    Ok(out)
}

/// A 20-byte id sent as a 20-character JSON string of raw bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InfoHash([u8; ID_LEN]);

impl InfoHash {
    /// From exactly 20 bytes.
    pub fn from_bytes(bytes: &[u8; ID_LEN]) -> Self {
        InfoHash(*bytes)
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// Parse a JSON string, which must be exactly [`ID_LEN`] characters.
    ///
    /// The characters are taken as bytes: 40 hex characters would be refused as too long, and 20
    /// hex characters would be accepted as a *different* info hash.
    pub fn from_json_str(s: &str) -> Result<Self, WebtorrentError> {
        Ok(InfoHash(chars_to_id(s)?))
    }

    /// The string to put in a JSON message.
    ///
    /// A `String` cannot hold arbitrary bytes in general, but a JSON string can carry any Unicode
    /// scalar - so this goes through `from_utf8_lossy` only when the bytes are not valid UTF-8,
    /// which the reference implementation also cannot represent: `JSON.stringify` on a JS string
    /// holding lone surrogates produces escapes that every parser round-trips. Here the bytes are
    /// carried as Latin-1 code points, which is the same one-character-per-byte rule.
    pub fn to_json_string(&self) -> String {
        self.0.iter().map(|&b| b as char).collect()
    }
}

/// A 20-byte peer id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PeerId([u8; ID_LEN]);

impl PeerId {
    /// From exactly 20 bytes.
    pub fn from_bytes(bytes: &[u8; ID_LEN]) -> Self {
        PeerId(*bytes)
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// Parse a JSON string, which must be exactly [`ID_LEN`] characters.
    pub fn from_json_str(s: &str) -> Result<Self, WebtorrentError> {
        Ok(PeerId(chars_to_id(s)?))
    }

    /// The string to put in a JSON message.
    pub fn to_json_string(&self) -> String {
        self.0.iter().map(|&b| b as char).collect()
    }
}

/// A 20-byte offer id.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OfferId([u8; ID_LEN]);

impl OfferId {
    /// From exactly 20 bytes.
    pub fn from_bytes(bytes: &[u8; ID_LEN]) -> Self {
        OfferId(*bytes)
    }

    /// The bytes.
    pub fn as_bytes(&self) -> &[u8; ID_LEN] {
        &self.0
    }

    /// In the reference implementation an offer id is `hex2bin(offerId)` where `offerId` is
    /// `arr2hex(randomBytes(20))` - so twenty random bytes, carried as twenty characters.
    pub fn from_json_str(s: &str) -> Result<Self, WebtorrentError> {
        Ok(OfferId(chars_to_id(s)?))
    }

    /// The string to put in a JSON message.
    pub fn to_json_string(&self) -> String {
        self.0.iter().map(|&b| b as char).collect()
    }
}

// ---------------------------------------------------------------------------
// messages
// ---------------------------------------------------------------------------

/// A request's action.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Action {
    /// `"announce"`.
    Announce,
    /// `"scrape"`.
    Scrape,
}

impl Action {
    /// The wire string.
    pub fn as_str(self) -> &'static str {
        match self {
            Action::Announce => "announce",
            Action::Scrape => "scrape",
        }
    }
}

/// One of the offers a peer sends with its announce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Offer {
    /// The offer id, raw bytes.
    pub offer_id: OfferId,
    /// The WebRTC offer, as the opaque JSON the client produced.
    pub offer: String,
}

/// A parsed request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    /// The action.
    pub action: Action,
    /// The info hashes: one for an announce, a list for a scrape.
    pub info_hashes: Vec<InfoHash>,
    /// The announcing peer's id, if present.
    pub peer_id: Option<PeerId>,
    /// The offers, for an announce.
    pub offers: Vec<Offer>,
    /// The answer's target, for an answer.
    pub to_peer_id: Option<PeerId>,
    /// The answer, for an answer.
    pub answer: Option<String>,
    /// The offer id an answer refers to.
    pub offer_id: Option<OfferId>,
    /// How many peers the client wants.
    pub numwant: Option<u64>,
    /// How many bytes the client still needs.
    pub left: Option<u64>,
    /// The announce event, if any.
    pub event: Option<String>,
    /// The tracker id the client was given.
    pub trackerid: Option<String>,
}

/// Parse a request.
pub fn parse_message(raw: &[u8]) -> Result<Message, WebtorrentError> {
    let value: Value = serde_json::from_slice(raw).map_err(|_| WebtorrentError::BadJson)?;
    let obj = value.as_object().ok_or(WebtorrentError::BadFieldType)?;

    let action = match obj.get("action").and_then(Value::as_str) {
        Some("announce") => Action::Announce,
        Some("scrape") => Action::Scrape,
        _ => return Err(WebtorrentError::UnknownAction),
    };

    // An announce takes one info_hash; a scrape takes one or a list, and a bare string is wrapped.
    let info_hashes = match obj.get("info_hash") {
        Some(Value::String(s)) => vec![InfoHash::from_json_str(s)?],
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                v.as_str()
                    .ok_or(WebtorrentError::BadFieldType)
                    .and_then(InfoHash::from_json_str)
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(WebtorrentError::BadFieldType),
        None => Vec::new(),
    };

    let peer_id = obj
        .get("peer_id")
        .and_then(Value::as_str)
        .map(PeerId::from_json_str)
        .transpose()?;
    let to_peer_id = obj
        .get("to_peer_id")
        .and_then(Value::as_str)
        .map(PeerId::from_json_str)
        .transpose()?;
    let offer_id = obj
        .get("offer_id")
        .and_then(Value::as_str)
        .map(OfferId::from_json_str)
        .transpose()?;

    let offers = match obj.get("offers") {
        Some(Value::Array(items)) => items
            .iter()
            .map(|item| -> Result<Offer, WebtorrentError> {
                let o = item.as_object().ok_or(WebtorrentError::BadFieldType)?;
                let id = o
                    .get("offer_id")
                    .and_then(Value::as_str)
                    .ok_or(WebtorrentError::BadFieldType)?;
                Ok(Offer {
                    offer_id: OfferId::from_json_str(id)?,
                    offer: o
                        .get("offer")
                        .map(|v| v.to_string())
                        .unwrap_or_else(|| "null".to_string()),
                })
            })
            .collect::<Result<Vec<_>, _>>()?,
        Some(_) => return Err(WebtorrentError::BadFieldType),
        None => Vec::new(),
    };

    Ok(Message {
        action,
        info_hashes,
        peer_id,
        offers,
        to_peer_id,
        answer: obj.get("answer").map(|v| v.to_string()),
        offer_id,
        numwant: obj.get("numwant").and_then(Value::as_u64),
        left: obj.get("left").and_then(Value::as_u64),
        event: obj
            .get("event")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
        trackerid: obj
            .get("trackerid")
            .and_then(Value::as_str)
            .map(ToOwned::to_owned),
    })
}

// ---------------------------------------------------------------------------
// building requests
// ---------------------------------------------------------------------------

/// Build an `announce` request.
///
/// `event`, `numwant` and `left` are omitted when `None`, because a missing field and a `null` field
/// are not the same to every parser and the reference implementation omits them.
pub fn serialise_announce(
    info_hash: &InfoHash,
    peer_id: &PeerId,
    offers: &[Offer],
    numwant: Option<u64>,
    left: Option<u64>,
    event: Option<&str>,
) -> Result<Vec<u8>, WebtorrentError> {
    let mut obj = Map::new();
    obj.insert("action".into(), json!(Action::Announce.as_str()));
    obj.insert("info_hash".into(), json!(info_hash.to_json_string()));
    obj.insert("peer_id".into(), json!(peer_id.to_json_string()));
    if let Some(n) = numwant {
        obj.insert("numwant".into(), json!(n));
    }
    if let Some(l) = left {
        obj.insert("left".into(), json!(l));
    }
    if let Some(e) = event {
        obj.insert("event".into(), json!(e));
    }
    if !offers.is_empty() {
        let list: Vec<Value> = offers
            .iter()
            .map(|o| {
                json!({
                    "offer": serde_json::from_str::<Value>(&o.offer).unwrap_or(Value::Null),
                    "offer_id": o.offer_id.to_json_string(),
                })
            })
            .collect();
        obj.insert("offers".into(), Value::Array(list));
    }
    Ok(serde_json::to_vec(&Value::Object(obj)).expect("a map of JSON values serialises"))
}

/// Build the answer half of the relay: an announce carrying `answer`, `to_peer_id` and `offer_id`.
pub fn serialise_answer(
    info_hash: &InfoHash,
    peer_id: &PeerId,
    to_peer_id: &PeerId,
    offer_id: &str,
    answer: &str,
) -> Result<Vec<u8>, WebtorrentError> {
    let offer_id = OfferId::from_json_str(offer_id)?;
    let mut obj = Map::new();
    obj.insert("action".into(), json!(Action::Announce.as_str()));
    obj.insert("info_hash".into(), json!(info_hash.to_json_string()));
    obj.insert("peer_id".into(), json!(peer_id.to_json_string()));
    obj.insert("to_peer_id".into(), json!(to_peer_id.to_json_string()));
    obj.insert("offer_id".into(), json!(offer_id.to_json_string()));
    obj.insert(
        "answer".into(),
        serde_json::from_str::<Value>(answer).unwrap_or(Value::Null),
    );
    Ok(serde_json::to_vec(&Value::Object(obj)).expect("a map of JSON values serialises"))
}

/// Build a `scrape` request.
pub fn serialise_scrape(info_hashes: &[InfoHash]) -> Result<Vec<u8>, WebtorrentError> {
    let list: Vec<Value> = info_hashes
        .iter()
        .map(|h| json!(h.to_json_string()))
        .collect();
    let obj = json!({
        "action": Action::Scrape.as_str(),
        "info_hash": list,
    });
    Ok(serde_json::to_vec(&obj).expect("a map of JSON values serialises"))
}

// ---------------------------------------------------------------------------
// building responses
// ---------------------------------------------------------------------------

/// Build an announce response.
///
/// The keys are the ones clients read: `interval`, `tracker id` (**with a space**), `complete`,
/// `incomplete`, and `compact` as `-1` because the websocket protocol sends full peer objects.
/// `peers` is the JSON the tracker chose to relay.
pub fn build_announce_response(
    info_hash: &[u8; ID_LEN],
    interval: u64,
    tracker_id: Option<&str>,
    complete: u64,
    incomplete: u64,
    peers: &[Value],
) -> Vec<u8> {
    let mut obj = Map::new();
    obj.insert("interval".into(), json!(interval));
    if let Some(id) = tracker_id {
        obj.insert("tracker id".into(), json!(id));
    }
    obj.insert("complete".into(), json!(complete));
    obj.insert("incomplete".into(), json!(incomplete));
    obj.insert("compact".into(), json!(WS_COMPACT));
    obj.insert(
        "info_hash".into(),
        json!(InfoHash::from_bytes(info_hash).to_json_string()),
    );
    obj.insert("peers".into(), Value::Array(peers.to_vec()));
    serde_json::to_vec(&Value::Object(obj)).expect("a map of JSON values serialises")
}

/// Build a relayed offer: `{offer, offer_id, peer_id}`, with no `action`.
///
/// The tracker pushes this to a peer; the peer answers with [`serialise_answer`].
pub fn build_offer_relay(peer_id: &[u8; ID_LEN], offer_id: &str, offer: &str) -> Vec<u8> {
    let offer_id = OfferId::from_json_str(offer_id).expect("the offer id is 20 bytes");
    json!({
        "offer": serde_json::from_str::<Value>(offer).unwrap_or(Value::Null),
        "offer_id": offer_id.to_json_string(),
        "peer_id": PeerId::from_bytes(peer_id).to_json_string(),
    })
    .to_string()
    .into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_announce_round_trips() {
        let json = serialise_announce(
            &InfoHash::from_bytes(&[1u8; ID_LEN]),
            &PeerId::from_bytes(&[2u8; ID_LEN]),
            &[],
            None,
            None,
            Some("started"),
        )
        .unwrap();
        let msg = parse_message(&json).unwrap();
        assert_eq!(msg.action, Action::Announce);
        assert_eq!(msg.info_hashes[0].as_bytes(), &[1u8; ID_LEN]);
        assert_eq!(msg.peer_id.unwrap().as_bytes(), &[2u8; ID_LEN]);
        assert_eq!(msg.event.as_deref(), Some("started"));
    }
}
