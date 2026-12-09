//! §10.3's one request pair: `KadRequest`/`KadAnswer`, with `Query` and `Store`.
//!
//! The rules this module enforces are the ones §10.3 states as prose, because a generated
//! parser would accept every one of them:
//!
//! - `target` is 16 bytes (§10.3's own comment: `bytes target = 1; // 16 B`).
//! - `search` and `store` are "never together" — both present is malformed.
//! - `nodes4`/`nodes6` are whole compact nodes, 22 and 34 bytes (§5.4).
//! - `keys` are 32-byte publisher keys, and `sites` has one entry per `files` entry.
//!
//! The encoding is checked against `protoc` in `tests/kad_against_protoc.rs`.

use crate::frame::read_varint;
use crate::messages::{put_key, put_raw, skip, take_len, HelloError};
use crate::peer::{COMPACT_NODE_V4, COMPACT_NODE_V6, NODE_ID_LEN};

/// §10.3's record kinds. `NONE` means "find nodes only".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Kind {
    /// 0: no operation, contacts only.
    #[default]
    None,
    /// 1.
    Source,
    /// 2.
    Keyword,
    /// 3.
    Note,
    /// 4.
    Head,
    /// 5.
    Member,
    /// 6.
    Live,
    /// 7.
    Sub,
    /// 8.
    Hidden,
    /// 9.
    Part,
    /// 10.
    Friend,
    /// 11.
    Anon,
    /// 12.
    Gate,
    /// 13.
    Alias,
    /// 14.
    Name,
    /// 15.
    Claim,
    /// 16.
    Mail,
    /// 17.
    Proxy,
    /// 18.
    Svc,
}

impl Kind {
    /// The wire value, and the inverse of [`Kind::from_u32`].
    pub fn to_u32(self) -> u32 {
        match self {
            Kind::None => 0,
            Kind::Source => 1,
            Kind::Keyword => 2,
            Kind::Note => 3,
            Kind::Head => 4,
            Kind::Member => 5,
            Kind::Live => 6,
            Kind::Sub => 7,
            Kind::Hidden => 8,
            Kind::Part => 9,
            Kind::Friend => 10,
            Kind::Anon => 11,
            Kind::Gate => 12,
            Kind::Alias => 13,
            Kind::Name => 14,
            Kind::Claim => 15,
            Kind::Mail => 16,
            Kind::Proxy => 17,
            Kind::Svc => 18,
        }
    }

    /// Read a kind. A proto3 enum reader keeps an unrecognised value as unknown rather than
    /// failing (§0), which here means `None`: find nodes only, never a wrong operation.
    pub fn from_u32(n: u32) -> Kind {
        match n {
            1 => Kind::Source,
            2 => Kind::Keyword,
            3 => Kind::Note,
            4 => Kind::Head,
            5 => Kind::Member,
            6 => Kind::Live,
            7 => Kind::Sub,
            8 => Kind::Hidden,
            9 => Kind::Part,
            10 => Kind::Friend,
            11 => Kind::Anon,
            12 => Kind::Gate,
            13 => Kind::Alias,
            14 => Kind::Name,
            15 => Kind::Claim,
            16 => Kind::Mail,
            17 => Kind::Proxy,
            18 => Kind::Svc,
            _ => Kind::None,
        }
    }
}

/// §10.3's per-record store outcome, one per record of the `Store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StoreResult {
    /// 0: held.
    #[default]
    Stored,
    /// 1: no room under this target.
    Full,
    /// 2: no room on this node, or over its request rate.
    Busy,
    /// 3: failed a check, or over a per-address/per-publisher limit.
    Rejected,
    /// 4: a target of `also` this node is not responsible for.
    Far,
    /// 5: a newer or winning record is held; nothing changed.
    Older,
    /// 6: refused by the node's own policy.
    Declined,
}

impl StoreResult {
    /// The wire value.
    pub fn to_u32(self) -> u32 {
        match self {
            StoreResult::Stored => 0,
            StoreResult::Full => 1,
            StoreResult::Busy => 2,
            StoreResult::Rejected => 3,
            StoreResult::Far => 4,
            StoreResult::Older => 5,
            StoreResult::Declined => 6,
        }
    }

    /// Read a result. A shorter `results` list reads as `STORED` for the missing entries
    /// (§10.3: "entries missing from a shorter list read as STORED"), which is why an
    /// unrecognised value also reads as `Stored`.
    pub fn from_u32(n: u32) -> StoreResult {
        match n {
            1 => StoreResult::Full,
            2 => StoreResult::Busy,
            3 => StoreResult::Rejected,
            4 => StoreResult::Far,
            5 => StoreResult::Older,
            6 => StoreResult::Declined,
            _ => StoreResult::Stored,
        }
    }
}

/// §10.3's `Query`: what a search asks for.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Query {
    /// Every word must be a word of the name (§10.1).
    pub all: Vec<String>,
    /// No word may be a word of the name. "at most 64 terms with `all`".
    pub none: Vec<String>,
    /// Smallest acceptable size.
    pub min_size: u64,
    /// Largest acceptable size; 0 = no limit.
    pub max_size: u64,
    /// Compared with `FileInfo.sources`.
    pub min_sources: u32,
    /// The name's extension without the dot; empty = any.
    pub ext: String,
    /// Skip this many matching records.
    pub offset: u32,
    /// Further extensions; the name's is `ext` or one of these.
    pub exts: Vec<String>,
    /// Compared with `FileInfo.duration`; 0 = no limit.
    pub min_duration: u32,
    /// Compared with `FileInfo.bitrate`; 0 = no limit.
    pub min_bitrate: u32,
    /// Equals `FileInfo.codec`; empty = any.
    pub codec: String,
}

/// The most terms `all` and `none` may carry together (§10.3's `none` comment).
pub const MAX_QUERY_TERMS: usize = 64;

impl Query {
    fn decode(buf: &[u8]) -> Result<Query, HelloError> {
        let mut q = Query::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (3, 0) | (4, 0) | (5, 0) | (7, 0) | (9, 0) | (10, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    match field {
                        3 => q.min_size = v,
                        4 => q.max_size = v,
                        5 => q.min_sources = v as u32,
                        7 => q.offset = v as u32,
                        9 => q.min_duration = v as u32,
                        _ => q.min_bitrate = v as u32,
                    }
                }
                (1, 2) | (2, 2) | (6, 2) | (8, 2) | (11, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let s = core::str::from_utf8(b)
                        .map_err(|_| HelloError::Malformed)?
                        .to_owned();
                    match field {
                        1 => q.all.push(s),
                        2 => q.none.push(s),
                        6 => q.ext = s,
                        8 => q.exts.push(s),
                        _ => q.codec = s,
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        if q.all.len() + q.none.len() > MAX_QUERY_TERMS {
            return Err(HelloError::Malformed);
        }
        Ok(q)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        for s in &self.all {
            put_bytes(1, s.as_bytes(), out);
        }
        for s in &self.none {
            put_bytes(2, s.as_bytes(), out);
        }
        if self.min_size != 0 {
            put_varint(3, self.min_size, out);
        }
        if self.max_size != 0 {
            put_varint(4, self.max_size, out);
        }
        if self.min_sources != 0 {
            put_varint(5, u64::from(self.min_sources), out);
        }
        if !self.ext.is_empty() {
            put_bytes(6, self.ext.as_bytes(), out);
        }
        if self.offset != 0 {
            put_varint(7, u64::from(self.offset), out);
        }
        for s in &self.exts {
            put_bytes(8, s.as_bytes(), out);
        }
        if self.min_duration != 0 {
            put_varint(9, u64::from(self.min_duration), out);
        }
        if self.min_bitrate != 0 {
            put_varint(10, u64::from(self.min_bitrate), out);
        }
        if !self.codec.is_empty() {
            put_bytes(11, self.codec.as_bytes(), out);
        }
    }
}

/// §10.3's `Store`: what a publish asks to be held.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Store {
    /// `Peer` bytes: endpoints and relays; `id` MUST be empty for a PROXY/SVC ad (§10.3).
    pub source: Option<Vec<u8>>,
    /// Signed records (KEYWORD); at most 256 per Store.
    pub files: Vec<Vec<u8>>,
    /// A signed NOTE.
    pub note: Option<Vec<u8>>,
    /// 32-byte signer key, when it is not the connection's.
    pub signer: Option<Vec<u8>>,
    /// SOURCE: n × 16 B further targets; at most 256.
    pub also: Option<Vec<u8>>,
    /// SOURCE: the name the publisher gives the file.
    pub file_names: Vec<String>,
}

/// The most records a `Store` may carry (§10.3: "a Store holds at most 256 records").
pub const MAX_STORE_RECORDS: usize = 256;

impl Store {
    fn decode(buf: &[u8]) -> Result<Store, HelloError> {
        let mut s = Store::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 2) | (2, 2) | (3, 2) | (6, 2) | (8, 2) | (14, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    match field {
                        1 => s.source = Some(b.to_vec()),
                        2 => s.files.push(b.to_vec()),
                        3 => s.note = Some(b.to_vec()),
                        6 => {
                            if b.len() != 32 {
                                return Err(HelloError::BadEndpoint {
                                    len: b.len(),
                                    want: 32,
                                });
                            }
                            s.signer = Some(b.to_vec());
                        }
                        8 => {
                            if b.len() % NODE_ID_LEN != 0 {
                                return Err(HelloError::BadEndpoint {
                                    len: b.len(),
                                    want: NODE_ID_LEN,
                                });
                            }
                            s.also = Some(b.to_vec());
                        }
                        _ => s.file_names.push(
                            core::str::from_utf8(b)
                                .map_err(|_| HelloError::Malformed)?
                                .to_owned(),
                        ),
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        if s.files.len() > MAX_STORE_RECORDS {
            return Err(HelloError::Malformed);
        }
        Ok(s)
    }

    fn encode(&self, out: &mut Vec<u8>) {
        if let Some(p) = &self.source {
            put_bytes(1, p, out);
        }
        for f in &self.files {
            put_bytes(2, f, out);
        }
        if let Some(n) = &self.note {
            put_bytes(3, n, out);
        }
        if let Some(s) = &self.signer {
            put_bytes(6, s, out);
        }
        if let Some(a) = &self.also {
            put_bytes(8, a, out);
        }
        for n in &self.file_names {
            put_bytes(14, n.as_bytes(), out);
        }
    }
}

/// §10.3's `KadRequest`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KadRequest {
    /// 16-byte target.
    pub target: Vec<u8>,
    /// Bit 0: IPv4 contacts, bit 1: IPv6 contacts; 0 = no contacts.
    pub want: u32,
    /// The operation, if any.
    pub kind: Kind,
    /// Present (even empty) means search for records of `kind`.
    pub search: Option<Query>,
    /// Present means store records of `kind`; never together with `search`.
    pub store: Option<Store>,
    /// KEYWORD: the level the target was computed for (§10.1).
    pub level: u32,
}

/// Want bits (§10.3: bit 0 IPv4, bit 1 IPv6).
pub const WANT_V4: u32 = 1 << 0;
/// The IPv6 want bit.
pub const WANT_V6: u32 = 1 << 1;

impl KadRequest {
    /// Parse a `KadRequest`, enforcing §10.3's target length and the search/store rule.
    pub fn decode(buf: &[u8]) -> Result<KadRequest, HelloError> {
        let mut r = KadRequest::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    if b.len() != NODE_ID_LEN {
                        return Err(HelloError::BadEndpoint {
                            len: b.len(),
                            want: NODE_ID_LEN,
                        });
                    }
                    r.target = b.to_vec();
                }
                (2, 0) | (3, 0) | (6, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    match field {
                        2 => r.want = v as u32,
                        3 => r.kind = Kind::from_u32(v as u32),
                        _ => r.level = v as u32,
                    }
                }
                (4, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    r.search = Some(Query::decode(b)?);
                }
                (5, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    r.store = Some(Store::decode(b)?);
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        // §10.3: `store` is "never together with `search`".
        if r.search.is_some() && r.store.is_some() {
            return Err(HelloError::Malformed);
        }
        Ok(r)
    }

    /// Serialise a `KadRequest` in ascending field order.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.target.is_empty() {
            put_bytes(1, &self.target, &mut out);
        }
        if self.want != 0 {
            put_varint(2, u64::from(self.want), &mut out);
        }
        if self.kind != Kind::None {
            put_varint(3, u64::from(self.kind.to_u32()), &mut out);
        }
        if let Some(q) = &self.search {
            let mut b = Vec::new();
            q.encode(&mut b);
            put_bytes(4, &b, &mut out);
        }
        if let Some(s) = &self.store {
            let mut b = Vec::new();
            s.encode(&mut b);
            put_bytes(5, &b, &mut out);
        }
        if self.level != 0 {
            put_varint(6, u64::from(self.level), &mut out);
        }
        out
    }
}

/// §10.3's `KadAnswer`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KadAnswer {
    /// n × 22 B compact nodes, closest first.
    pub nodes4: Vec<u8>,
    /// n × 34 B compact nodes.
    pub nodes6: Vec<u8>,
    /// This node considers the target inside its zone.
    pub responsible: bool,
    /// 0..100: files held under this target, in percent of the level size.
    pub load: u32,
    /// Source records.
    pub sources: Vec<Vec<u8>>,
    /// Signed files (§10.7).
    pub files: Vec<Vec<u8>>,
    /// Signed notes (§10.7).
    pub notes: Vec<Vec<u8>>,
    /// Further results exist; ask again with `offset`.
    pub more: bool,
    /// 32-byte publisher keys, referenced by `Signed.key`.
    pub keys: Vec<Vec<u8>>,
    /// One per record of the `Store`, in order, then one per target of `also`.
    pub results: Vec<StoreResult>,
    /// This node answered FULL for this target within the last record lifetime.
    pub spill: bool,
    /// One per entry of `files`: publisher sites counted; 0 = not counted.
    pub sites: Vec<u32>,
    /// SOURCE search: the name its publisher gave the file, one per `sources` entry.
    pub file_names: Vec<String>,
}

impl KadAnswer {
    /// Parse a `KadAnswer`, enforcing whole compact nodes and 32-byte keys.
    pub fn decode(buf: &[u8]) -> Result<KadAnswer, HelloError> {
        let mut a = KadAnswer::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 2) | (2, 2) | (5, 2) | (6, 2) | (7, 2) | (9, 2) | (23, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    match field {
                        1 | 2 => {
                            let unit = if field == 1 {
                                COMPACT_NODE_V4
                            } else {
                                COMPACT_NODE_V6
                            };
                            if b.len() % unit != 0 {
                                return Err(HelloError::BadEndpoint {
                                    len: b.len(),
                                    want: unit,
                                });
                            }
                            if field == 1 {
                                a.nodes4 = b.to_vec();
                            } else {
                                a.nodes6 = b.to_vec();
                            }
                        }
                        9 => {
                            if b.len() != 32 {
                                return Err(HelloError::BadEndpoint {
                                    len: b.len(),
                                    want: 32,
                                });
                            }
                            a.keys.push(b.to_vec());
                        }
                        23 => a.file_names.push(
                            core::str::from_utf8(b)
                                .map_err(|_| HelloError::Malformed)?
                                .to_owned(),
                        ),
                        5 => a.sources.push(b.to_vec()),
                        6 => a.files.push(b.to_vec()),
                        _ => a.notes.push(b.to_vec()),
                    }
                }
                // `results` and `sites` are proto3 `repeated uint32`: packed by default,
                // and a reader accepts the unpacked form too (§0: "a reader MUST accept
                // any valid encoding").
                (10, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let mut i = 0;
                    while i < b.len() {
                        let (v, m) = read_varint(&b[i..]).map_err(|_| HelloError::Malformed)?;
                        i += m;
                        a.results.push(StoreResult::from_u32(v as u32));
                    }
                }
                (10, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    a.results.push(StoreResult::from_u32(v as u32));
                }
                (12, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    let mut i = 0;
                    while i < b.len() {
                        let (v, m) = read_varint(&b[i..]).map_err(|_| HelloError::Malformed)?;
                        i += m;
                        a.sites.push(v as u32);
                    }
                }
                (12, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    a.sites.push(v as u32);
                }
                (3, 0) | (4, 0) | (8, 0) | (11, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    match field {
                        3 => a.responsible = v != 0,
                        4 => a.load = v as u32,
                        8 => a.more = v != 0,
                        _ => a.spill = v != 0,
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(a)
    }

    /// Serialise a `KadAnswer` in ascending field order, writing `results`/`sites` packed.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.nodes4.is_empty() {
            put_bytes(1, &self.nodes4, &mut out);
        }
        if !self.nodes6.is_empty() {
            put_bytes(2, &self.nodes6, &mut out);
        }
        if self.responsible {
            put_varint(3, 1, &mut out);
        }
        if self.load != 0 {
            put_varint(4, u64::from(self.load), &mut out);
        }
        for s in &self.sources {
            put_bytes(5, s, &mut out);
        }
        for f in &self.files {
            put_bytes(6, f, &mut out);
        }
        for n in &self.notes {
            put_bytes(7, n, &mut out);
        }
        if self.more {
            put_varint(8, 1, &mut out);
        }
        for k in &self.keys {
            put_bytes(9, k, &mut out);
        }
        if !self.results.is_empty() {
            let mut b = Vec::new();
            for r in &self.results {
                put_raw(u64::from(r.to_u32()), &mut b);
            }
            put_bytes(10, &b, &mut out);
        }
        if self.spill {
            put_varint(11, 1, &mut out);
        }
        if !self.sites.is_empty() {
            let mut b = Vec::new();
            for s in &self.sites {
                put_raw(u64::from(*s), &mut b);
            }
            put_bytes(12, &b, &mut out);
        }
        for n in &self.file_names {
            put_bytes(23, n.as_bytes(), &mut out);
        }
        out
    }
}

fn put_varint(field: u64, value: u64, out: &mut Vec<u8>) {
    put_key((field << 3) | 0, out);
    put_raw(value, out);
}

fn put_bytes(field: u64, value: &[u8], out: &mut Vec<u8>) {
    put_key((field << 3) | 2, out);
    put_raw(value.len() as u64, out);
    out.extend_from_slice(value);
}
