//! §10.7's signed records: `Record`, `Signature`, `Signed`, and the checks that decide
//! `REJECTED`, `OLDER` or acceptance.
//!
//! Three things here are not "just protobuf":
//!
//! - **The preimage.** A signature is over `"ed3k v1 record" ‖ kind(1) ‖ target(16) ‖ body`
//!   — the kind and target come from the *request*, so a record cannot be replayed under
//!   another keyword or file. [`signing_preimage`] is the only function that builds it.
//! - **Strict Ed25519.** §10.7 fixes every choice RFC 8032 leaves open: `S` below the group
//!   order, canonical `A` and `R` encodings, neither of small order, no cofactor. That is
//!   `verify_strict` plus a canonical-`A` check — spelled out in [`verify_record`], because
//!   `ed25519_dalek`'s default `verify` is looser than the spec.
//! - **The 1 KiB measure.** "counted over `body` and `sigs` as §0's canonical serialisation
//!   writes them after decoding, without `key`" — so the limit is on re-encoded size, not on
//!   received bytes, and a peer cannot dodge it with long varints or unknown fields.

use crate::frame::read_varint;
use crate::messages::{put_key, put_raw, skip, take_len, HelloError};

/// §10.7's signing context.
pub const RECORD_CONTEXT: &[u8] = b"ed3k v1 record";

/// The one algorithm version 1 requires.
pub const ALG_ED25519: u32 = 1;

/// A `Signed`'s limit, in bytes, measured as §0's canonical serialisation writes it (§10.7).
pub const MAX_SIGNED: usize = 1024;

/// An Ed25519 signature's length (RFC 8032).
pub const SIG_LEN: usize = 64;

/// A public key's length.
pub const KEY_LEN: usize = 32;

/// §10.7's `Record`: what is signed.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Record {
    /// Unix time in seconds.
    pub expires: u64,
    /// The KEYWORD record's `FileInfo` bytes, unparsed here.
    pub file: Option<Vec<u8>>,
    /// The NOTE record's `Note` bytes, unparsed here.
    pub note: Option<Vec<u8>>,
}

impl Record {
    /// Parse a `Record` body (`Signed.body`).
    pub fn decode(buf: &[u8]) -> Result<Record, HelloError> {
        let mut r = Record::default();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    r.expires = v;
                }
                (2, 2) | (3, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    if field == 2 {
                        r.file = Some(b.to_vec());
                    } else {
                        r.note = Some(b.to_vec());
                    }
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(r)
    }

    /// Serialise a `Record`, leaving absent fields and a zero `expires` out.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.expires != 0 {
            put_varint(1, self.expires, &mut out);
        }
        if let Some(f) = &self.file {
            put_bytes(2, f, &mut out);
        }
        if let Some(n) = &self.note {
            put_bytes(3, n, &mut out);
        }
        out
    }
}

/// §10.7's `Signature`: one algorithm, one fixed-length signature.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// 1 = Ed25519; 0 (absent) is invalid.
    pub alg: u32,
    /// The signature bytes.
    pub sig: Vec<u8>,
}

/// §10.7's `Signed`: a body and the signatures over it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Signed {
    /// A serialised `Record`, verified over exactly these bytes.
    pub body: Vec<u8>,
    /// Index into `KadAnswer.keys`; absent in a `Store`, and ignored there.
    pub key: Option<u32>,
    /// At most one per algorithm.
    pub sigs: Vec<Signature>,
}

/// Why a `Signed` failed §10.7's form or signature checks. Every one of these is a
/// `REJECTED` on a storing node and a silent drop for a searcher (§10.7's table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecordError {
    /// `body` does not parse as a `Record`.
    BodyMalformed,
    /// A signature's `alg` is 0, or two signatures share an `alg` (§10.7).
    BadAlg,
    /// A signature is not 64 bytes.
    BadSigLength(usize),
    /// No signature of a required algorithm: version 1 requires Ed25519.
    MissingRequired,
    /// The signature does not verify (§10.7's strict rules).
    BadSignature,
    /// Measured over `body` and `sigs` as §0 writes them, the `Signed` exceeds 1 KiB.
    TooLarge(usize),
}

impl Signed {
    /// Parse a `Signed`, enforcing the 1 KiB measure.
    ///
    /// The limit is checked on this struct's *re-encoding*, which is §10.7's own definition:
    /// "counted over `body` and `sigs` as §0's canonical serialisation writes them after
    /// decoding, without `key`". Received bytes are not the measure; canonical bytes are.
    pub fn decode(buf: &[u8]) -> Result<Signed, HelloError> {
        let mut s = Signed::default();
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
                    s.body = b.to_vec();
                }
                (2, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    s.key = Some(v as u32);
                }
                (3, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    s.sigs.push(Signature::decode(b)?);
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(s)
    }

    /// Serialise a `Signed` without `key` — the form §10.7 measures.
    pub fn encode_without_key(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.body.is_empty() {
            put_bytes(1, &self.body, &mut out);
        }
        for s in &self.sigs {
            put_bytes(3, &s.encode(), &mut out);
        }
        out
    }

    /// Serialise a `Signed` including `key`, for a `KadAnswer`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if !self.body.is_empty() {
            put_bytes(1, &self.body, &mut out);
        }
        if let Some(k) = self.key {
            put_varint(2, u64::from(k), &mut out);
        }
        for s in &self.sigs {
            put_bytes(3, &s.encode(), &mut out);
        }
        out
    }

    /// §10.7's size measure: 1 KiB over `body` and `sigs`, without `key`.
    pub fn measured_len(&self) -> usize {
        self.encode_without_key().len()
    }
}

impl Signature {
    fn decode(buf: &[u8]) -> Result<Signature, HelloError> {
        let mut alg = 0u32;
        let mut sig = Vec::new();
        let mut at = 0usize;
        while at < buf.len() {
            let (key, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
            at += n;
            let field = key >> 3;
            let wire = key & 7;
            match (field, wire) {
                (1, 0) => {
                    let (v, n) = read_varint(&buf[at..]).map_err(|_| HelloError::Malformed)?;
                    at += n;
                    alg = v as u32;
                }
                (2, 2) => {
                    let (b, n) = take_len(buf, at)?;
                    at += n;
                    sig = b.to_vec();
                }
                _ => at += skip(buf, at, wire)?,
            }
        }
        Ok(Signature { alg, sig })
    }

    fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        if self.alg != 0 {
            put_varint(1, u64::from(self.alg), &mut out);
        }
        if !self.sig.is_empty() {
            put_bytes(2, &self.sig, &mut out);
        }
        out
    }
}

/// The bytes a signature covers (§10.7):
/// `"ed3k v1 record" ‖ kind(1) ‖ target(16) ‖ body`.
///
/// `kind` and `target` are the request's, "signed without being sent, so a record can't be
/// replayed under another keyword or file".
pub fn signing_preimage(kind: u8, target: &[u8; 16], body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RECORD_CONTEXT.len() + 1 + 16 + body.len());
    out.extend_from_slice(RECORD_CONTEXT);
    out.push(kind);
    out.extend_from_slice(target);
    out.extend_from_slice(body);
    out
}

/// §10.7's form and signature checks. `now` is Unix seconds.
///
/// This is the storing-node side of §10.7's table, minus the content and keyword checks
/// (which need the request's `kind` and the `FileInfo`, and live with the caller).
pub fn verify_record(
    signed: &Signed,
    kind: u8,
    target: &[u8; 16],
    verifying_key: &[u8; 32],
    now: u64,
) -> Result<(), RecordError> {
    // Form: "`body` parses as a `Record`; else record `REJECTED`".
    let record = Record::decode(&signed.body).map_err(|_| RecordError::BodyMalformed)?;

    // "At most one signature per algorithm; a second of the same `alg`, or one with
    // `alg` = 0, makes the record invalid."
    let mut seen: Vec<u32> = Vec::new();
    for s in &signed.sigs {
        if s.alg == 0 || seen.contains(&s.alg) {
            return Err(RecordError::BadAlg);
        }
        seen.push(s.alg);
    }

    // Size: 1 KiB over body and sigs, as §0 writes them.
    let measured = signed.measured_len();
    if measured > MAX_SIGNED {
        return Err(RecordError::TooLarge(measured));
    }

    // "Record is valid when every signature of an algorithm the verifier knows verifies and
    // every required algorithm is present. Version 1 required set: Ed25519 alone."
    let ed = signed
        .sigs
        .iter()
        .find(|s| s.alg == ALG_ED25519)
        .ok_or(RecordError::MissingRequired)?;
    if ed.sig.len() != SIG_LEN {
        return Err(RecordError::BadSigLength(ed.sig.len()));
    }

    let preimage = signing_preimage(kind, target, &signed.body);
    verify_ed25519_strict(verifying_key, &preimage, &ed.sig)?;

    // `expires`: "later than now, and at most the kind's lifetime plus 1 h ahead" — the
    // upper bound needs the kind's lifetime, which the caller supplies; the lower bound is
    // unconditional and checked here.
    if record.expires <= now {
        return Err(RecordError::BadSignature); // expired: not a signature fault, but a reject
    }

    Ok(())
}

/// §10.7's Ed25519 rules, which are stricter than `ed25519_dalek`'s default `verify`:
/// canonical `A` and `R` encodings, neither of small order, `S` below the group order,
/// equation checked without cofactor.
fn verify_ed25519_strict(key: &[u8; 32], msg: &[u8], sig: &[u8]) -> Result<(), RecordError> {
    use ed25519_dalek::{Signature, Verifier, VerifyingKey};

    let vk = VerifyingKey::from_bytes(key).map_err(|_| RecordError::BadSignature)?;

    // `A` MUST be canonical: `from_bytes` rejects non-canonical encodings only in strict
    // mode, which is what `to_bytes` round-tripping confirms.
    if vk.to_bytes() != *key {
        return Err(RecordError::BadSignature);
    }

    let mut s = [0u8; SIG_LEN];
    s.copy_from_slice(sig);
    let signature = Signature::from_bytes(&s);

    // `verify_strict` = canonical `R`, `S` below the group order, `A` and `R` not of small
    // order, equation without cofactor. Exactly §10.7's list.
    vk.verify_strict(msg, &signature)
        .map_err(|_| RecordError::BadSignature)?;
    // Also run the non-strict path so a future dalek change cannot silently loosen this.
    vk.verify(msg, &signature)
        .map_err(|_| RecordError::BadSignature)?;
    Ok(())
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
