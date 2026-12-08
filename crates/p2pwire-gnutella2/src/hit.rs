//! `QH2` — the query-hit body.
//!
//! A `QH2` is a compound packet whose children are `H` hit descriptors, one per
//! file. Each `H` is itself compound, and its body is a sequence of the children
//! below. Shareaza's `CQueryHit::ReadG2Packet` (`QueryHit.cpp:1297`) reads one
//! descriptor; `CLocalSearch::AddHitG2` (`LocalSearch.cpp:436`) writes one.
//!
//! Three rules from those two functions shape this module:
//!
//! * **Unknown children are skipped, not refused.** The reader's `default:` arm
//!   logs and jumps to the child's end. A crate that rejected them could not talk
//!   to a Shareaza that sends an extension.
//! * **A digest may be longer than its name needs.** The reader tests
//!   `nPacket >= 20` for `sha1` and then reads exactly 20 bytes, ignoring the
//!   rest, so length is a minimum and trailing bytes are dropped.
//! * **A hit with no URN is not a hit.** The reader ends with
//!   `if ( ! HasHash() ) AfxThrowUserException()`.
//!
//! The child names are Shareaza's, and several are not the obvious abbreviation:
//! `SZ` for size, `ID` for object id, `PART` for partial, `PVU` for preview URL,
//! `COLLECT` for collection.

use crate::{G2Error, Packet};

/// A digest carried in a `URN` child.
///
/// Shareaza both writes and accepts several, and a single hit may carry more than
/// one — the writer emits a `bp` or `ttr` or `sha1` digest, then `ed2k`, then
/// `btih`, then `md5`, each as its own `URN` child when the file has that hash.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Hash {
    /// `sha1\0` + 20 bytes.
    Sha1 {
        /// The 20-byte SHA-1.
        sha1: [u8; 20],
    },
    /// `ttr\0` + 24 bytes. Shareaza also accepts the name `tree:tiger/`.
    Tiger {
        /// The 24-byte Tiger Tree root.
        tiger: [u8; 24],
    },
    /// `bp\0` + 20 + 24 bytes, SHA-1 first. Shareaza also accepts the name
    /// `bitprint`.
    BitPrint {
        /// The 20-byte SHA-1, written first.
        sha1: [u8; 20],
        /// The 24-byte Tiger Tree root, written second.
        tiger: [u8; 24],
    },
    /// `ed2k\0` + 16 bytes.
    Ed2k {
        /// The 16-byte eD2K hash.
        ed2k: [u8; 16],
    },
    /// `btih\0` + 20 bytes.
    Btih {
        /// The 20-byte BitTorrent info hash.
        btih: [u8; 20],
    },
    /// `md5\0` + 16 bytes.
    Md5 {
        /// The 16-byte MD5.
        md5: [u8; 16],
    },
}

impl Hash {
    /// The name Shareaza writes for this digest. `BitPrint` is written as `bp` and
    /// `Tiger` as `ttr`, which are the short forms, not the long ones it accepts.
    pub fn wire_name(&self) -> &'static str {
        match self {
            Hash::Sha1 { .. } => "sha1",
            Hash::Tiger { .. } => "ttr",
            Hash::BitPrint { .. } => "bp",
            Hash::Ed2k { .. } => "ed2k",
            Hash::Btih { .. } => "btih",
            Hash::Md5 { .. } => "md5",
        }
    }

    /// The digest bytes, without the name or its terminator.
    pub fn digest(&self) -> Vec<u8> {
        match self {
            Hash::Sha1 { sha1 } => sha1.to_vec(),
            Hash::Tiger { tiger } => tiger.to_vec(),
            Hash::BitPrint { sha1, tiger } => {
                let mut v = sha1.to_vec();
                v.extend_from_slice(tiger);
                v
            }
            Hash::Ed2k { ed2k } => ed2k.to_vec(),
            Hash::Btih { btih } => btih.to_vec(),
            Hash::Md5 { md5 } => md5.to_vec(),
        }
    }

    /// The body of a `URN` child: the name, a NUL, then the digest.
    pub fn to_body(&self) -> Vec<u8> {
        let mut v = self.wire_name().as_bytes().to_vec();
        v.push(0);
        v.extend_from_slice(&self.digest());
        v
    }

    /// Decode a `URN` child's body.
    ///
    /// The name must be NUL-terminated inside the body: the reader's
    /// `ReadString(nPacket)` reports a string as long as its whole budget when it
    /// finds no NUL, and Shareaza then throws `"Got malformed URN"`.
    ///
    /// Digest length is a **minimum**, mirroring `nPacket >= 20` style checks, so
    /// trailing bytes are dropped rather than refused.
    pub fn from_body(body: &[u8]) -> Result<Hash, G2Error> {
        let Some(nul) = body.iter().position(|&b| b == 0) else {
            return Err(G2Error::BadUrn(format!(
                "name {:?} is not NUL-terminated inside its {} bytes",
                String::from_utf8_lossy(body),
                body.len()
            )));
        };
        let name = &body[..nul];
        let d = &body[nul + 1..];

        let need = |n: usize| -> Result<(), G2Error> {
            if d.len() < n {
                Err(G2Error::BadUrn(format!(
                    "{} digest is {} bytes, needs at least {n}",
                    String::from_utf8_lossy(name),
                    d.len()
                )))
            } else {
                Ok(())
            }
        };
        let arr20 = |o: usize| -> [u8; 20] { d[o..o + 20].try_into().unwrap() };
        let arr24 = |o: usize| -> [u8; 24] { d[o..o + 24].try_into().unwrap() };
        let arr16 = |o: usize| -> [u8; 16] { d[o..o + 16].try_into().unwrap() };

        match name {
            b"sha1" => {
                need(20)?;
                Ok(Hash::Sha1 { sha1: arr20(0) })
            }
            // The reader accepts both spellings for the same digest.
            b"ttr" | b"tree:tiger/" => {
                need(24)?;
                Ok(Hash::Tiger { tiger: arr24(0) })
            }
            b"bp" | b"bitprint" => {
                need(44)?;
                Ok(Hash::BitPrint {
                    sha1: arr20(0),
                    tiger: arr24(20),
                })
            }
            b"ed2k" => {
                need(16)?;
                Ok(Hash::Ed2k { ed2k: arr16(0) })
            }
            b"btih" => {
                need(20)?;
                Ok(Hash::Btih { btih: arr20(0) })
            }
            b"md5" => {
                need(16)?;
                Ok(Hash::Md5 { md5: arr16(0) })
            }
            other => Err(G2Error::BadUrn(
                String::from_utf8_lossy(other).into_owned(),
            )),
        }
    }
}

/// One file in a query hit: the contents of a single `H` descriptor.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Hit {
    /// The file's primary digest. Required: a descriptor without one is refused.
    pub hash: Hash,
    /// Further digests for the same file, written after the primary one.
    pub extra_hashes: Vec<Hash>,
    /// `/DN`, the file name.
    pub name: Option<String>,
    /// The size, from `/DN`'s four-byte prefix or from `/SZ`.
    pub size: Option<u64>,
    /// `/URL`, when the hit carries one.
    pub url: Option<String>,
    /// `/URL` with a zero-length body: resolve the download address from the
    /// peer that relayed the hit. This is a flag, not `Some("")`.
    pub resolve_url: bool,
    /// `/G`, clamped to `0..=7` on read exactly as Shareaza clamps it.
    pub group: Option<u8>,
    /// `/ID`, the object identifier.
    pub index: Option<u32>,
    /// `/CSC`, summed across every occurrence in the descriptor.
    pub hit_sources: u16,
    /// `/PART`, the partial-content tag.
    pub partial: Option<u32>,
    /// `/COLLECT`: the file is a collection.
    pub collection: bool,
    /// `/BOGUS`: Shareaza marks a hit it distrusts.
    pub bogus: bool,
    /// `/PVU` present at all.
    pub preview: bool,
    /// `/PVU`'s URL, when it carried one rather than only flagging a preview.
    pub preview_url: Option<String>,
    /// Whether the packet this hit lives in has the big-endian flag, which decides
    /// the byte order of an eight-byte `/SZ`. Shareaza's `WriteInt64` reverses only
    /// when `m_bBigEndian` is set, so the default is little-endian and a 4 GiB+ file
    /// on an unflagged hit carries a little-endian size.
    pub big_endian: bool,
}

impl Default for Hash {
    fn default() -> Hash {
        Hash::Sha1 { sha1: [0; 20] }
    }
}

impl Hit {
    /// Decode one `H` descriptor.
    pub fn from_descriptor(packet: &Packet) -> Result<Hit, G2Error> {
        let mut hit = Hit::default();
        let mut primary: Option<Hash> = None;

        for child in &packet.children {
            match child.name.as_slice() {
                b"URN" => {
                    let h = Hash::from_body(&child.payload)?;
                    if primary.is_none() {
                        primary = Some(h);
                    } else {
                        hit.extra_hashes.push(h);
                    }
                }
                b"DN" => {
                    // `if ( m_bSize ) { name = ... } else if ( nPacket > 4 ) { size; name }`
                    if hit.size.is_some() {
                        hit.name = Some(utf8(&child.payload));
                    } else if child.payload.len() > 4 {
                        let mut s = [0u8; 4];
                        s.copy_from_slice(&child.payload[..4]);
                        hit.size = Some(u32::from_be_bytes(s) as u64);
                        hit.name = Some(utf8(&child.payload[4..]));
                    } else {
                        return Err(G2Error::BodyTooShort {
                            what: "QH2/H/DN",
                            want: 5,
                            got: child.payload.len(),
                        });
                    }
                }
                b"SZ" => {
                    // Four bytes is read big-endian unconditionally; eight bytes is
                    // read in the packet's own endianness.
                    hit.size = Some(match child.payload.len() {
                        4 => {
                            let mut s = [0u8; 4];
                            s.copy_from_slice(&child.payload);
                            u32::from_be_bytes(s) as u64
                        }
                        8 => {
                            let mut s = [0u8; 8];
                            s.copy_from_slice(&child.payload);
                            // ReadInt64 honours the flag of the packet that carries
                            // the bytes, and WritePacket copies the parent's flag into
                            // every child, so in practice this is the descriptor's.
                            if child.big_endian || packet.big_endian {
                                u64::from_be_bytes(s)
                            } else {
                                u64::from_le_bytes(s)
                            }
                        }
                        n => {
                            return Err(G2Error::BodyTooShort {
                                what: "QH2/H/SZ",
                                want: 4,
                                got: n,
                            })
                        }
                    });
                }
                b"URL" => {
                    if child.payload.is_empty() {
                        hit.resolve_url = true;
                    } else {
                        hit.url = Some(utf8(&child.payload));
                    }
                }
                b"ID" => hit.index = Some(be32(&child.payload, "QH2/H/ID")?),
                b"CSC" => {
                    let b = &child.payload;
                    if b.len() < 2 {
                        return Err(G2Error::BodyTooShort {
                            what: "QH2/H/CSC",
                            want: 2,
                            got: b.len(),
                        });
                    }
                    let mut s = [0u8; 2];
                    s.copy_from_slice(&b[..2]);
                    hit.hit_sources = hit.hit_sources.wrapping_add(u16::from_be_bytes(s));
                }
                b"PART" => hit.partial = Some(be32(&child.payload, "QH2/H/PART")?),
                b"COLLECT" => hit.collection = true,
                b"BOGUS" => hit.bogus = true,
                b"PVU" => {
                    hit.preview = true;
                    if !child.payload.is_empty() {
                        hit.preview_url = Some(utf8(&child.payload));
                    }
                }
                b"G" => {
                    if child.payload.is_empty() {
                        return Err(G2Error::BodyTooShort {
                            what: "QH2/H/G",
                            want: 1,
                            got: 0,
                        });
                    }
                    hit.group = Some(child.payload[0].min(7));
                }
                // `COM` and `MD` are XML, and Shareaza only uses them for metadata and
                // ratings. Anything else is an extension and the reader skips it.
                _ => {}
            }
        }

        match primary {
            Some(h) => hit.hash = h,
            None => return Err(G2Error::HitWithoutHash),
        }
        Ok(hit)
    }

    /// Encode this hit as an `H` descriptor.
    ///
    /// Field order follows `AddHitG2`: digests, then the name and size, then the
    /// collection flag, then the URL. The size goes in `/DN`'s four-byte prefix
    /// while it fits in 32 bits and moves to an eight-byte `/SZ` above that, which
    /// leaves `/DN` carrying only the name.
    pub fn to_descriptor(&self) -> Result<Packet, G2Error> {
        if let Some(g) = self.group {
            if g > 7 {
                return Err(G2Error::BadGroup(g));
            }
        }
        for s in [&self.name, &self.url].into_iter().flatten() {
            if s.contains('\0') {
                return Err(G2Error::BadName(s.clone()));
            }
        }

        let mut p = Packet::new("H");
        p.big_endian = self.big_endian;
        p = p.child(Packet::with_payload("URN", self.hash.to_body()));
        for h in &self.extra_hashes {
            p = p.child(Packet::with_payload("URN", h.to_body()));
        }

        if let Some(size) = self.size {
            let name = self.name.clone().unwrap_or_default().into_bytes();
            if size <= u32::MAX as u64 && self.name.is_some() {
                let mut body = (size as u32).to_be_bytes().to_vec();
                body.extend_from_slice(&name);
                p = p.child(Packet::with_payload("DN", body));
            } else {
                let sz = if self.big_endian {
                    size.to_be_bytes()
                } else {
                    size.to_le_bytes()
                };
                p = p.child(Packet::with_payload("SZ", sz.to_vec()));
                if self.name.is_some() {
                    p = p.child(Packet::with_payload("DN", name));
                }
            }
        } else if let Some(name) = &self.name {
            p = p.child(Packet::with_payload("DN", name.as_bytes().to_vec()));
        }

        if let Some(g) = self.group {
            p = p.child(Packet::with_payload("G", vec![g]));
        }
        if let Some(i) = self.index {
            p = p.child(Packet::with_payload("ID", i.to_be_bytes().to_vec()));
        }
        if self.hit_sources != 0 {
            p = p.child(Packet::with_payload(
                "CSC",
                self.hit_sources.to_be_bytes().to_vec(),
            ));
        }
        if let Some(part) = self.partial {
            p = p.child(Packet::with_payload("PART", part.to_be_bytes().to_vec()));
        }
        if self.collection {
            p = p.child(Packet::new("COLLECT"));
        }
        if self.bogus {
            p = p.child(Packet::new("BOGUS"));
        }
        if self.preview {
            p = p.child(Packet::with_payload(
                "PVU",
                self.preview_url.clone().unwrap_or_default().into_bytes(),
            ));
        }
        if let Some(url) = &self.url {
            p = p.child(Packet::with_payload("URL", url.as_bytes().to_vec()));
        } else if self.resolve_url {
            p = p.child(Packet::new("URL"));
        }
        Ok(p)
    }
}

/// A whole `QH2` packet: the set of hits one peer returned.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct QueryHit {
    /// Every `/H` descriptor in the packet, in wire order.
    pub hits: Vec<Hit>,
    /// Whether the `QH2` packet has the big-endian flag. Shareaza sets every
    /// child's flag from the packet it is written into, so this overrides each
    /// hit's own field when encoding.
    pub big_endian: bool,
}

impl QueryHit {
    /// Decode a `QH2` packet.
    pub fn from_packet(packet: &Packet) -> Result<QueryHit, G2Error> {
        if packet.name != b"QH2" {
            return Err(G2Error::BadName(
                String::from_utf8_lossy(&packet.name).into_owned(),
            ));
        }
        let mut q = QueryHit::default();
        for child in &packet.children {
            if child.name == b"H" {
                q.hits.push(Hit::from_descriptor(child)?);
            }
        }
        Ok(q)
    }

    /// Encode as a `QH2` packet of `H` descriptors.
    pub fn to_packet(&self) -> Result<Packet, G2Error> {
        let mut p = Packet::new("QH2");
        p.big_endian = self.big_endian;
        for hit in &self.hits {
            let mut d = hit.to_descriptor()?;
            d.big_endian = self.big_endian;
            p = p.child(d);
        }
        Ok(p)
    }
}

fn utf8(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

fn be32(b: &[u8], what: &'static str) -> Result<u32, G2Error> {
    if b.len() < 4 {
        return Err(G2Error::BodyTooShort {
            what,
            want: 4,
            got: b.len(),
        });
    }
    let mut s = [0u8; 4];
    s.copy_from_slice(&b[..4]);
    Ok(u32::from_be_bytes(s))
}
