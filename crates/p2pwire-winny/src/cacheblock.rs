//! The key cache block — `CKey::mf_CKey_0110` (`71/CKey.cpp:651`), the artefact's only
//! per-key body that is written to a file and read back.
//!
//! ```text
//!  0..16   filler supplied by the caller (`rand()%256` in the reference)
//! 16..20   four bytes: `MD5calc` output, or `g_int_unk50X`, per `m_int_unk203`
//! 20..24   m_uint_unk13
//! 24..28   m_uint_unk204
//! 28..32   m_time_
//! 32..48   m_hash_tabun
//! 48..59   m_char11_nazo2
//! 59       written by nobody; stays zero
//! 60       m_int_lenOriginalFilename_
//! 61       m_bln_unk308
//! 62       m_int_lenOriginalFilename_, **again**
//! 63       m_bln_unk302
//! 64..     the name, 241 bytes then 11 more and an int when `m_bln_unk308`, else 256;
//!          then one availability byte per cache block (`mf_CKey_0190(i)`)
//! ```
//!
//! Two things in that layout are worth stating rather than tidying:
//!
//! * **Bytes 60 and 62 carry the same field.** `gbuf[60]` is set by `mf_CKey_0020` and
//!   `gbuf[62] = *((char *)&m_int_lenOriginalFilename_)` follows in the writer. Two
//!   adjacent offsets, one field, so one of them is dead weight — and the artefact never
//!   says which, so both are emitted and [`Header::len_b60`]/[`Header::len_b62`] can
//!   disagree without the codec losing anything.
//! * **The cipher's last stage is keyed by its own plaintext.** Twelve bytes at offset 20
//!   are copied *before* encryption (`memcpy(local_05, gbuf+20, 12)`), and after the
//!   first two stages they key everything from offset 64 on. That is only true when
//!   `m_int_unk203 == 6`; the other two branches have no third stage at all.
//!
//! The cipher itself is [`crate::Rc4`] under the three keys `"header"` (four bytes),
//! `"adsfu6"` (the rest), and that twelve-byte copy.

use crate::Rc4;

/// The fixed part of a cache block: sixty-four bytes, of which sixteen are filler.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Header {
    /// Four bytes at offset 16. `Some` is the `m_int_unk203 == 4` branch, whose content
    /// is an MD5; `None` is the counter form, which lives in [`Header::counter`].
    pub md5: Option<[u8; 4]>,
    /// The four bytes at offset 16 when they are a `g_int_unk50X` counter.
    pub counter: u32,
    /// `m_uint_unk13`.
    pub unk13: u32,
    /// `m_uint_unk204`.
    pub unk204: u32,
    /// `m_time_`.
    pub time: u32,
    /// `m_hash_tabun`.
    pub hash: [u8; 16],
    /// `m_char11_nazo2`, eleven bytes.
    pub nazo2: [u8; 11],
    /// The length byte at offset 60.
    pub len_b60: u8,
    /// `m_bln_unk308`, which selects the longer name form.
    pub port_zero: bool,
    /// The length byte at offset 62, which the artefact sets from the same field.
    pub len_b62: u8,
    /// `m_bln_unk302`.
    pub flag302: bool,
}

/// The cipher key for the bytes at offset 16.
pub const KEY_HEADER: &[u8] = b"header";
/// The cipher key for everything after offset 20 in the first two stages.
pub const KEY_BODY: &[u8] = b"adsfu6";

impl Header {
    /// The sixty-four-byte header, in the order `mf_CKey_0110` writes it.
    pub fn encode(&self, filler: &[u8; 16], _avail: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(64);
        out.extend_from_slice(filler);
        match self.md5 {
            Some(m) => out.extend_from_slice(&m),
            None => out.extend_from_slice(&self.counter.to_le_bytes()),
        }
        out.extend_from_slice(&self.unk13.to_le_bytes());
        out.extend_from_slice(&self.unk204.to_le_bytes());
        out.extend_from_slice(&self.time.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.extend_from_slice(&self.nazo2);
        out.push(0); // offset 59, which the writer never touches
        out.push(self.len_b60);
        out.push(u8::from(self.port_zero));
        out.push(self.len_b62);
        out.push(u8::from(self.flag302));
        out
    }

    /// Read the fixed part back.
    pub fn parse(bytes: &[u8]) -> Option<(Header, [u8; 16])> {
        if bytes.len() < 64 {
            return None;
        }
        let mut filler = [0u8; 16];
        filler.copy_from_slice(&bytes[..16]);
        let four = [bytes[16], bytes[17], bytes[18], bytes[19]];
        let counter = u32::from_le_bytes(four);
        let mut hash = [0u8; 16];
        hash.copy_from_slice(&bytes[32..48]);
        let mut nazo2 = [0u8; 11];
        nazo2.copy_from_slice(&bytes[48..59]);
        Some((
            Header {
                md5: None,
                counter,
                unk13: u32::from_le_bytes(bytes[20..24].try_into().unwrap()),
                unk204: u32::from_le_bytes(bytes[24..28].try_into().unwrap()),
                time: u32::from_le_bytes(bytes[28..32].try_into().unwrap()),
                hash,
                nazo2,
                len_b60: bytes[60],
                port_zero: bytes[61] != 0,
                len_b62: bytes[62],
                flag302: bytes[63] != 0,
            },
            filler,
        ))
    }
}

/// A whole cache block: the header, a name, and one availability byte per block.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CacheBlock {
    /// The fixed sixty-four bytes.
    pub header: Header,
    /// The sixteen bytes at offset 0.
    pub filler: [u8; 16],
    /// `m_sz_originalFilename_maybe_`, truncated to its field.
    pub name: Vec<u8>,
    /// The longer form's extra eleven bytes and word, used only when
    /// [`Header::port_zero`] is false.
    pub name_extension: Option<([u8; 11], u32)>,
    /// One byte per cache block, `mf_CKey_0190(i)`.
    pub avail: Vec<u8>,
}

impl CacheBlock {
    /// The block as `mf_CKey_0110` writes it: plaintext offsets, then [`Self::encrypt`].
    ///
    /// The two are separate because the writer's cipher is staged around the plaintext —
    /// see [`Self::encrypt`] — and a test that wants to inspect offsets must be able to
    /// ask for them before the bytes move.
    pub fn encode_plain(&self) -> Vec<u8> {
        let mut out = self.header.encode(&self.filler, &self.avail);
        if self.header.port_zero {
            // `memcpy(gbuf+64, m_sz_originalFilename_maybe__, 256)`
            let mut name = self.name.clone();
            name.resize(256, 0);
            out.extend_from_slice(&name[..256]);
        } else {
            // 241 bytes, then eleven, then an int, then the same name again at 256.
            let mut name = self.name.clone();
            name.resize(241, 0);
            out.extend_from_slice(&name[..241]);
            let (ext, word) = self.name_extension.unwrap_or(([0; 11], 0));
            out.extend_from_slice(&ext);
            out.extend_from_slice(&word.to_le_bytes());
            let mut again = self.name.clone();
            again.resize(256, 0);
            out.extend_from_slice(&again[..256]);
        }
        out.extend_from_slice(&self.avail);
        out
    }

    /// The block as it reaches the file: [`Self::encode_plain`] then the cipher.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = self.encode_plain();
        self.encrypt(&mut out);
        out
    }

    /// The staged cipher `mf_CKey_0110` applies in place, for `m_int_unk203 == 6`.
    ///
    /// Stage one keys the four bytes at offset 16, stage two the rest, and stage three
    /// everything from offset 64 — under the twelve plaintext bytes at offset 20, which
    /// must be copied before stage one runs.
    pub fn encrypt(&self, plain: &mut [u8]) {
        if plain.len() < 64 {
            return;
        }
        let mut key = [0u8; 12];
        key.copy_from_slice(&plain[20..32]);
        let mut rc4 = Rc4::new(KEY_HEADER);
        rc4.apply(&mut plain[16..20]);
        // Stage two covers **44 bytes**, `crypter(gbuf+20, 44)` — offsets 20..64 and
        // not a byte further. Reaching past it double-encrypts the tail, which is how
        // this was written first.
        let mut rc4 = Rc4::new(KEY_BODY);
        rc4.apply(&mut plain[20..64]);
        if plain.len() > 64 {
            let mut rc4 = Rc4::new(&key);
            rc4.apply(&mut plain[64..]);
        }
    }
}
