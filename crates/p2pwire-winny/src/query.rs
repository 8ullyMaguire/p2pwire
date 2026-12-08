//! The query body, as `CQuery::mf_CQuery_0080` reads it (`71/CQuery.cpp`).
//!
//! The reader walks a byte buffer with explicit widths, so **its sequence is the wire
//! layout**. `CKey.h`'s `//fr  20  16` offsets are not: they are the memory offsets of
//! a 32-bit reimplementation, and a struct laid out in memory says nothing about the
//! order its fields reach the network in. Only the walk is evidence.
//!
//! ## What the walk does that a tidy format would not
//!
//! * It skips the first byte without storing it.
//! * It reads a filename as a one-byte length followed by **`len + 2`** bytes: the
//!   writer emitted the string, its NUL, and one more byte, and the reader copies both.
//!   Consuming `len + 1` shifts every following field by one.
//! * It caps the second short field at eleven bytes on read.
//! * Peer addresses arrive with their *last* three octets XORed with `94` (`'^'`),
//!   because `ny_addrcrypter` (`def.h:43`) leaves `b1` plain and masks `b2`..`b4`.

use crate::WinnyError;

/// The mask `ny_addrcrypter` applies to a peer address: `94`, which is `'^'`.
pub const ADDRESS_MASK: u8 = 94;

/// The tag `mf_CQuery_0070` writes in byte zero: `arg_0[0]=13;`.
pub const QUERY_TAG: u8 = 13;

/// A key record whose `m_flg_unk12` is above this is stale and is not written:
/// `if (*(unsigned char *)&local_06->m_flg_unk12 > 4) continue;`.
pub const KEEP_MAX_FLAG12: u8 = 4;

/// Mask or unmask an address; the operation is its own inverse.
///
/// `def.h:43` is the definition, and it leaves `b1` alone:
/// `(dest)->b2=(src).b2^94; (dest)->b3=(src).b3^94; (dest)->b4=(src).b4^94;`
/// `ny_addrset` fixes the order as b1,b2,b3,b4, so the **first** octet travels plain and
/// the other three are masked. `mf_CQuery_0030` and `mf_CMainControl_0880` both apply
/// exactly those three assignments.
pub fn masked_addr(addr: [u8; 4]) -> [u8; 4] {
    [
        addr[0],
        addr[1] ^ ADDRESS_MASK,
        addr[2] ^ ADDRESS_MASK,
        addr[3] ^ ADDRESS_MASK,
    ]
}

/// One `CHostHeader`: an address and a word the decompilation does not name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HostEntry {
    /// Four address bytes.
    pub addr: [u8; 4],
    /// `m__unknown_000`, read as a 16-bit value.
    pub unk: u16,
}

/// One `CKeyHeader`: a cached key, where it was heard, and when.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct KeyEntry {
    /// `m_ipaddr_tabun1`, masked by [`masked_addr`].
    pub addr1: [u8; 4],
    /// `m_port_tabun1`.
    pub port1: u16,
    /// `m_ipaddr_tabun2`, masked.
    pub addr2: [u8; 4],
    /// `m_port_tabun2`.
    pub port2: u16,
    /// `m_uint_unk0_`.
    pub unk0: u32,
    /// `m_hash_kamo`, the sixteen-byte key.
    pub hash: [u8; 16],
    /// `m_sz_filename_`, whose field costs its length plus two.
    pub filename: Vec<u8>,
    /// `m_char12_unk1_`, always eleven bytes.
    pub unk1: [u8; 11],
    /// `m_char12_unk2_`, at most eleven bytes; longer input is truncated on read.
    pub unk2: Vec<u8>,
    /// `m_int_unk10`.
    pub unk10: u16,
    /// `m_int_unk11`.
    pub unk11: u32,
    /// `m__unknown_000`, a timestamp.
    pub time: u32,
    /// `m__unknown_002`.
    pub flag002: bool,
    /// `m_flg_unk12`, a counter rather than a flag: a record above
    /// [`KEEP_MAX_FLAG12`] is dropped from the body.
    pub flag12: u8,
    /// The form `mf_CQuery_0070` emits when it relays: an address and port, then six
    /// zero bytes where the second address and its port would be. Twelve bytes either
    /// way, so the two forms are told apart by value, never by length.
    pub indirect: bool,
}

/// A query body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// The byte the reader skips. `mf_CQuery_0070` writes a constant [`QUERY_TAG`]
    /// here, and [`Query::default`] therefore starts with one; a relay re-emits whatever
    /// arrived rather than re-deriving it.
    pub lead: u8,
    /// The first flag byte.
    pub unk02: bool,
    /// The second flag byte.
    pub unk01: bool,
    /// The third flag byte.
    pub unk03: bool,
    /// The fourth flag byte, which `mf_CQuery_0030` sets for a BBS query.
    pub bbs: bool,
    /// `m_int_unk2`.
    pub unk2: u32,
    /// `m_sz_filename__`, the search text. Costs `len + 2` bytes on the wire.
    pub filename: Vec<u8>,
    /// `m_uchar16_unk1`, eleven bytes.
    pub unk1: [u8; 11],
    /// `m_vectorCHostHeader_`.
    pub hosts: Vec<HostEntry>,
    /// `m_vectorCKeyHeader_`.
    pub keys: Vec<KeyEntry>,
}

impl KeyEntry {
    /// Whether this record carries a relayed address rather than two of its own.
    pub fn is_indirect(&self) -> bool {
        self.indirect || (self.addr2 == [0; 4] && self.port2 == 0)
    }

    /// The record as `mf_CQuery_0070` writes it, without the enclosing counts.
    pub fn encode_key_record(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&self.addr1);
        out.extend_from_slice(&self.port1.to_le_bytes());
        if self.indirect {
            // `memset(arg_0 + local_00, 0, 6);`
            out.extend_from_slice(&[0; 6]);
        } else {
            out.extend_from_slice(&self.addr2);
            out.extend_from_slice(&self.port2.to_le_bytes());
        }
        out.extend_from_slice(&self.unk0.to_le_bytes());
        out.extend_from_slice(&self.hash);
        out.push(self.filename.len().min(255) as u8);
        out.extend_from_slice(&self.filename[..self.filename.len().min(255)]);
        // The key filename is `memcpy(..., local_08 + 2)` — the form the reader wants.
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.unk1);
        let n = self.unk2.len().min(11);
        out.push(n as u8);
        out.extend_from_slice(&self.unk2[..n]);
        out.extend_from_slice(&self.unk10.to_le_bytes());
        out.extend_from_slice(&self.unk11.to_le_bytes());
        out.extend_from_slice(&self.time.to_le_bytes());
        out.push(u8::from(self.flag002));
        out.push(self.flag12);
        out
    }
}

impl Default for Query {
    fn default() -> Query {
        Query {
            lead: QUERY_TAG,
            unk02: false,
            unk01: false,
            unk03: false,
            bbs: false,
            unk2: 0,
            filename: Vec::new(),
            unk1: [0; 11],
            hosts: Vec::new(),
            keys: Vec::new(),
        }
    }
}

struct Cursor<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Cursor<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WinnyError> {
        if self.at + n > self.buf.len() {
            return Err(WinnyError::Truncated {
                need: n,
                got: self.buf.len().saturating_sub(self.at),
            });
        }
        let out = &self.buf[self.at..self.at + n];
        self.at += n;
        Ok(out)
    }

    fn u8(&mut self) -> Result<u8, WinnyError> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, WinnyError> {
        Ok(u16::from_le_bytes(self.take(2)?.try_into().unwrap()))
    }

    fn u32(&mut self) -> Result<u32, WinnyError> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn addr(&mut self) -> Result<[u8; 4], WinnyError> {
        Ok(self.take(4)?.try_into().unwrap())
    }

    fn bytes(&mut self, n: usize) -> Result<Vec<u8>, WinnyError> {
        Ok(self.take(n)?.to_vec())
    }
}

impl Query {
    /// Read a query body, returning it and how many bytes it took.
    pub fn parse(buf: &[u8]) -> Result<(Query, usize), WinnyError> {
        let mut c = Cursor { buf, at: 0 };
        let lead = c.u8()?;
        let unk02 = c.u8()? != 0;
        let unk01 = c.u8()? != 0;
        let unk03 = c.u8()? != 0;
        let bbs = c.u8()? != 0;
        let unk2 = c.u32()?;

        // `memcpy(..., filenamelen + 2)` and `arg_0 += 2 + filenamelen`.
        let name_len = c.u8()? as usize;
        let raw = c.bytes(name_len + 2)?;
        let filename = raw[..name_len].to_vec();

        let unk1: [u8; 11] = c.take(11)?.try_into().unwrap();

        let host_count = c.u8()? as usize;
        let mut hosts = Vec::with_capacity(host_count);
        for _ in 0..host_count {
            hosts.push(HostEntry {
                addr: c.addr()?,
                unk: c.u16()?,
            });
        }

        let key_count = c.u16()? as usize;
        let mut keys = Vec::with_capacity(key_count);
        for _ in 0..key_count {
            let addr1 = c.addr()?;
            let port1 = c.u16()?;
            let addr2 = c.addr()?;
            let port2 = c.u16()?;
            let unk0 = c.u32()?;
            let hash: [u8; 16] = c.take(16)?.try_into().unwrap();
            let kname_len = c.u8()? as usize;
            let kraw = c.bytes(kname_len + 2)?;
            let kname = kraw[..kname_len].to_vec();
            let unk1: [u8; 11] = c.take(11)?.try_into().unwrap();
            // `local_04 = *arg_0; if ( local_04 > 11 ) local_04 = 11;`
            let n = (c.u8()? as usize).min(11);
            let unk2 = c.bytes(n)?;
            keys.push(KeyEntry {
                addr1,
                port1,
                addr2,
                port2,
                unk0,
                hash,
                filename: kname,
                unk1,
                unk2,
                unk10: c.u16()?,
                unk11: c.u32()?,
                time: c.u32()?,
                flag002: c.u8()? != 0,
                flag12: c.u8()?,
                indirect: addr2 == [0; 4] && port2 == 0,
            });
        }

        Ok((
            Query {
                lead,
                unk02,
                unk01,
                unk03,
                bbs,
                unk2,
                filename,
                unk1,
                hosts,
                keys,
            },
            c.at,
        ))
    }

    /// Write the body in the order the reader consumes it.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.lead);
        for flag in [self.unk02, self.unk01, self.unk03, self.bbs] {
            out.push(u8::from(flag));
        }
        out.extend_from_slice(&self.unk2.to_le_bytes());
        out.push(self.filename.len() as u8);
        out.extend_from_slice(&self.filename);
        // Two terminator bytes, because the reader takes `len + 2`.
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(&self.unk1);
        out.push(self.hosts.len() as u8);
        for h in &self.hosts {
            out.extend_from_slice(&h.addr);
            out.extend_from_slice(&h.unk.to_le_bytes());
        }
        // `local_05` counts only what is kept, and that count is what goes on the wire.
        let kept: Vec<&KeyEntry> = self
            .keys
            .iter()
            .filter(|k| k.flag12 <= KEEP_MAX_FLAG12)
            .collect();
        out.extend_from_slice(&(kept.len() as u16).to_le_bytes());
        for k in kept {
            out.extend_from_slice(&k.encode_key_record());
        }
        out
    }
}
