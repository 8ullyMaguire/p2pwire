//! zlib and DEFLATE, because Soulseek compresses search responses and the crate should
//! not pull a dependency for it.
//!
//! This is RFC 1950 (zlib) over RFC 1951 (DEFLATE), decoder plus a *stored-block*
//! encoder. The encoder only emits stored blocks, which is valid DEFLATE that any
//! decoder accepts — compression ratio is irrelevant for a protocol layer, and a stored
//! block cannot be wrong in the subtle ways a Huffman encoder can.
//!
//! The decoder handles all three block types, because real peers send dynamic Huffman
//! blocks that this crate must read even though it never writes them.

use crate::SlskError;

/// zlib's two-byte header, with `CMF.CM` = 8 (DEFLATE) and no preset dictionary.
const ZLIB_CMF: u8 = 0x78;
/// Compression level flag that pairs with `ZLIB_CMF` (0x78 0x9C = default compression).
const ZLIB_FLG: u8 = 0x9c;

/// Compress with stored blocks only. Valid zlib, no compression ratio.
pub fn compress_stored(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len() + 16);
    out.push(ZLIB_CMF);
    out.push(ZLIB_FLG);

    // A stored block holds at most 65,535 bytes.
    if input.is_empty() {
        // One final empty stored block.
        out.push(0x01);
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(!0u16).to_le_bytes());
    } else {
        let mut at = 0;
        while at < input.len() {
            let len = (input.len() - at).min(65_535);
            let last = at + len == input.len();
            out.push(u8::from(last)); // BFINAL in bit 0, BTYPE 00 = stored, byte-aligned
            out.extend_from_slice(&(len as u16).to_le_bytes());
            out.extend_from_slice(&(!(len as u16)).to_le_bytes());
            out.extend_from_slice(&input[at..at + len]);
            at += len;
        }
    }

    // Adler-32 of the uncompressed data.
    out.extend_from_slice(&adler32(input).to_be_bytes());
    out
}

/// Adler-32, the checksum zlib puts in its trailer.
pub fn adler32(data: &[u8]) -> u32 {
    const MOD: u32 = 65_521;
    let mut a: u32 = 1;
    let mut b: u32 = 0;
    for chunk in data.chunks(5552) {
        for &byte in chunk {
            a += byte as u32;
            b += a;
        }
        a %= MOD;
        b %= MOD;
    }
    (b << 16) | a
}

/// A bit reader, least-significant bit first as DEFLATE requires.
struct Bits<'a> {
    data: &'a [u8],
    pos: usize,
    bit: u32,
    buf: u32,
}

impl<'a> Bits<'a> {
    fn new(data: &'a [u8]) -> Bits<'a> {
        Bits {
            data,
            pos: 0,
            bit: 0,
            buf: 0,
        }
    }

    /// Read `n` bits, LSB-first.
    fn take(&mut self, n: u32) -> Result<u32, SlskError> {
        while self.bit < n {
            let Some(&b) = self.data.get(self.pos) else {
                return Err(SlskError::Zlib("input ended mid-bit".into()));
            };
            self.buf |= (b as u32) << self.bit;
            self.pos += 1;
            self.bit += 8;
        }
        let v = if n == 0 { 0 } else { self.buf & ((1u32 << n) - 1) };
        self.buf >>= n;
        self.bit -= n;
        Ok(v)
    }

    /// Discard bits to the next byte boundary.
    fn align(&mut self) {
        let drop = self.bit % 8;
        self.buf >>= drop;
        self.bit -= drop;
    }

    /// Read whole bytes after alignment.
    fn bytes(&mut self, n: usize) -> Result<&'a [u8], SlskError> {
        if self.bit != 0 {
            return Err(SlskError::Zlib("byte read while unaligned".into()));
        }
        if self.pos + n > self.data.len() {
            return Err(SlskError::Zlib("stored block runs past input".into()));
        }
        let out = &self.data[self.pos..self.pos + n];
        self.pos += n;
        Ok(out)
    }
}

/// A canonical Huffman table, decoded one symbol at a time.
struct Huffman {
    /// (code, length, symbol) sorted so a linear scan in code order works.
    entries: Vec<(u16, u8, u16)>,
}

impl Huffman {
    /// Build from code lengths, per RFC 1951 §3.2.2.
    fn new(lengths: &[u8]) -> Huffman {
        let max = lengths.iter().copied().max().unwrap_or(0);
        let mut bl_count = [0u16; 16];
        for &l in lengths {
            if l > 0 {
                bl_count[l as usize] += 1;
            }
        }
        let mut next_code = [0u16; 16];
        let mut code: u16 = 0;
        for bits in 1..=max as usize {
            code = (code + bl_count[bits - 1]) << 1;
            next_code[bits] = code;
        }
        let mut entries = Vec::with_capacity(lengths.len());
        for (sym, &len) in lengths.iter().enumerate() {
            if len == 0 {
                continue;
            }
            let c = next_code[len as usize];
            next_code[len as usize] += 1;
            entries.push((c, len, sym as u16));
        }
        // Longest codes first so the incremental prefix builds without ambiguity.
        entries.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        Huffman { entries }
    }

    /// Decode one symbol.
    fn decode(&self, bits: &mut Bits<'_>) -> Result<u16, SlskError> {
        let mut code: u16 = 0;
        for len in 1..=15u8 {
            code = (code << 1) | bits.take(1)? as u16;
            if let Some(&(_, _, sym)) = self
                .entries
                .iter()
                .find(|(c, l, _)| *l == len && *c == code)
            {
                return Ok(sym);
            }
        }
        Err(SlskError::Zlib("no symbol matched".into()))
    }
}

/// Fixed literal/length code lengths, RFC 1951 §3.2.6.
fn fixed_lit_lengths() -> [u8; 288] {
    let mut l = [0u8; 288];
    for (i, v) in l.iter_mut().enumerate() {
        *v = match i {
            0..=143 => 8,
            144..=255 => 9,
            256..=279 => 7,
            _ => 8,
        };
    }
    l
}

/// Fixed distance code lengths: 5 bits each, all 32 codes.
fn fixed_dist_lengths() -> [u8; 32] {
    [5u8; 32]
}

const LEN_BASE: [u16; 29] = [
    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
    163, 195, 227, 258,
];
const LEN_EXTRA: [u8; 29] = [
    0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2, 3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0,
];
const DIST_BASE: [u16; 30] = [
    1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129, 193, 257, 385, 513, 769, 1025, 1537,
    2049, 3073, 4097, 6145, 8193, 12289, 16385, 24577,
];
const DIST_EXTRA: [u8; 30] = [
    0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6, 7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13,
    13,
];

/// The order code lengths are stored in for a dynamic block.
const CLEN_ORDER: [usize; 19] = [
    16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15,
];

/// Decompress a zlib stream.
pub fn decompress(input: &[u8]) -> Result<Vec<u8>, SlskError> {
    if input.len() < 4 {
        return Err(SlskError::Zlib("stream shorter than a zlib header".into()));
    }
    let (cmf, flg) = (input[0], input[1]);
    if cmf & 0x0f != 8 {
        return Err(SlskError::Zlib(format!(
            "compression method {} is not DEFLATE",
            cmf & 0x0f
        )));
    }
    if flg & 0x20 != 0 {
        return Err(SlskError::Zlib("preset dictionary is not supported".into()));
    }
    // The header is a checksum of itself: (CMF<<8 | FLG) % 31 must be 0.
    if ((cmf as u16) << 8 | flg as u16) % 31 != 0 {
        return Err(SlskError::Zlib("zlib header checksum failed".into()));
    }
    // The stream ends with a 4-byte big-endian Adler-32 of the UNCOMPRESSED data. Skipping
    // it means a stream truncated at a block boundary decodes "successfully" to a short
    // result, which is the worst possible failure: the caller cannot tell.
    if input.len() < 6 {
        return Err(SlskError::Zlib("stream shorter than header plus trailer".into()));
    }
    let (body, trailer) = input[2..].split_at(input[2..].len() - 4);
    let want = u32::from_be_bytes([trailer[0], trailer[1], trailer[2], trailer[3]]);
    let out = inflate(body)?;
    let got = adler32(&out);
    if got != want {
        return Err(SlskError::Zlib(format!(
            "Adler-32 mismatch: stream says {want:#010x}, data hashes to {got:#010x}"
        )));
    }
    Ok(out)
}

/// Raw DEFLATE decompression, no zlib wrapper.
pub fn inflate(data: &[u8]) -> Result<Vec<u8>, SlskError> {
    let mut bits = Bits::new(data);
    let mut out: Vec<u8> = Vec::new();
    loop {
        let last = bits.take(1)? == 1;
        let btype = bits.take(2)?;
        match btype {
            0 => {
                bits.align();
                let hdr = bits.bytes(4)?;
                let len = u16::from_le_bytes([hdr[0], hdr[1]]);
                let nlen = u16::from_le_bytes([hdr[2], hdr[3]]);
                if len != !nlen {
                    return Err(SlskError::Zlib("stored block length mismatch".into()));
                }
                let chunk = bits.bytes(len as usize)?;
                out.extend_from_slice(chunk);
            }
            1 => {
                let lit = Huffman::new(&fixed_lit_lengths());
                let dist = Huffman::new(&fixed_dist_lengths());
                inflate_block(&mut bits, &mut out, &lit, &dist)?;
            }
            2 => {
                let (lit, dist) = read_dynamic_tables(&mut bits)?;
                inflate_block(&mut bits, &mut out, &lit, &dist)?;
            }
            _ => return Err(SlskError::Zlib("reserved block type 3".into())),
        }
        if last {
            break;
        }
    }
    Ok(out)
}

fn read_dynamic_tables(bits: &mut Bits<'_>) -> Result<(Huffman, Huffman), SlskError> {
    let hlit = bits.take(5)? as usize + 257;
    let hdist = bits.take(5)? as usize + 1;
    let hclen = bits.take(4)? as usize + 4;

    let mut clen_lengths = [0u8; 19];
    for &idx in CLEN_ORDER.iter().take(hclen) {
        clen_lengths[idx] = bits.take(3)? as u8;
    }
    let clen = Huffman::new(&clen_lengths);

    let mut lengths = vec![0u8; hlit + hdist];
    let mut i = 0;
    while i < lengths.len() {
        let sym = clen.decode(bits)?;
        match sym {
            0..=15 => {
                lengths[i] = sym as u8;
                i += 1;
            }
            16 => {
                if i == 0 {
                    return Err(SlskError::Zlib("repeat with no previous length".into()));
                }
                let prev = lengths[i - 1];
                let repeat = 3 + bits.take(2)? as usize;
                for _ in 0..repeat {
                    if i >= lengths.len() {
                        return Err(SlskError::Zlib("length repeat overruns".into()));
                    }
                    lengths[i] = prev;
                    i += 1;
                }
            }
            17 => {
                let repeat = 3 + bits.take(3)? as usize;
                i += repeat;
            }
            18 => {
                let repeat = 11 + bits.take(7)? as usize;
                i += repeat;
            }
            other => {
                return Err(SlskError::Zlib(format!("bad code-length symbol {other}")));
            }
        }
        if i > lengths.len() {
            return Err(SlskError::Zlib("code lengths overrun".into()));
        }
    }

    let lit = Huffman::new(&lengths[..hlit]);
    let dist = Huffman::new(&lengths[hlit..]);
    Ok((lit, dist))
}

fn inflate_block(
    bits: &mut Bits<'_>,
    out: &mut Vec<u8>,
    lit: &Huffman,
    dist: &Huffman,
) -> Result<(), SlskError> {
    loop {
        let sym = lit.decode(bits)?;
        match sym {
            0..=255 => out.push(sym as u8),
            256 => return Ok(()),
            257..=285 => {
                let idx = (sym - 257) as usize;
                let length = LEN_BASE[idx] as usize + bits.take(LEN_EXTRA[idx] as u32)? as usize;
                let dsym = dist.decode(bits)? as usize;
                if dsym >= DIST_BASE.len() {
                    return Err(SlskError::Zlib(format!("distance symbol {dsym} out of range")));
                }
                let d = DIST_BASE[dsym] as usize + bits.take(DIST_EXTRA[dsym] as u32)? as usize;
                if d > out.len() {
                    return Err(SlskError::Zlib("distance reaches before the output".into()));
                }
                let start = out.len() - d;
                for k in 0..length {
                    // Overlapping copies are legal and are how runs are encoded.
                    let byte = out[start + k];
                    out.push(byte);
                }
            }
            other => {
                return Err(SlskError::Zlib(format!("literal symbol {other} out of range")));
            }
        }
    }
}
