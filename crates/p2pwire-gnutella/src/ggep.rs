//! GGEP — the Gnutella Generic Extension Protocol, the container every Gnutella
//! extension after 0.4 lives in.
//!
//! §2.3.1 of the Gnutella 0.6 draft gives an extension header as exactly four fields, in
//! this order: **flags, ID, data length, data**.
//!
//! ```text
//! item    ::= flags id data-length data
//! flags   bit 7      last extension in the block
//!         bit 6      the data is COBS encoded
//!         bit 5      the data is deflate compressed
//!         bit 4      reserved, must be zero
//!         bits 3-0   ID length, 1 to 15
//! ```
//!
//! The ID's length is **not a field of its own** — it is the low nibble of the flags byte,
//! "since this will not be zero, it ensures this byte will not be 0x0". The data length is
//! always present, even for an empty extension, in the chunked six-bit form that also never
//! writes a zero byte: `01aaaaaa` is the last chunk, `10xxxxxx` continues, and the chunks
//! concatenate big-endian. §2.3.1 prints the boundary cases, and `tests/ggep_format.rs` pins
//! [`data_length_bytes`] to them.
//!
//! The ID is a **binary field** (§2.3.2): 1–15 bytes, never zero, compared byte for byte.
//! There is no alphabet to translate it through, so this crate compares and returns the bytes
//! as they arrived.
//!
//! The rule that breaks parsers: **bit 7 terminates the block**, so the last item's flag byte
//! must be checked before the loop advances. Parsing until the bytes run out reads the next
//! Gnutella payload as a GGEP item when the block is followed by other data.

/// The longest extension ID the flags nibble can express.
pub const MAX_ID: usize = 15;

/// The largest data length three six-bit chunks can express (`0x3ffff`).
pub const MAX_DATA: usize = 262_143;

/// Errors from a GGEP block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GgepError {
    /// The block ended mid-item.
    Truncated,
    /// The reserved flag bit was set.
    ReservedFlag(u8),
    /// An ID was zero-length or longer than [`MAX_ID`].
    BadIdLength(usize),
    /// No item had the terminating bit set before the block ended.
    UnsingalledEnd,
    /// A data length past the three chunks the draft allows.
    LengthTooLong(usize),
}

impl std::fmt::Display for GgepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GgepError::Truncated => write!(f, "GGEP block ended mid-item"),
            GgepError::ReservedFlag(b) => write!(f, "reserved GGEP flag bit set: {b:#04x}"),
            GgepError::BadIdLength(n) => write!(f, "GGEP id length {n} outside 1..={MAX_ID}"),
            GgepError::UnsingalledEnd => {
                write!(
                    f,
                    "no item had the last-item bit set, so the block boundary is unknown"
                )
            }
            GgepError::LengthTooLong(n) => {
                write!(f, "GGEP data length {n} past the draft's {MAX_DATA}")
            }
        }
    }
}

impl std::error::Error for GgepError {}

/// One extension item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgepItem {
    /// The raw ID bytes. Not a printable form — §2.3.2 makes this binary.
    pub id: Vec<u8>,
    /// The extension data. Empty is legal: "extensions MAY be empty".
    pub value: Vec<u8>,
    /// Bit 6 was set: the data is COBS encoded. This crate does not decode COBS.
    pub cobs: bool,
    /// Bit 5 was set: the data is deflate compressed. This crate does not decompress it.
    pub deflate: bool,
}

impl GgepItem {
    /// An item with plain, uncompressed data.
    pub fn new(id: impl Into<Vec<u8>>, value: impl Into<Vec<u8>>) -> Self {
        GgepItem {
            id: id.into(),
            value: value.into(),
            cobs: false,
            deflate: false,
        }
    }
}

/// A parsed GGEP block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgepBlock {
    pub items: Vec<GgepItem>,
}

/// Encode a data length in the draft's chunked six-bit form.
///
/// §2.3.1's boundary cases: 0 is `40`, 63 is `7f`, 64 is `81 40`, 4095 is `bf 7f`, 4096 is
/// `81 80 40`, and the largest representable, 262143, is `bf bf 7f`.
pub fn data_length_bytes(len: usize) -> Result<Vec<u8>, GgepError> {
    if len > MAX_DATA {
        return Err(GgepError::LengthTooLong(len));
    }
    let mut chunks = vec![(len & 0x3f) as u8];
    let mut rest = len >> 6;
    while rest > 0 {
        chunks.push((rest & 0x3f) as u8);
        rest >>= 6;
    }
    chunks.reverse();
    let last = chunks.len() - 1;
    for (i, c) in chunks.iter_mut().enumerate() {
        *c |= if i == last { 0x40 } else { 0x80 };
    }
    Ok(chunks)
}

/// Read a data length, returning it with the number of bytes it used.
pub fn parse_data_length(buf: &[u8]) -> Result<(usize, usize), GgepError> {
    let mut value = 0usize;
    let mut used = 0usize;
    loop {
        let Some(&b) = buf.get(used) else {
            return Err(GgepError::Truncated);
        };
        used += 1;
        // A chunk announces either a continuation (bit 7) or the end (bit 6). Both at once is
        // not a chunk the draft defines, and neither means a zero byte got in.
        let more = b & 0x80 != 0;
        let end = b & 0x40 != 0;
        if more == end {
            return Err(GgepError::Truncated);
        }
        value = (value << 6) | (b & 0x3f) as usize;
        if used > 3 {
            return Err(GgepError::LengthTooLong(value));
        }
        if end {
            return Ok((value, used));
        }
    }
}

impl GgepBlock {
    /// Find an item by its raw ID bytes.
    pub fn get(&self, id: &[u8]) -> Option<&GgepItem> {
        self.items.iter().find(|i| i.id == id)
    }

    /// Parse a block that ends at the first item with the last-item flag set.
    pub fn parse(buf: &[u8]) -> Result<GgepBlock, GgepError> {
        let mut items = Vec::new();
        let mut at = 0;
        loop {
            let Some(&flags) = buf.get(at) else {
                return Err(GgepError::UnsingalledEnd);
            };
            if flags & 0x10 != 0 {
                return Err(GgepError::ReservedFlag(flags));
            }
            let last = flags & 0x80 != 0;
            let cobs = flags & 0x40 != 0;
            let deflate = flags & 0x20 != 0;
            let id_len = (flags & 0x0f) as usize;
            if id_len == 0 || id_len > MAX_ID {
                return Err(GgepError::BadIdLength(id_len));
            }
            at += 1;

            let Some(id) = buf.get(at..at + id_len) else {
                return Err(GgepError::Truncated);
            };
            let id = id.to_vec();
            at += id_len;

            let (len, used) = parse_data_length(&buf[at..])?;
            at += used;

            let Some(value) = buf.get(at..at + len) else {
                return Err(GgepError::Truncated);
            };
            let value = value.to_vec();
            at += len;

            items.push(GgepItem {
                id,
                value,
                cobs,
                deflate,
            });

            if last {
                return Ok(GgepBlock { items });
            }
        }
    }

    /// Serialise, setting the last-item bit on the final item.
    pub fn encode(&self) -> Result<Vec<u8>, GgepError> {
        let mut out = Vec::new();
        for (i, item) in self.items.iter().enumerate() {
            if item.id.is_empty() || item.id.len() > MAX_ID {
                return Err(GgepError::BadIdLength(item.id.len()));
            }
            let mut flags = item.id.len() as u8;
            if i + 1 == self.items.len() {
                flags |= 0x80;
            }
            if item.cobs {
                flags |= 0x40;
            }
            if item.deflate {
                flags |= 0x20;
            }
            out.push(flags);
            out.extend_from_slice(&item.id);
            out.extend_from_slice(&data_length_bytes(item.value.len())?);
            out.extend_from_slice(&item.value);
        }
        Ok(out)
    }
}

#[cfg(test)]
mod internal {
    use super::*;

    #[test]
    fn a_single_item_with_no_value_round_trips() {
        let b = GgepBlock {
            items: vec![GgepItem::new(b"Up".to_vec(), Vec::new())],
        };
        let bytes = b.encode().unwrap();
        assert_eq!(bytes[0] & 0x80, 0x80, "the only item is also the last");
        assert_eq!(bytes[0] & 0x0f, 2, "the low nibble is the id length");
        assert_eq!(GgepBlock::parse(&bytes).unwrap(), b);
    }

    #[test]
    fn a_value_length_over_255_still_round_trips() {
        let b = GgepBlock {
            items: vec![GgepItem::new(b"x".to_vec(), vec![0xab; 300])],
        };
        let bytes = b.encode().unwrap();
        assert_eq!(bytes[0] & 0x80, 0x80, "long length is no longer a flag bit");
        assert_eq!(GgepBlock::parse(&bytes).unwrap(), b);
    }
}
