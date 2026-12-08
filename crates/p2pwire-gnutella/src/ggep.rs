//! GGEP — the Gnutella Generic Extension Protocol, the container every Gnutella
//! extension after 0.4 lives in.
//!
//! A GGEP block is a sequence of extension items, and each item is a small binary
//! header followed by an ID and an optional value:
//!
//! ```text
//! item   ::= flags id-length [value-length] id [value]
//! flags  bit 7  last item in the block
//!        bit 6  the value length is 2 bytes instead of 1
//!        bit 5  a value is present
//!        bits 0-4 must be zero
//! ```
//!
//! The extension ID is a **base-64-ish alphabet with the high bit set**: `A`-`Z`, `a`-`z`,
//! `0`-`9`, then `.` `-` `_` `:` which stand for 62, 63, 60 and 61. An ID is therefore
//! 1–16 characters and is *not* a plain ASCII string, so an ID like `Up` means something
//! different from its printout.
//!
//! The two rules that break parsers:
//!
//! * **bit 7 terminates the block**, so the last item's flag byte must be checked before
//!   the loop advances. Parsing until the bytes run out reads the next Gnutella payload
//!   as a GGEP item when the block is followed by other data.
//! * **the value length is optional and its width varies**: bit 6 doubles it, bit 5
//!   says whether it exists at all. A parser that always reads one length byte shifts
//!   every following item by one.

/// How long a GGEP extension ID may be.
pub const MAX_ID: usize = 16;

/// Errors from a GGEP block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum GgepError {
    /// The block ended mid-item.
    Truncated,
    /// A reserved flag bit (0-4) was set.
    ReservedFlag(u8),
    /// An ID was zero-length or longer than [`MAX_ID`].
    BadIdLength(usize),
    /// No item had the terminating bit set before the block ended.
    UnsingalledEnd,
}

impl std::fmt::Display for GgepError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            GgepError::Truncated => write!(f, "GGEP block ended mid-item"),
            GgepError::ReservedFlag(b) => write!(f, "reserved GGEP flag bits set: {b:#04x}"),
            GgepError::BadIdLength(n) => write!(f, "GGEP id length {n} outside 1..={MAX_ID}"),
            GgepError::UnsingalledEnd => {
                write!(f, "no item had the last-item bit set, so the block boundary is unknown")
            }
        }
    }
}

impl std::error::Error for GgepError {}

/// One extension item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgepItem {
    /// The raw ID bytes, not the printable form.
    pub id: Vec<u8>,
    /// The value, or `None` when the flags said there is none — which is different from
    /// a present zero-length value.
    pub value: Option<Vec<u8>>,
}

/// A parsed GGEP block.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GgepBlock {
    pub items: Vec<GgepItem>,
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
            if flags & 0x1f != 0 {
                return Err(GgepError::ReservedFlag(flags));
            }
            let last = flags & 0x80 != 0;
            let long_len = flags & 0x40 != 0;
            let has_value = flags & 0x20 != 0;
            at += 1;

            let Some(&id_len) = buf.get(at) else {
                return Err(GgepError::Truncated);
            };
            let id_len = id_len as usize & 0x7f;
            if id_len == 0 || id_len > MAX_ID {
                return Err(GgepError::BadIdLength(id_len));
            }
            at += 1;

            let value_len = if has_value {
                if long_len {
                    let Some(hilo) = buf.get(at..at + 2) else {
                        return Err(GgepError::Truncated);
                    };
                    at += 2;
                    Some(u16::from_be_bytes([hilo[0], hilo[1]]) as usize)
                } else {
                    let Some(&one) = buf.get(at) else {
                        return Err(GgepError::Truncated);
                    };
                    at += 1;
                    Some(one as usize)
                }
            } else {
                None
            };

            let Some(id) = buf.get(at..at + id_len) else {
                return Err(GgepError::Truncated);
            };
            let id = id.to_vec();
            at += id_len;

            let value = match value_len {
                Some(n) => {
                    let Some(v) = buf.get(at..at + n) else {
                        return Err(GgepError::Truncated);
                    };
                    at += n;
                    Some(v.to_vec())
                }
                None => None,
            };

            items.push(GgepItem { id, value });

            if last {
                return Ok(GgepBlock { items });
            }
        }
    }

    /// Serialise, setting the last-item bit on the final item.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for (i, item) in self.items.iter().enumerate() {
            let last = i + 1 == self.items.len();
            let mut flags = 0u8;
            if last {
                flags |= 0x80;
            }
            let len = item.value.as_ref().map(|v| v.len()).unwrap_or(0);
            if len > 0xff {
                flags |= 0x40;
            }
            if item.value.is_some() {
                flags |= 0x20;
            }
            out.push(flags);
            out.push(item.id.len() as u8);
            if item.value.is_some() {
                if len > 0xff {
                    out.extend_from_slice(&(len as u16).to_be_bytes());
                } else {
                    out.push(len as u8);
                }
            }
            out.extend_from_slice(&item.id);
            if let Some(v) = &item.value {
                out.extend_from_slice(v);
            }
        }
        out
    }
}

/// Decode a GGEP extension ID from its wire bytes to the printable characters they
/// stand for.
///
/// The alphabet is not ASCII: `A`-`Z` and `a`-`z` are themselves, `0`-`9` are themselves,
/// and `.` `-` `_` `:` encode 62, 63, 60 and 61. An ID byte outside that set does not
/// decode, which is why this returns `Option`.
pub fn id_to_string(id: &[u8]) -> Option<String> {
    let mut out = String::with_capacity(id.len());
    for &b in id {
        let ch = match b {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' => b as char,
            b'.' => 'A',
            b'-' => 'B',
            b'_' => 'C',
            b':' => 'D',
            _ => return None,
        };
        out.push(ch);
    }
    Some(out)
}

#[cfg(test)]
mod internal {
    use super::*;

    #[test]
    fn a_single_item_with_no_value_round_trips() {
        let b = GgepBlock {
            items: vec![GgepItem {
                id: b"Up".to_vec(),
                value: None,
            }],
        };
        let bytes = b.encode();
        assert_eq!(bytes[0] & 0x80, 0x80, "the only item is also the last");
        assert_eq!(bytes[0] & 0x20, 0, "no value");
        assert_eq!(GgepBlock::parse(&bytes).unwrap(), b);
    }

    #[test]
    fn a_value_length_over_255_uses_two_bytes() {
        let b = GgepBlock {
            items: vec![GgepItem {
                id: b"x".to_vec(),
                value: Some(vec![0xab; 300]),
            }],
        };
        let bytes = b.encode();
        assert_eq!(bytes[0] & 0x40, 0x40, "long length flag");
        assert_eq!(GgepBlock::parse(&bytes).unwrap(), b);
    }
}
