//! The RECOMMENDED QueryHit trailer: the Extended Query Hit Descriptor.
//!
//! §2.2.6 defines QueryHit and then says the message may carry an extension block after the
//! result set and before the servent identifier. The Annotated Gnutella Protocol
//! Specification v0.4, Appendix A.1 names it **EQHD** and gives its layout:
//!
//! ```text
//! bytes  0-3   Vendor Code       four case-insensitive characters, e.g. "BEAR"
//! byte   4     Open Data Size    length of the Open Data field
//! bytes  5..   Open Data        at least two flag bytes (see below)
//! ...          Private Data     vendor-specific, runs to the servent identifier
//! ```
//!
//! The two documents disagree about one field and this module follows the **0.6 draft**:
//! §2.2.6 gives Open Data Size as a single byte at offset 4, whose usual value is 2 because
//! Open Data holds two flag bytes; Appendix A.1.2's byte-offset table instead gives `4..5`,
//! two bytes. A servent that wrote the two-byte form and a servent that reads the one-byte
//! form will disagree about where Open Data starts. Which is used in the wild is
//! **UNVERIFIED** -- neither document is newer than the other in a way that settles it, and no
//! capture here carries a trailer.
//!
//! The flags, as both documents print them, with bits 7, 6 and 1 reserved:
//!
//! ```text
//! bit 5  flagGGEP          bit 2  flagBusy
//! bit 4  flagUploadSpeed   bit 0  flagPush
//! bit 3  flagHaveUploaded
//! ```
//!
//! Appendix A.1.2 states the rule that makes the two bytes a pair: "The first flag byte can
//! be viewed as an enabler for the flags in the second byte, the setter. Only those bits that
//! were enabled must be considered by the servent as being valid. This logic is reversed for
//! flagPush, which is set in the first byte and enabled in the second." Reversing which byte
//! holds "set" and which holds "enable" does not change the arithmetic -- a flag is
//! meaningful exactly when its bit is set in **both** bytes, which is what
//! [`EqhdFlags::parse`] computes.
//!
//! Not modelled: the two-byte XML Data Length that Appendix A.1.2 places at Open Data bytes
//! `2..3` when XML metadata is present. The document does not say which byte order it uses,
//! so the field stays in [`Eqhd::open_data`] rather than being given a guess.

use crate::GnuError;

/// The flags a QueryHit trailer can carry, already reduced by the enabler rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct EqhdFlags {
    /// Bit 5: the private data area holds a GGEP block.
    pub ggep: bool,
    /// Bit 4: the responder's upload speed is meaningful.
    pub upload_speed: bool,
    /// Bit 3: the responder has uploaded from this servent.
    pub have_uploaded: bool,
    /// Bit 2: the responder is busy.
    pub busy: bool,
    /// Bit 0: the responder is firewalled and wants a Push.
    pub push: bool,
}

impl EqhdFlags {
    /// Reduce two flag bytes: a bit is meaningful only when **both** carry it.
    ///
    /// Bits 7, 6 and 1 are reserved by both documents and are ignored even when set in both
    /// bytes.
    pub fn parse(enabler: u8, setter: u8) -> EqhdFlags {
        let on = enabler & setter;
        EqhdFlags {
            ggep: on & 0b0010_0000 != 0,
            upload_speed: on & 0b0001_0000 != 0,
            have_uploaded: on & 0b0000_1000 != 0,
            busy: on & 0b0000_0100 != 0,
            push: on & 0b0000_0001 != 0,
        }
    }

    /// The two flag bytes as a servent that enables every flag it sets would write them.
    pub fn to_bytes(self) -> [u8; 2] {
        let mut b = 0u8;
        if self.ggep {
            b |= 0b0010_0000;
        }
        if self.upload_speed {
            b |= 0b0001_0000;
        }
        if self.have_uploaded {
            b |= 0b0000_1000;
        }
        if self.busy {
            b |= 0b0000_0100;
        }
        if self.push {
            b |= 0b0000_0001;
        }
        [b, b]
    }
}

/// The optional block between a QueryHit's result set and its servent identifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Eqhd {
    /// Four characters naming the vendor, e.g. `BEAR`. Stored as sent: the draft calls them
    /// case-insensitive, and no servent compares them case-sensitively.
    pub vendor: [u8; 4],
    /// The raw Open Data field, kept whole because its first two bytes are the flags and the
    /// XML Data Length that follows them is not modelled.
    pub open_data: Vec<u8>,
    /// The flags, or `None` when Open Data is shorter than the two bytes they need.
    pub flags: Option<EqhdFlags>,
    /// Vendor-specific data between Open Data and the servent identifier.
    pub private: Vec<u8>,
}

impl Eqhd {
    /// The bytes before Open Data: the vendor code and the size field.
    pub const HEAD: usize = 5;

    /// Parse the whole trailer region — everything after the result set.
    ///
    /// `buf` is cut by the caller at the servent identifier, so whatever follows Open Data
    /// is private data.
    pub fn parse(buf: &[u8]) -> Result<Eqhd, GnuError> {
        if buf.len() < Self::HEAD {
            return Err(GnuError::Truncated {
                what: "EQHD header",
                need: Self::HEAD,
                got: buf.len(),
            });
        }
        let mut vendor = [0u8; 4];
        vendor.copy_from_slice(&buf[..4]);
        let size = buf[4] as usize;
        let end = Self::HEAD + size;
        if buf.len() < end {
            return Err(GnuError::Truncated {
                what: "EQHD open data",
                need: end,
                got: buf.len(),
            });
        }
        let open_data = buf[Self::HEAD..end].to_vec();
        let flags = (open_data.len() >= 2).then(|| EqhdFlags::parse(open_data[0], open_data[1]));
        Ok(Eqhd {
            vendor,
            open_data,
            flags,
            private: buf[end..].to_vec(),
        })
    }

    /// A trailer carrying `flags` and no private data, as a servent would write it.
    pub fn with_flags(vendor: [u8; 4], flags: EqhdFlags) -> Eqhd {
        Eqhd {
            vendor,
            open_data: flags.to_bytes().to_vec(),
            flags: Some(flags),
            private: Vec::new(),
        }
    }

    /// Serialise the trailer.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::HEAD + self.open_data.len() + self.private.len());
        out.extend_from_slice(&self.vendor);
        out.push(self.open_data.len() as u8);
        out.extend_from_slice(&self.open_data);
        out.extend_from_slice(&self.private);
        out
    }
}
