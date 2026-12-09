//! RC4, carrying state across packets — the way a live Filetopia connection uses it.
//!
//! The client gets its cipher from `Cipher.getInstance("RC4")` with a `SecretKeySpec`, and
//! `P2PPacketReader.nextPacket` calls only `update`, never `init`. The keystream therefore
//! **continues across packets**, so a reader must keep one [`Rc4`] per direction for the life of
//! the connection. Decrypting each packet independently is the mistake this type exists to make
//! impossible: there is no free function that takes a key and a packet.
//!
//! The JDK's provider refuses keys outside 40..=1024 bits, which for byte keys means at least
//! five bytes; [`Rc4::new`] refuses the same range rather than silently accepting a key the
//! client could never have used.

/// Why an RC4 stream could not be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rc4Error {
    /// Fewer than five key bytes. `InvalidKeyException: Key length must be between 40 and 1024 bit`.
    ShortKey { len: usize },
    /// More than 256 key bytes would exceed the JDK's 2048-bit ceiling; the client cannot produce
    /// such a key and the key schedule does not need more.
    LongKey { len: usize },
}

impl core::fmt::Display for Rc4Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Rc4Error::ShortKey { len } => write!(f, "an RC4 key is at least 5 bytes, got {len}"),
            Rc4Error::LongKey { len } => write!(f, "an RC4 key is at most 256 bytes, got {len}"),
        }
    }
}

impl std::error::Error for Rc4Error {}

/// An RC4 stream, positioned wherever it was left by the last [`Rc4::apply`].
#[derive(Clone)]
pub struct Rc4 {
    s: [u8; 256],
    i: u8,
    j: u8,
}

impl Rc4 {
    /// Key the stream (the KSA) and position it at the start of the keystream.
    pub fn new(key: &[u8]) -> Result<Self, Rc4Error> {
        if key.len() < 5 {
            return Err(Rc4Error::ShortKey { len: key.len() });
        }
        if key.len() > 256 {
            return Err(Rc4Error::LongKey { len: key.len() });
        }
        let mut s = [0u8; 256];
        for (i, b) in s.iter_mut().enumerate() {
            *b = i as u8;
        }
        let mut j = 0u8;
        for i in 0..256usize {
            j = j
                .wrapping_add(s[i])
                .wrapping_add(key[i % key.len()]);
            s.swap(i, j as usize);
        }
        Ok(Rc4 { s, i: 0, j: 0 })
    }

    /// The PRGA over `data`: encrypts or decrypts, advancing the stream.
    pub fn apply(&mut self, data: &[u8]) -> Vec<u8> {
        data.iter()
            .map(|&b| {
                self.i = self.i.wrapping_add(1);
                self.j = self.j.wrapping_add(self.s[self.i as usize]);
                self.s.swap(self.i as usize, self.j as usize);
                let k = self.s
                    [(self.s[self.i as usize].wrapping_add(self.s[self.j as usize])) as usize];
                b ^ k
            })
            .collect()
    }
}
