//! RC6-32/20 and CFB-8, as Share's node code uses them.
//!
//! ```text
//! /* RC6Cipher.java */
//! private final int ROUNDS = 20;
//! private final int[] SBOX = { 0xB7E15163, 0x5618CB1C, 0xF45044D5, ... };   // 44 words
//!
//! public void init(byte[] key) {
//!     System.arraycopy(SBOX, 0, state, 0, state.length);
//!     localKey = byteToIntArray(key);
//!     ecx = max(localKey.length, state.length) * 3;
//!     while (ecx-- != 0) {
//!         x             = rotl(x + y + state[stateIndex], 3);
//!         state[stateIndex] = x;
//!         y             = rotl(x + y + localKey[keyIndex], x + y);
//!         localKey[keyIndex] = y;
//!         stateIndex = (stateIndex + 1) % state.length;
//!         keyIndex   = (keyIndex + 1) % localKey.length;
//!     }
//! }
//!
//! public void encryptCFB(byte[] input, byte[] output) {
//!     for (int i = 0; i < input.length; ++i) {
//!         currentIv = byteToIntArray(lastBlock);          // 16 bytes -> 4 LE words
//!         encryptECB(currentIv, 0, tempBlock, 0);
//!         output[i] = (byte)(input[i] ^ (tempBlock[0] & 0xff));
//!         System.arraycopy(lastBlock, 1, lastBlock, 0, lastBlock.length - 1);
//!         lastBlock[lastBlock.length - 1] = output[i];
//!     }
//! }
//! ```
//!
//! `SBOX` is the standard RC6-32 schedule fill — `S[0] = P32`, `S[i] = S[i-1] + Q32` — written
//! out rather than computed, so the reference's "hardcoded table" is not a Share secret. The
//! 256-byte table the Nikkei analysis places at binary offset `0x132c64` is a different thing:
//! it belongs to the transport key derivation, which is not published and not here.
//!
//! CFB-8 is why a four-byte message is legal: the feedback is one byte, so the keystream is
//! consumed a byte at a time and truncated, never padded. It also means two messages sharing a
//! prefix share that prefix's ciphertext, which the tests assert.

use crate::ShareError;

/// The number of rounds the reference fixes.
pub const ROUNDS: usize = 20;
/// RC6's first magic constant.
pub const P32: u32 = 0xB7E1_5163;
/// RC6's second magic constant.
pub const Q32: u32 = 0x9E37_79B9;
/// 2·r + 4 schedule words.
pub const SCHEDULE_LEN: usize = ROUNDS * 2 + 4;
/// The block size: four 32-bit words.
pub const BLOCK_LEN: usize = 16;

/// RC6-32/20 with an expanded key.
#[derive(Debug, Clone)]
pub struct RC6 {
    s: [u32; SCHEDULE_LEN],
}

impl RC6 {
    /// Expand a key of 1..=256 bytes.
    pub fn new(key: &[u8]) -> Result<RC6, ShareError> {
        if key.is_empty() || key.len() > 256 {
            return Err(ShareError::KeyLength { got: key.len() });
        }
        let mut s = [0u32; SCHEDULE_LEN];
        for (i, w) in s.iter_mut().enumerate() {
            *w = P32.wrapping_add((i as u32).wrapping_mul(Q32));
        }
        // `byteToIntArray`: little-endian words, the tail zero-padded.
        let mut l: Vec<u32> = key
            .chunks(4)
            .map(|c| {
                let mut w = [0u8; 4];
                w[..c.len()].copy_from_slice(c);
                u32::from_le_bytes(w)
            })
            .collect();
        let (mut x, mut y) = (0u32, 0u32);
        let (mut si, mut li) = (0usize, 0usize);
        let rounds = 3 * l.len().max(s.len());
        for _ in 0..rounds {
            x = x.wrapping_add(y).wrapping_add(s[si]).rotate_left(3);
            s[si] = x;
            y = x
                .wrapping_add(y)
                .wrapping_add(l[li])
                .rotate_left((x.wrapping_add(y)) & 31);
            l[li] = y;
            si = (si + 1) % s.len();
            li = (li + 1) % l.len();
        }
        Ok(RC6 { s })
    }

    /// The round count, as a value a test can read.
    pub const fn rounds() -> usize {
        ROUNDS
    }

    /// `P32`.
    pub const fn p32() -> u32 {
        P32
    }

    /// `Q32`.
    pub const fn q32() -> u32 {
        Q32
    }

    /// Whether the reference implementation's `decryptECB` inverts. It does not: its own
    /// driver printed `ecb_roundtrip=0`, and the method carries the comment 未テスト.
    pub const fn reference_decrypt_inverts() -> bool {
        false
    }

    /// Encrypt one 16-byte block given as four little-endian words.
    pub fn encrypt_block(&self, input: [u32; 4]) -> [u32; 4] {
        let (mut a, mut b, mut c, mut d) = (input[0], input[1], input[2], input[3]);
        b = b.wrapping_add(self.s[0]);
        d = d.wrapping_add(self.s[1]);
        for i in 1..=ROUNDS {
            let x = b
                .wrapping_mul(b.wrapping_mul(2).wrapping_add(1))
                .rotate_left(5);
            let y = d
                .wrapping_mul(d.wrapping_mul(2).wrapping_add(1))
                .rotate_left(5);
            a = (a ^ x).rotate_left(y & 31).wrapping_add(self.s[i * 2]);
            c = (c ^ y).rotate_left(x & 31).wrapping_add(self.s[i * 2 + 1]);
            let t = a;
            a = b;
            b = c;
            c = d;
            d = t;
        }
        a = a.wrapping_add(self.s[ROUNDS * 2 + 2]);
        // The second post-whitening. Without it `encrypt_block` is not RC6-32/20: it agrees
        // with the published vectors on A, B and D and disagrees on C, which is what the
        // submission's appendix caught.
        c = c.wrapping_add(self.s[ROUNDS * 2 + 3]);
        [a, b, c, d]
    }

    /// The inverse of [`RC6::encrypt_block`].
    ///
    /// The forward round ends by rotating the state `(a, b, c, d)` to `(b, c, d, a)`, so
    /// going back the state's `A` is the old `b`, `B` the old `c`, `C` the old `d` and `D`
    /// the old `a` — which is why only `a` and `c` are recomputed and `b` and `d` pass
    /// through unchanged.
    ///
    /// The reference's own `decryptECB` gets this wrong: it rotates `b` and `d` as well, and
    /// its driver printed `ecb_roundtrip=0`. This is a correct inverse and the round-trip
    /// test is its proof.
    pub fn decrypt_block(&self, input: [u32; 4]) -> [u32; 4] {
        let mut a = input[0].wrapping_sub(self.s[ROUNDS * 2 + 2]);
        let mut b = input[1];
        let mut c = input[2].wrapping_sub(self.s[ROUNDS * 2 + 3]);
        let mut d = input[3];
        for i in (1..=ROUNDS).rev() {
            // The forward round rotates `(a,b,c,d)` to `(b,c,d,a)`, so the state reaching
            // here as `(a,b,c,d)` is `(b_i, c_i, d_i, a_i')` — which is why `x` is built
            // from **a** and `y` from **c**, not from b and d.
            let (ai, bi, ci, di) = (a, b, c, d);
            let x = ai
                .wrapping_mul(ai.wrapping_mul(2).wrapping_add(1))
                .rotate_left(5);
            let y = ci
                .wrapping_mul(ci.wrapping_mul(2).wrapping_add(1))
                .rotate_left(5);
            a = di.wrapping_sub(self.s[i * 2]).rotate_right(y & 31) ^ x;
            c = bi.wrapping_sub(self.s[i * 2 + 1]).rotate_right(x & 31) ^ y;
            b = ai;
            d = ci;
        }
        [a, b.wrapping_sub(self.s[0]), c, d.wrapping_sub(self.s[1])]
    }
}

/// CFB-8: a 16-byte IV, one byte of feedback per step.
#[derive(Debug, Clone)]
pub struct Cfb8 {
    cipher: RC6,
    iv: [u8; BLOCK_LEN],
}

impl Cfb8 {
    /// A cipher whose IV is sixteen zero bytes, which is how the reference starts.
    pub fn new(key: &[u8]) -> Result<Cfb8, ShareError> {
        Ok(Cfb8 {
            cipher: RC6::new(key)?,
            iv: [0u8; BLOCK_LEN],
        })
    }

    fn keystream_byte(&self) -> u8 {
        // `byteToIntArray(lastBlock)` is little-endian, so the word `tempBlock[0]` holds
        // `iv[0]` in its low byte and `tempBlock[0] & 0xff` is that byte.
        let words = [
            u32::from_le_bytes(self.iv[0..4].try_into().unwrap()),
            u32::from_le_bytes(self.iv[4..8].try_into().unwrap()),
            u32::from_le_bytes(self.iv[8..12].try_into().unwrap()),
            u32::from_le_bytes(self.iv[12..16].try_into().unwrap()),
        ];
        (self.cipher.encrypt_block(words)[0] & 0xff) as u8
    }

    fn feed(&mut self, byte: u8) {
        self.iv.copy_within(1.., 0);
        self.iv[BLOCK_LEN - 1] = byte;
    }

    /// Encrypt in place, chaining from the previous call — the reference is stateful.
    pub fn encrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            let ks = self.keystream_byte();
            *b ^= ks;
            self.feed(*b);
        }
    }

    /// Decrypt in place; the feedback byte is the ciphertext, as CFB requires.
    pub fn decrypt(&mut self, data: &mut [u8]) {
        for b in data.iter_mut() {
            let ks = self.keystream_byte();
            let ct = *b;
            *b ^= ks;
            self.feed(ct);
        }
    }
}
