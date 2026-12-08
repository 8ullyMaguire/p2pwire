//! The crypto layer: NaCl `crypto_box`, built from its own primitives because the
//! convenient wrapper crate does not compile.
//!
//! NaCl's box is a four-step construction, and the spec names each step by function:
//!
//! 1. `crypto_scalarmult` — X25519(secret, public) gives a raw shared point.
//! 2. `crypto_box_beforenm` — HSalsa20 keyed by that point, with a **zero** nonce, gives
//!    the 32-byte "combined key". (This is the step people miss: the combined key is not
//!    the raw X25519 output.)
//! 3. `crypto_box_afternm` — XSalsa20-Poly1305 keyed by the combined key, secret nonce.
//! 4. The MAC is **prepended** to the ciphertext, so an empty plaintext seals to exactly
//!    16 bytes.
//!
//! `tests/against_libsodium.rs` pins every one of those numbers against libsodium 1.0.22,
//! which is the library the spec itself cites by name.

use cipher::{KeyIvInit, StreamCipher};
use poly1305::universal_hash::{KeyInit, UniversalHash};
use poly1305::Poly1305;

/// The MAC's length; an empty plaintext therefore seals to 16 bytes.
pub const MAC_LEN: usize = 16;

/// Nonce length.
pub const NONCE_LEN: usize = 24;

/// Key length.
pub const KEY_LEN: usize = 32;

/// Errors from crypto or framing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ToxError {
    /// The buffer ended before the structure did.
    Truncated,
    /// An address family that is neither 2 (IPv4) nor 10 (IPv6).
    BadAddressFamily(u8),
    /// Authentication failed: the ciphertext was tampered with, or the key/nonce was wrong.
    AuthenticationFailed,
    /// A ping flag that is neither 0x00 nor 0x01.
    BadPingFlag(u8),
    /// A Nodes Response declared more nodes than the spec allows.
    TooManyNodes(usize),
    /// A Nodes Response's declared count did not match the nodes actually present.
    NodeCountMismatch {
        /// What the count byte said.
        declared: usize,
        /// How many nodes the bytes actually held.
        found: usize,
    },
    /// A LAN Discovery packet's type byte was not 33.
    BadLanDiscoveryType(u8),
}

impl std::fmt::Display for ToxError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ToxError::Truncated => write!(f, "buffer ended inside the structure"),
            ToxError::BadAddressFamily(n) => {
                write!(f, "address family {n} is neither 2 (IPv4) nor 10 (IPv6)")
            }
            ToxError::AuthenticationFailed => write!(
                f,
                "crypto_box authentication failed (tampered, wrong key, or wrong nonce)"
            ),
            ToxError::BadPingFlag(n) => write!(f, "ping flag {n:#04x} is neither 0 nor 1"),
            ToxError::TooManyNodes(n) => write!(f, "Nodes Response declares {n} nodes, max is 4"),
            ToxError::NodeCountMismatch { declared, found } => {
                write!(f, "Nodes Response declares {declared} nodes but carries {found}")
            }
            ToxError::BadLanDiscoveryType(n) => write!(f, "LAN Discovery type byte {n} is not 33"),
        }
    }
}

impl std::error::Error for ToxError {}

/// A 32-byte public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(pub [u8; KEY_LEN]);

/// A 32-byte secret key.
#[derive(Clone)]
pub struct SecretKey(pub [u8; KEY_LEN]);

impl std::fmt::Debug for SecretKey {
    /// Deliberately opaque: a secret key must not reach a log through `{:?}`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "SecretKey(<32 bytes redacted>)")
    }
}

/// A 32-byte combined key, from `crypto_box_beforenm`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CombinedKey(pub [u8; KEY_LEN]);

/// A 24-byte nonce.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Nonce(pub [u8; NONCE_LEN]);

impl Nonce {
    /// Increment as a **big-endian** number: byte 23 is the least significant.
    ///
    /// This is the spec's rule ("interpreting it as a Big Endian number and adding 1") and
    /// c-toxcore's implementation: `increment_nonce_number` copies the addend into the last
    /// four bytes big-endian and then carries from byte 23 down to 0.
    ///
    /// It is **not** libsodium's `sodium_increment`, which is little-endian.
    /// `tests/against_libsodium.rs` pins both, side by side, and asserts they differ.
    ///
    /// The maximum value wraps to all zeroes, as the spec says.
    pub fn increment(&mut self) {
        self.increment_by(1);
    }

    /// Add a 32-bit number, carrying upward from byte 23.
    ///
    /// c-toxcore's `increment_nonce_number` does exactly this, and its comment explains why
    /// the loop has no `break`: "make sure, as far as possible, that loop bounds ... are
    /// independent of user-controlled input (you may have heard of the Heartbleed bug)."
    pub fn increment_by(&mut self, n: u32) {
        let add = n.to_be_bytes();
        let mut carry: u16 = 0;
        for i in (0..NONCE_LEN).rev() {
            // The addend's four bytes land in the nonce's last four positions.
            let a = if i >= NONCE_LEN - 4 { add[i - (NONCE_LEN - 4)] } else { 0 };
            carry += self.0[i] as u16 + a as u16;
            self.0[i] = (carry & 0xff) as u8;
            carry >>= 8;
        }
    }
}

/// A key pair.
pub struct KeyPair {
    pub public: PublicKey,
    pub secret: SecretKey,
}

impl KeyPair {
    /// The public key for this secret key: `crypto_scalarmult_base`.
    pub fn from_secret(secret: SecretKey) -> KeyPair {
        let sk = x25519_dalek::StaticSecret::from(secret.0);
        let pk = x25519_dalek::PublicKey::from(&sk);
        KeyPair {
            public: PublicKey(pk.to_bytes()),
            secret,
        }
    }

    /// Generate a fresh pair from the OS CSPRNG.
    pub fn generate() -> KeyPair {
        use rand_core::RngCore;
        let mut raw = [0u8; KEY_LEN];
        rand_core::OsRng.fill_bytes(&mut raw);
        KeyPair::from_secret(SecretKey(raw))
    }
}

impl PublicKey {
    /// The public key for a secret key.
    pub fn from_secret(secret: &SecretKey) -> PublicKey {
        KeyPair::from_secret(secret.clone()).public
    }
}

/// HSalsa20 with a zero nonce, which is `crypto_box_beforenm`'s second half.
fn hsalsa20_zero_nonce(key: &[u8; 32]) -> [u8; 32] {
    let zero = [0u8; 16];
    let k: &cipher::generic_array::GenericArray<u8, cipher::consts::U32> = key.into();
    let n: &cipher::generic_array::GenericArray<u8, cipher::consts::U16> = (&zero).into();
    // NOTE the generic parameter is DOUBLE-rounds, not rounds: the crate defines
    // `XSalsa20 = XSalsaCore<U10>` and `XSalsa8 = XSalsaCore<U4>`, i.e. 20 rounds is U10.
    // Writing U20 here computes 40 rounds and produces a combined key that matches nothing.
    salsa20::hsalsa::<cipher::consts::U10>(k, n).into()
}

impl CombinedKey {
    /// `crypto_box_beforenm`: X25519, then HSalsa20 with a zero nonce.
    ///
    /// The spec's symmetry claim is what makes symmetric box use possible, and it is tested:
    /// the key from (SK1, PK2) equals the one from (SK2, PK1).
    pub fn new(their_public: &PublicKey, my_secret: &SecretKey) -> CombinedKey {
        let sk = x25519_dalek::StaticSecret::from(my_secret.0);
        let pk = x25519_dalek::PublicKey::from(their_public.0);
        let shared = sk.diffie_hellman(&pk);
        CombinedKey(hsalsa20_zero_nonce(shared.as_bytes()))
    }
}

/// XSalsa20-Poly1305, which is NaCl's secretbox and the cipher inside a box.
///
/// The MAC is **prepended**, and it authenticates the ciphertext. The Poly1305 one-time key
/// is the first 32 bytes of the XSalsa20 keystream, which is why the cipher's block 0 is
/// consumed to derive it and the message starts at block 1.
fn xsalsa20poly1305_seal(key: &[u8; 32], nonce: &[u8; 24], plaintext: &[u8]) -> Vec<u8> {
    let mut cipher = salsa20::XSalsa20::new(key.into(), nonce.into());

    // The Poly1305 key is the first 32 bytes of keystream.
    let mut poly_key = [0u8; 32];
    cipher.apply_keystream(&mut poly_key);

    let mut ct = plaintext.to_vec();
    cipher.apply_keystream(&mut ct);

    let mut mac = Poly1305::new(&poly_key.into());
    mac.update_padded(&ct);
    let tag = mac.finalize();

    let mut out = Vec::with_capacity(MAC_LEN + ct.len());
    out.extend_from_slice(tag.as_slice());
    out.extend_from_slice(&ct);
    out
}

fn xsalsa20poly1305_open(
    key: &[u8; 32],
    nonce: &[u8; 24],
    sealed: &[u8],
) -> Result<Vec<u8>, ToxError> {
    if sealed.len() < MAC_LEN {
        return Err(ToxError::Truncated);
    }
    let (tag, ct) = sealed.split_at(MAC_LEN);

    let mut cipher = salsa20::XSalsa20::new(key.into(), nonce.into());
    let mut poly_key = [0u8; 32];
    cipher.apply_keystream(&mut poly_key);

    let mut mac = Poly1305::new(&poly_key.into());
    mac.update_padded(ct);
    // Constant-time compare, and the ciphertext is not decrypted until the tag passes.
    let mut want = poly1305::Tag::default();
    want.copy_from_slice(tag);
    mac.verify(&want)
        .map_err(|_| ToxError::AuthenticationFailed)?;

    let mut pt = ct.to_vec();
    cipher.apply_keystream(&mut pt);
    Ok(pt)
}

impl CombinedKey {
    /// Encrypt: `crypto_box_afternm`.
    pub fn seal(&self, nonce: &Nonce, plaintext: &[u8]) -> Vec<u8> {
        xsalsa20poly1305_seal(&self.0, &nonce.0, plaintext)
    }

    /// Decrypt, refusing anything whose MAC does not verify.
    pub fn open(&self, nonce: &Nonce, sealed: &[u8]) -> Result<Vec<u8>, ToxError> {
        xsalsa20poly1305_open(&self.0, &nonce.0, sealed)
    }
}

/// A random nonce: 24 bytes from the OS CSPRNG.
pub fn random_nonce() -> Nonce {
    use rand_core::RngCore;
    let mut n = [0u8; NONCE_LEN];
    rand_core::OsRng.fill_bytes(&mut n);
    Nonce(n)
}
