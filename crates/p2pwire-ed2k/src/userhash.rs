//! The eD2K user hash, and the form ed3k derives from a node ID (§14.2).
//!
//! A user hash is 16 bytes. eMule marks its own with byte 5 = 14 and byte 14 =
//! 111; ed3k keeps those two bytes and fills the rest from a node ID plus two
//! check bytes, so a dual-protocol client is still classified as eMule by every
//! legacy client while announcing that it speaks ed3k.
//!
//! ```text
//! byte   0  1  2  3  4  5   6  7  8  9  10 11 12  13  14   15
//!        N0 N1 N2 N3 N4 14  N5 N6 N7 N8 N9 N10 N11 c0  111  c1
//!
//! (c0, c1) = H("ed3k v1 ed2k user hash", N[0..12))[0..2)
//! ```
//!
//! It is a **hint**: one legacy hash in 65,536 satisfies the check by accident, so
//! a match is never proof. The spec's rule is that a client MUST fall back to
//! eD2K when ed3k does not answer and MUST NOT drop a source over a false hint.

/// eMule's client marker: classify this peer as eMule.
pub const EMULE_USERHASH_BYTE5: u8 = 14;
/// eMule's second marker.
pub const EMULE_USERHASH_BYTE14: u8 = 111;

/// A 16-byte eD2K user hash.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct UserHash(pub [u8; 16]);

/// The result of testing a user hash for the ed3k hint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ed3kHint {
    /// The hash has eMule's markers and both check bytes: the peer *probably*
    /// speaks ed3k, and these 12 bytes are the front of its node ID.
    Probably { node_id_prefix: [u8; 12] },
    /// Not an ed3k-derived hash. Ordinary eD2K.
    No,
}

/// The two check bytes for a node ID prefix.
fn check_bytes(node_id_prefix: &[u8; 12]) -> (u8, u8) {
    let h = blake3_derive("ed3k v1 ed2k user hash", node_id_prefix);
    (h[0], h[1])
}

/// `H(ctx, data)` in BLAKE3 derive-key mode. Kept local so this crate stands alone
/// in the eD2K-only case, where no other ed3k type is compiled in.
fn blake3_derive(ctx: &str, data: &[u8]) -> [u8; 32] {
    blake3::derive_key(ctx, data)
}

impl UserHash {
    /// Derive the ed3k-announcing user hash from a node ID (§14.2).
    pub fn from_node_id(node_id: &[u8; 16]) -> UserHash {
        let mut prefix = [0u8; 12];
        prefix.copy_from_slice(&node_id[..12]);
        let (c0, c1) = check_bytes(&prefix);
        let mut u = [0u8; 16];
        u[0..5].copy_from_slice(&prefix[0..5]);
        u[5] = EMULE_USERHASH_BYTE5;
        u[6..13].copy_from_slice(&prefix[5..12]);
        u[13] = c0;
        u[14] = EMULE_USERHASH_BYTE14;
        u[15] = c1;
        UserHash(u)
    }

    /// Test a user hash for the ed3k hint (§14.2 "Recognising it").
    ///
    /// Requires both eMule markers, so a hash from another client is never
    /// mistaken for a derived one.
    pub fn ed3k_hint(&self) -> Ed3kHint {
        let u = &self.0;
        if u[5] != EMULE_USERHASH_BYTE5 || u[14] != EMULE_USERHASH_BYTE14 {
            return Ed3kHint::No;
        }
        // n = u[0..5) ‖ u[6..13)
        let mut prefix = [0u8; 12];
        prefix[0..5].copy_from_slice(&u[0..5]);
        prefix[5..12].copy_from_slice(&u[6..13]);
        let (c0, c1) = check_bytes(&prefix);
        if u[13] == c0 && u[15] == c1 {
            Ed3kHint::Probably { node_id_prefix: prefix }
        } else {
            Ed3kHint::No
        }
    }

    pub fn to_hex(self) -> String {
        hex::encode(self.0)
    }

    pub fn from_hex(s: &str) -> Option<UserHash> {
        if s.len() != 32 {
            return None;
        }
        let v = hex::decode(s).ok()?;
        let mut a = [0u8; 16];
        a.copy_from_slice(&v);
        Some(UserHash(a))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn node_id() -> [u8; 16] {
        let v = hex::decode("cf617f4479e97358c9d31741900a90ae").unwrap();
        let mut a = [0u8; 16];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn the_spec_vector_holds() {
        // vectors-v1.md § Derived eD2K user hash:
        //   user hash = cf617f44790ee97358c9d31741c16f2e
        // The check bytes are (c0, c1) = (c1, 2e).
        let u = UserHash::from_node_id(&node_id());
        assert_eq!(u.to_hex(), "cf617f44790ee97358c9d31741c16f2e");
        assert_eq!(u.0[5], 14, "eMule marker");
        assert_eq!(u.0[14], 111, "eMule marker");
        assert_eq!(u.0[13], 0xc1, "c0");
        assert_eq!(u.0[15], 0x2e, "c1");
    }

    #[test]
    fn a_derived_hash_is_recognised_and_yields_the_node_id_prefix() {
        let id = node_id();
        let u = UserHash::from_node_id(&id);
        match u.ed3k_hint() {
            Ed3kHint::Probably { node_id_prefix } => {
                assert_eq!(&node_id_prefix[..], &id[..12], "the prefix is the obf_id");
            }
            Ed3kHint::No => panic!("a freshly derived hash must be recognised"),
        }
    }

    #[test]
    fn a_plain_emule_hash_is_not_an_ed3k_hint() {
        // eMule's own markers with arbitrary other bytes: 1 in 65,536 of these
        // matches the check by accident, so this asserts the common case.
        let mut u = [0u8; 16];
        u[5] = 14;
        u[14] = 111;
        u[13] = 0x00;
        u[15] = 0x00;
        assert_eq!(UserHash(u).ed3k_hint(), Ed3kHint::No);
    }

    #[test]
    fn a_hash_without_both_markers_is_never_a_hint() {
        let id = node_id();
        let mut u = UserHash::from_node_id(&id);
        u.0[5] = 13; // an older eMule marker
        assert_eq!(u.ed3k_hint(), Ed3kHint::No, "byte 5 must be 14");
        let mut u = UserHash::from_node_id(&id);
        u.0[14] = 110;
        assert_eq!(u.ed3k_hint(), Ed3kHint::No, "byte 14 must be 111");
    }

    #[test]
    fn a_single_wrong_check_byte_is_rejected() {
        let id = node_id();
        let mut u = UserHash::from_node_id(&id);
        u.0[13] ^= 0x01;
        assert_eq!(u.ed3k_hint(), Ed3kHint::No);
        let mut u = UserHash::from_node_id(&id);
        u.0[15] ^= 0x01;
        assert_eq!(u.ed3k_hint(), Ed3kHint::No);
    }

    #[test]
    fn the_hint_rate_on_random_marked_hashes_is_about_one_in_65536() {
        // Not a statistical assertion on 16 bits from a sample - just that the
        // check depends on bytes that a random hash varies, i.e. it is not
        // constant-true. A check that always passed would be the dangerous bug.
        let mut hits = 0;
        for i in 0..64u8 {
            let mut u = [0u8; 16];
            u[0] = i;
            u[5] = 14;
            u[13] = i;
            u[14] = 111;
            u[15] = i;
            if UserHash(u).ed3k_hint() != Ed3kHint::No {
                hits += 1;
            }
        }
        assert!(hits < 64, "the check must be able to say no");
    }
}
