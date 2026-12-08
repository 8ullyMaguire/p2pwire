//! `H(ctx, data)` — BLAKE3 in derive-key mode (Protocol.md §0).
//!
//! Every derivation in ed3k is one of these: a context string that names what
//! is being derived, over a preimage the spec spells out. Putting the context
//! in the hash means two derivations over the same bytes land in unrelated
//! outputs without any domain-separation byte.

use blake3::Hasher;

/// `H(ctx, data)` at the default 32-byte output.
pub fn h(ctx: &str, data: &[u8]) -> [u8; 32] {
    blake3::derive_key(ctx, data)
}

/// `H(ctx, data)[0..16)` — the truncated form used for every 128-bit target.
pub fn h128(ctx: &str, data: &[u8]) -> [u8; 16] {
    let full = h(ctx, data);
    let mut out = [0u8; 16];
    out.copy_from_slice(&full[..16]);
    out
}

/// `H(ctx, data)` as an extended output of `len` bytes (§0: "a longer output is
/// the extended output of the same `derive_key` call, so its first 32 bytes are
/// the 32-byte value").
pub fn h_xof(ctx: &str, data: &[u8], len: usize) -> Vec<u8> {
    if len <= 32 {
        return h(ctx, data)[..len].to_vec();
    }
    let mut hasher = Hasher::new_derive_key(ctx);
    hasher.update(data);
    let mut out = vec![0u8; len];
    hasher.finalize_xof().fill(&mut out);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hex16(s: &str) -> [u8; 16] {
        let v = hex::decode(s).unwrap();
        let mut a = [0u8; 16];
        a.copy_from_slice(&v);
        a
    }

    #[test]
    fn node_id_matches_the_spec_vector() {
        // vectors-v1.md § Identity: the RFC 8032 test-1 public key.
        let pk = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        assert_eq!(
            hex::encode(h128("ed3k v1 node id", &pk)),
            "cf617f4479e97358c9d31741900a90ae"
        );
    }

    #[test]
    fn record_targets_match_the_spec_vectors() {
        // vectors-v1.md § Record targets.
        let key = hex::decode("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a").unwrap();
        let id = b"sid1";
        assert_eq!(hex::encode(h128("ed3k v1 set head", &[key.as_slice(), id].concat())), "db35cab4ac16050fa47f13fbcc4fe600");
        assert_eq!(hex::encode(h128("ed3k v1 live", &[key.as_slice(), id].concat())), "d6c1deaa5cf816f5f5430d7dd6c0e59a");
        // GATE is over the NodeID, not the key.
        let node_id = hex16("cf617f4479e97358c9d31741900a90ae");
        assert_eq!(hex::encode(h128("ed3k v1 gate", &node_id)), "65c28351371c965dc864a4e0f14ef72d");
        // PROXY over a hostname.
        assert_eq!(hex::encode(h128("ed3k v1 proxy", b"example.com")), "5237c9f9b9485e7fe17dbc339f4841fe");
    }

    #[test]
    fn the_live_context_sorts_before_the_other_one() {
        // GUARDS A CROSS-CRATE ASSUMPTION, not a spec claim: p2pwire-fopnu sorts
        // evidence claims by context string, and this crate must not silently
        // change the order that sort depends on. If this fails the spec text
        // changed, not the code.
        assert!("ed3k v1 live" < "ed3k v1 set head");
    }

    #[test]
    fn an_xof_output_has_the_32_byte_value_as_its_prefix() {
        let key = b"k";
        let short = h("ed3k v1 test", key);
        let long = h_xof("ed3k v1 test", key, 64);
        assert_eq!(&long[..32], &short[..], "extended output extends the same call");
        assert_eq!(h_xof("ed3k v1 test", key, 16), &short[..16]);
    }
}
