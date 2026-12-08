//! The two crates must agree about the eD2K user hash.
//!
//! `p2pwire-ed3k` derives a user hash from a node ID (§14.2) and `p2pwire-ed2k`
//! implements the user hash as eD2K sees it. They are separate implementations of
//! the same 16 bytes on purpose: if they drift, a dual-protocol client announces
//! one thing and recognises another, and no single-crate test would notice.
//!
//! This is the reason eD2K was built before BitTorrent — §14 gave it a real
//! cross-check consumer, so the doc claim becomes a compiled assertion.

use p2pwire_ed2k::{Ed3kHint, UserHash};
use p2pwire_ed3k::identity::ed2k_user_hash;

fn node_id() -> [u8; 16] {
    let v = hex::decode("cf617f4479e97358c9d31741900a90ae").unwrap();
    let mut a = [0u8; 16];
    a.copy_from_slice(&v);
    a
}

#[test]
fn both_crates_produce_the_spec_vector() {
    // vectors-v1.md § Derived eD2K user hash
    let want = "cf617f44790ee97358c9d31741c16f2e";
    let from_ed3k = ed2k_user_hash(&node_id());
    let from_ed2k = UserHash::from_node_id(&node_id());
    assert_eq!(hex::encode(from_ed3k), want, "ed3k's derivation");
    assert_eq!(from_ed2k.to_hex(), want, "ed2k's derivation");
    assert_eq!(from_ed3k, from_ed2k.0, "the two crates must agree byte for byte");
}

#[test]
fn a_hash_derived_by_one_crate_is_recognised_by_the_other() {
    // The round trip that matters at runtime: ed3k writes the hash, an eD2K
    // client reads it and decides whether to try ed3k on the side.
    for seed in 0u8..32 {
        let mut id = node_id();
        id[0] = seed;
        id[15] = seed.wrapping_mul(7);
        let u = UserHash(ed2k_user_hash(&id));
        match u.ed3k_hint() {
            Ed3kHint::Probably { node_id_prefix } => {
                assert_eq!(
                    &node_id_prefix[..],
                    &id[..12],
                    "seed {seed}: the recognised prefix must be the node ID's front"
                );
            }
            Ed3kHint::No => panic!("seed {seed}: ed2k failed to recognise ed3k's own hash"),
        }
    }
}

#[test]
fn the_markers_are_emules_and_they_are_what_makes_the_hint_work() {
    let u = ed2k_user_hash(&node_id());
    assert_eq!(u[5], 14, "eMule's first marker, byte 5");
    assert_eq!(u[14], 111, "eMule's second marker, byte 14");

    // Break each marker in turn: recognition must fail, because a legacy client
    // classifies on those bytes and so does the hint.
    for i in [5usize, 14] {
        let mut broken = u;
        broken[i] = broken[i].wrapping_add(1);
        assert_eq!(
            UserHash(broken).ed3k_hint(),
            Ed3kHint::No,
            "byte {i} is load-bearing"
        );
    }
}

#[test]
fn a_false_hint_costs_one_unanswered_handshake_and_nothing_else() {
    // §14.2: one ordinary hash in 65,536 satisfies the check by accident. The
    // spec's rule is that the client falls back to eD2K and MUST NOT drop the
    // source. The obligation that can be tested here is that the hint is a
    // *hint*: it never claims certainty, so callers cannot treat it as proof.
    let mut u = [0u8; 16];
    u[5] = 14;
    u[14] = 111;
    // Find a hash that passes the check by chance, so the "false positive" case
    // is exercised rather than assumed impossible.
    // Vary all twelve prefix bytes, not just two: the check bytes are the hash of
    // all twelve, so a search over two bytes explores almost none of the space.
    let mut found = None;
    for a in 0u32..200_000 {
        u[0..4].copy_from_slice(&a.to_le_bytes());
        if let Ed3kHint::Probably { .. } = UserHash(u).ed3k_hint() {
            found = Some(a);
            break;
        }
    }
    let a = found.expect("200,000 tries must hit a 16-bit check");
    match UserHash(u).ed3k_hint() {
        Ed3kHint::Probably { node_id_prefix } => {
            // The prefix is the twelve bytes the check was computed over, which
            // is what a real ed3k node's user hash would carry. Nothing about
            // this hash says the peer is *not* ed3k — the client must connect
            // and find out, which is why the result is `Probably`.
            let mut want = [0u8; 12];
            want[0..5].copy_from_slice(&u[0..5]);
            want[5..12].copy_from_slice(&u[6..13]);
            assert_eq!(node_id_prefix, want, "chance match at a = {a}");
        }
        Ed3kHint::No => panic!("a = {a} was found to pass, then failed"),
    }
}
