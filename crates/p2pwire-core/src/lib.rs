//! Shared substrate for the `p2pwire` family: evidence tiers, fixture hygiene,
//! and the vocabulary the per-protocol crates use to state what they measured.
//!
//! The point of this crate is not code volume. It is that a claim about someone
//! else's protocol has a **tier**, and the tier travels with the claim — into
//! the docs, the tests, and the fixture files — so a reader can tell a
//! byte-for-byte reimplementation from a plausible guess without reading the
//! whole crate.

#![forbid(unsafe_code)]

pub mod evidence;
pub mod hexdump;

pub use evidence::{Claim, Evidence, Tier};
