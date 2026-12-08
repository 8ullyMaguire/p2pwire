//! Direct Connect, both of its protocols.
//!
//! Direct Connect is two protocols wearing one name, and they are not variants of
//! each other:
//!
//! * **NMDC** — the original: a `$Command arg1 arg2|` text protocol, still what most
//!   hubs speak. See [`nmdc`], which carries the `$Lock`/`$Key` handshake algorithm.
//! * **ADC** — the rewrite: a `B`-prefixed binary protocol with its own escaping,
//!   its own command set and a negotiated feature list. See [`adc`].
//!
//! What ships here is the **wire codec** for both, which is the part every client has
//! to get byte-identical and the part no two implementations document the same way.
//!
//! Not here, and named so the module list cannot imply otherwise:
//!
//! * hub state (the per-user registry, the share index, the ban list);
//! * the search grammar beyond decoding a single search command;
//! * the transfer protocol (GET/SEND/`$ADCGET`/`$ADCSND`) beyond its command syntax.
//!
//! Each claim that carries a citation is in `tests/claims.rs`, and the NMDC lock is
//! checked against a transcription of `ncdc`'s C implementation in
//! `tests/against_ncdc.rs` — an independent implementation, not this one's own
//! arithmetic.

#![deny(unsafe_code)]

pub mod adc;
pub mod nmdc;

pub use adc::{AdcError, Kind, Message as AdcMessage};
pub use nmdc::{lock2key, Command, NmdcError, COMMAND_END, COMMAND_START, SPACE_ESCAPE};
