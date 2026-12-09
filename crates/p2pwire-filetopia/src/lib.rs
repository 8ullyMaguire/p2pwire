//! Filetopia — a p2p file-sharing network whose client is a Java application.
//!
//! There is no published specification. What this crate is built from is the **shipping
//! client**: `filetopiaFX.zip` (2025-03-29, `filetopia.org`) carries `lib/FTCore.jar`, and its
//! protocol classes are `public static`, so they can be both read with `javap` and executed as
//! an oracle. That is a stronger position than Winny's, which is derived from a
//! reimplementation.
//!
//! Covered so far: the [`base`] constant table and request-code encoding, the [`fastcrypt`]
//! stream cipher, and the four-byte [`header`] that opens every packet.

pub mod base;
pub mod fastcrypt;
pub mod frame;
pub mod handshake;
pub mod header;
pub mod keys;
pub mod rc4;
pub mod strmsg;
pub mod session;
pub mod zlib;

pub use base::{code_request, code_request_string, decode_request, ConnectionType, ServerCode, ServerResponse};
pub use fastcrypt::FastCryptError;
pub use header::{Header, HeaderError, HeaderType};
