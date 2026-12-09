//! Filetopia — a p2p file-sharing network whose client is a Java application.
//!
//! There is no published specification. What this crate is built from is the **shipping
//! client**: `filetopiaFX.zip` (2025-03-29, `filetopia.org`) carries `lib/FTCore.jar`, and its
//! protocol classes are `public static`, so they can be both read with `javap` and executed as
//! an oracle. That is a stronger position than Winny's, which is derived from a
//! reimplementation.
//!
//! Covered so far: the [`fastcrypt`] stream cipher and the four-byte [`header`] that opens
//! every packet.

pub mod fastcrypt;
pub mod header;

pub use fastcrypt::FastCryptError;
pub use header::{Header, HeaderError, HeaderType};
