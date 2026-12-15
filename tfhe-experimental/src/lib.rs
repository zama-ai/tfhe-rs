//! Experimental and legacy features built on top of `tfhe`.
//!
//! Nothing in this crate is meant for production use: APIs may change or be removed without
//! notice and are not covered by the stability or security guarantees of `tfhe`.
//!
//! This crate depends on `tfhe` and only uses its public API; `tfhe` never depends on it.
//!
//! # Features
//!
//! - `boolean`: the legacy boolean API.
//! - `crt`: integers in CRT (Chinese Remainder Theorem) decomposition.
//! - `strings`: FHE string operations, including `FheAsciiString` for the high level API.

#[cfg(feature = "boolean")]
pub mod boolean;
#[cfg(feature = "crt")]
pub mod crt;

#[cfg(feature = "strings")]
mod high_level_api;
#[cfg(feature = "strings")]
pub mod strings;

#[cfg(feature = "strings")]
pub use high_level_api::strings::ascii::{
    EncryptableString, FheAsciiString, FheStringIsEmpty, FheStringLen,
};
#[cfg(feature = "strings")]
pub use strings::ciphertext::ClearString;

/// The traits of this crate, to be used with the prelude of `tfhe`
pub mod prelude {
    #[cfg(feature = "strings")]
    pub use crate::high_level_api::strings::traits::*;
}

/// Creates a [`tfhe::Error`] from a format string
#[allow(unused_macros, reason = "Only used by some features")]
macro_rules! error {
    ($($arg:tt)*) => {
        tfhe::Error::from(format!($($arg)*))
    };
}
#[allow(unused_imports, reason = "Only used by some features")]
pub(crate) use error;
