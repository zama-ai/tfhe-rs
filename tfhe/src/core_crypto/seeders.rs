//! This module contains methods to get a random seed.
//!
//! Seeds are drawn from the operating system random source. A random seed is useful to have
//! compressed keys and is used as a prerequisite for cryptographically secure pseudo random number
//! generators.

pub use crate::core_crypto::commons::math::random::Seeder;
pub use tfhe_csprng::seeders::GetrandomSeeder;

/// Return a boxed [`Seeder`] drawing entropy from the operating system random source.
///
/// # Note
///
/// The seeder relies on the [`getrandom`](`https://docs.rs/getrandom`) crate. For the wasm32
/// target, its js random number generator is used as a source of
/// [`cryptographically random numbers per the W3C documentation`](`https://www.w3.org/TR/WebCryptoAPI/#Crypto-method-getRandomValues`).
///
/// # Example
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// let mut seeder = new_seeder();
/// let seeder = seeder.as_mut();
///
/// let first_seed = seeder.seed();
/// let second_seed = seeder.seed();
/// assert_ne!(first_seed, second_seed);
/// ```
pub fn new_seeder() -> Box<dyn Seeder> {
    Box::new(GetrandomSeeder)
}
