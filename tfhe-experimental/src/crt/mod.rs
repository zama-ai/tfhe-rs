//! Integers in CRT (Chinese Remainder Theorem) decomposition: each block encrypts the integer
//! modulo one element of a basis of coprime moduli.

mod ciphertext;
mod client_key;
mod native_crt;
mod server_key;

pub use ciphertext::{BaseCrtCiphertext, CompressedCrtCiphertext, CrtCiphertext};
pub use client_key::CrtClientKey;
pub use server_key::CrtServerKey;

use tfhe::shortint::AtomicPatternParameters;

/// Generate a couple of client and server keys with given parameters, for computations on
/// [`CrtCiphertext`].
///
/// ```rust
/// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
/// use tfhe_experimental::crt::gen_keys_crt;
///
/// // generate the client key and the server key:
/// let basis = vec![2, 3, 5];
/// let (cks, sks) = gen_keys_crt(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, basis);
/// ```
pub fn gen_keys_crt<P>(parameters_set: P, basis: Vec<u64>) -> (CrtClientKey, CrtServerKey)
where
    P: Into<AtomicPatternParameters>,
{
    #[cfg(any(test, feature = "internal-keycache"))]
    let (cks, sks) = {
        let cache = &tfhe::shortint::keycache::KEY_CACHE;
        let keys = cache.get_from_param(parameters_set);
        let pair = (keys.client_key().clone(), keys.server_key().clone());
        if std::env::var("TFHE_RS_CLEAR_IN_MEMORY_KEY_CACHE").as_deref() == Ok("1") {
            cache.clear_in_memory_cache();
        }
        pair
    };
    #[cfg(all(not(test), not(feature = "internal-keycache")))]
    let (cks, sks) = tfhe::shortint::gen_keys(parameters_set);

    (
        CrtClientKey::from((cks, basis)),
        CrtServerKey::from_raw_parts(sks),
    )
}
