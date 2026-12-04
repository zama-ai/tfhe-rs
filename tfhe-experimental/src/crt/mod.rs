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
    {
        let (cks, sks) = tfhe::integer::keycache::KEY_CACHE.get_from_params(parameters_set);

        (
            CrtClientKey::from((cks, basis)),
            CrtServerKey::from_raw_parts(sks.into_raw_parts()),
        )
    }
    #[cfg(all(not(test), not(feature = "internal-keycache")))]
    {
        let cks = CrtClientKey::from((tfhe::integer::ClientKey::new(parameters_set), basis));
        let sks = CrtServerKey::new(&cks);

        (cks, sks)
    }
}
