//! Encryption of shortint blocks without padding bit, with a message modulus that need not be a
//! power of two.

use crate::core_crypto::prelude::{lwe_ciphertext_plaintext_add_assign, Plaintext};
use crate::shortint::ciphertext::{Degree, NoiseLevel};
use crate::shortint::parameters::{CarryModulus, MessageModulus};
use crate::shortint::{Ciphertext, ClientKey, CompressedCiphertext};

/// The blocks have no carry space: the whole torus encodes the message.
const CARRY_MODULUS: CarryModulus = CarryModulus(1);

fn encode(message: u64, message_modulus: MessageModulus) -> Plaintext<u64> {
    let m = (message % message_modulus.0) as u128;
    Plaintext((m * (1 << 64) / message_modulus.0 as u128) as u64)
}

/// Encrypts `message`, reduced modulo `message_modulus`.
pub(super) fn encrypt(
    client_key: &ClientKey,
    message: u64,
    message_modulus: MessageModulus,
) -> Ciphertext {
    // An encryption of 0 is the same under every encoding
    let mut ct = client_key.encrypt(0).ct;
    lwe_ciphertext_plaintext_add_assign(&mut ct, encode(message, message_modulus));

    Ciphertext::new(
        ct,
        Degree::new(message_modulus.0 - 1),
        NoiseLevel::NOMINAL,
        message_modulus,
        CARRY_MODULUS,
        client_key.parameters().atomic_pattern(),
    )
}

/// Encrypts `message`, reduced modulo `message_modulus`, as a seeded ciphertext.
pub(super) fn encrypt_compressed(
    client_key: &ClientKey,
    message: u64,
    message_modulus: MessageModulus,
) -> CompressedCiphertext {
    // An encryption of 0 is the same under every encoding
    let mut ct = client_key.encrypt_compressed(0).ct;
    let body = ct.get_mut_body();
    *body.data = body.data.wrapping_add(encode(message, message_modulus).0);

    CompressedCiphertext::from_raw_parts(
        ct,
        Degree::new(message_modulus.0 - 1),
        message_modulus,
        CARRY_MODULUS,
        client_key.parameters().atomic_pattern(),
        NoiseLevel::NOMINAL,
    )
}

/// Decrypts a ciphertext encrypted by [`encrypt`] or [`encrypt_compressed`], returning the
/// message modulo `message_modulus`.
pub(super) fn decrypt(
    client_key: &ClientKey,
    ct: &Ciphertext,
    message_modulus: MessageModulus,
) -> u64 {
    let basis = message_modulus.0;

    let decrypted_u64: u64 = client_key.decrypt_no_decode(ct).0;

    let mut result = decrypted_u64 as u128 * basis as u128;
    result = result.wrapping_add((result & (1 << 63)) << 1) / (1 << 64);

    result as u64 % basis
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;

    #[test]
    fn native_crt_encrypt_decrypt() {
        let keys = crate::shortint::keycache::KEY_CACHE
            .get_from_param(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128);
        let cks = keys.client_key();
        let modulus = MessageModulus(3);

        for msg in 0..2 * modulus.0 {
            let ct = encrypt(cks, msg, modulus);
            assert_eq!(decrypt(cks, &ct, modulus), msg % modulus.0);

            let ct = encrypt_compressed(cks, msg, modulus).decompress();
            assert_eq!(decrypt(cks, &ct, modulus), msg % modulus.0);
        }
    }
}
