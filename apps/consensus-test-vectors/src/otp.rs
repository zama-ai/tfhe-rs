use serde::Serialize;
use sha3::{Digest, Sha3_256};

use tfhe::prelude::*;
use tfhe::safe_serialization::safe_serialize;
use tfhe::shortint::parameters::MetaParameters;
use tfhe::transciphering::OneTimePadPlainSecretMask;
use tfhe::{ClientKey, OneTimePadFheSecretMask};

use super::{RAND_SEED, SERIALIZATION_SIZE_LIMIT};

/// (OPRF seed, number of pad bits)
const CASES: [(&str, u64); 2] = [("tfhe-otp-kat-0", 64), ("tfhe-otp-kat-1", 128)];

#[derive(Serialize)]
pub(super) struct OneTimePadTestVectors {
    parameters: MetaParameters,
    rand_seed: u128,
    cases: Vec<OneTimePadTestVector>,
}

#[derive(Serialize)]
struct OneTimePadTestVector {
    oprf_seed: &'static str,
    n_bits: u64,
    plain_mask: OneTimePadPlainSecretMask,
    /// SHA3-256 of the `safe_serialize`d `CompressedOneTimePadFheSecretMask`
    compressed_fhe_mask_digest: String,
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Generates the pads of [`CASES`] with the server key set for the current thread
pub(super) fn generate_test_vectors(
    parameters: MetaParameters,
    client_key: &ClientKey,
) -> OneTimePadTestVectors {
    let cases = CASES
        .iter()
        .map(|&(oprf_seed, n_bits)| {
            let fhe_mask =
                OneTimePadFheSecretMask::new_random(oprf_seed.as_bytes(), n_bits).unwrap();
            let plain_mask: OneTimePadPlainSecretMask = fhe_mask.decrypt(client_key);

            let mut serialized = Vec::new();
            safe_serialize(
                &fhe_mask.compress().unwrap(),
                &mut serialized,
                SERIALIZATION_SIZE_LIMIT,
            )
            .unwrap();

            OneTimePadTestVector {
                oprf_seed,
                n_bits,
                plain_mask,
                compressed_fhe_mask_digest: hex(&Sha3_256::digest(serialized)),
            }
        })
        .collect();

    OneTimePadTestVectors {
        parameters,
        rand_seed: RAND_SEED,
        cases,
    }
}
