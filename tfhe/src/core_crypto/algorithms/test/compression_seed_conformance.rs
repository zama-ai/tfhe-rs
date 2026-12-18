use crate::conformance::ParameterSetConformant;
use crate::core_crypto::commons::math::random::CompressionSeed;
use crate::core_crypto::commons::parameters::{
    CiphertextModulus, DecompositionBaseLog, DecompositionLevelCount, GgswCiphertextCount,
    GlweDimension, GlweSize, LweDimension, LweSize, PolynomialSize,
};
use crate::core_crypto::entities::*;
use tfhe_csprng::generators::aes_ctr::{AesCtrParams, AesIndex, ByteIndex, TableIndex};
use tfhe_csprng::seeders::{Seed, SeedKind, XofSeed};

fn seed_kinds() -> [SeedKind; 3] {
    [
        SeedKind::Ctr(Seed(0)),
        SeedKind::xof_aes128(XofSeed::new_u128(0, *b"TFHEtest")),
        SeedKind::xof_aes256(XofSeed::new_u128(0, *b"TFHEtest")),
    ]
}

/// Table index with a byte index out of range, it cannot be built through the public API but can
/// be obtained by deserializing untrusted data
fn invalid_table_index() -> TableIndex {
    let bytes = bincode::serialize(&(0u128, 16usize)).unwrap();
    bincode::deserialize(&bytes).unwrap()
}

/// Seeds that cannot be used to decompress the entity (the AES-CTR byte index is out of range or
/// there are only a few bytes left in the stream)
fn invalid_seeds() -> Vec<CompressionSeed> {
    let mut seeds = Vec::new();

    for seed in seed_kinds() {
        seeds.push(CompressionSeed::from(AesCtrParams {
            seed: seed.clone(),
            first_index: invalid_table_index(),
        }));

        let last_block_index = match seed {
            SeedKind::Xof {
                aes: tfhe_csprng::seeders::AesVariant::Aes256,
                ..
            } => AesIndex((1 << 64) - 1),
            _ => AesIndex(u128::MAX),
        };
        seeds.push(CompressionSeed::from(AesCtrParams {
            seed,
            first_index: TableIndex::new(last_block_index, ByteIndex(0)),
        }));
    }

    seeds
}

fn valid_seeds() -> Vec<CompressionSeed> {
    seed_kinds()
        .into_iter()
        .map(|seed| CompressionSeed::from(AesCtrParams::from(seed)))
        .collect()
}

#[test]
fn test_seeded_lwe_ciphertext_conformance_checks_seed() {
    let params = LweCiphertextConformanceParams {
        lwe_dim: LweDimension(600),
        ct_modulus: CiphertextModulus::<u64>::new_native(),
    };

    let build = |seed| {
        SeededLweCiphertext::from_scalar(
            0u64,
            params.lwe_dim.to_lwe_size(),
            seed,
            params.ct_modulus,
        )
    };

    for seed in valid_seeds() {
        assert!(build(seed).is_conformant(&params));
    }

    for seed in invalid_seeds() {
        assert!(!build(seed).is_conformant(&params));
    }
}

#[test]
fn test_seeded_ggsw_ciphertext_list_conformance_checks_seed() {
    let params = GgswCiphertextListConformanceParams {
        len: 4,
        glwe_size: GlweSize(2),
        polynomial_size: PolynomialSize(256),
        decomp_base_log: DecompositionBaseLog(8),
        decomp_level_count: DecompositionLevelCount(2),
        ciphertext_modulus: CiphertextModulus::<u64>::new_native(),
    };

    let build = |seed| {
        SeededGgswCiphertextList::new(
            0u64,
            params.glwe_size,
            params.polynomial_size,
            params.decomp_base_log,
            params.decomp_level_count,
            GgswCiphertextCount(params.len),
            seed,
            params.ciphertext_modulus,
        )
    };

    for seed in valid_seeds() {
        assert!(build(seed).is_conformant(&params));
    }

    for seed in invalid_seeds() {
        assert!(!build(seed).is_conformant(&params));
    }
}

#[test]
fn test_seeded_lwe_packing_keyswitch_key_conformance_checks_seed() {
    let params = LwePackingKeyswitchKeyConformanceParams {
        decomp_base_log: DecompositionBaseLog(8),
        decomp_level_count: DecompositionLevelCount(2),
        input_lwe_dimension: LweDimension(16),
        output_glwe_size: GlweSize(2),
        output_polynomial_size: PolynomialSize(256),
        ciphertext_modulus: CiphertextModulus::<u64>::new_native(),
    };

    let build = |seed| {
        SeededLwePackingKeyswitchKey::new(
            0u64,
            params.decomp_base_log,
            params.decomp_level_count,
            params.input_lwe_dimension,
            params.output_glwe_size.to_glwe_dimension(),
            params.output_polynomial_size,
            seed,
            params.ciphertext_modulus,
        )
    };

    for seed in valid_seeds() {
        assert!(build(seed).is_conformant(&params));
    }

    for seed in invalid_seeds() {
        assert!(!build(seed).is_conformant(&params));
    }
}

#[test]
fn test_seeded_lwe_keyswitch_key_conformance_checks_seed() {
    let params = LweKeyswitchKeyConformanceParams {
        decomp_base_log: DecompositionBaseLog(8),
        decomp_level_count: DecompositionLevelCount(2),
        output_lwe_size: LweSize(601),
        input_lwe_dimension: LweDimension(16),
        ciphertext_modulus: CiphertextModulus::<u64>::new_native(),
    };

    let build = |seed| {
        SeededLweKeyswitchKey::new(
            0u64,
            params.decomp_base_log,
            params.decomp_level_count,
            params.input_lwe_dimension,
            params.output_lwe_size.to_lwe_dimension(),
            seed,
            params.ciphertext_modulus,
        )
    };

    for seed in valid_seeds() {
        assert!(build(seed).is_conformant(&params));
    }

    for seed in invalid_seeds() {
        assert!(!build(seed).is_conformant(&params));
    }
}

#[test]
fn test_seeded_glwe_ciphertext_conformance_checks_seed() {
    let params = GlweCiphertextConformanceParams {
        glwe_dim: GlweDimension(1),
        polynomial_size: PolynomialSize(256),
        ct_modulus: CiphertextModulus::<u64>::new_native(),
    };

    let build = |seed| {
        SeededGlweCiphertext::new(
            0u64,
            params.glwe_dim.to_glwe_size(),
            params.polynomial_size,
            seed,
            params.ct_modulus,
        )
    };

    for seed in valid_seeds() {
        assert!(build(seed).is_conformant(&params));
    }

    for seed in invalid_seeds() {
        assert!(!build(seed).is_conformant(&params));
    }
}

#[test]
fn test_seeded_lwe_compact_public_key_conformance_checks_seed() {
    let params = LweCompactPublicKeyConformanceParams {
        encryption_lwe_dimension: LweDimension(256),
        ciphertext_modulus: CiphertextModulus::<u64>::new_native(),
    };

    let build = |seed| {
        SeededLweCompactPublicKey::new(
            0u64,
            params.encryption_lwe_dimension,
            seed,
            params.ciphertext_modulus,
        )
    };

    for seed in valid_seeds() {
        assert!(build(seed).is_conformant(&params));
    }

    for seed in invalid_seeds() {
        assert!(!build(seed).is_conformant(&params));
    }
}
