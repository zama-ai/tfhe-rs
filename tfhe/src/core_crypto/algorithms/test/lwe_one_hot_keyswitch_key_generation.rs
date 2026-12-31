use super::lwe_one_hot_keyswitch::{
    OneHotKeyswitchShape, FOUR_TABLES_A_GLWE_PADDED, KS_NOISE_STD_DEV, SHAPES,
    THIRTY_TWO_DECOMPOSED_BITS,
};
use super::*;
use crate::core_crypto::commons::generators::DeterministicSeeder;
use crate::core_crypto::commons::math::decomposition::DecompositionLevel;

/// Check, with a noiseless key, that each coefficient of the plaintexts of the key is the multiple
/// the layout of [`LweOneHotKeyswitchKey`] puts there.
fn lwe_one_hot_keyswitch_key_generation<OutputScalar>(shape: OneHotKeyswitchShape)
where
    OutputScalar: UnsignedTorus + CastFrom<u64> + CastFrom<usize>,
{
    let ciphertext_modulus = CiphertextModulus::<OutputScalar>::new_native();
    let noiseless_distribution =
        DynamicDistribution::<OutputScalar>::new_gaussian_from_std_dev(StandardDev(0.0));

    let mut rsc = TestResources::new();

    let input_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<u64, _>(
        shape.input_lwe_dimension,
        &mut rsc.secret_random_generator,
    );
    let output_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<OutputScalar, _>(
        shape.output_lwe_dimension,
        &mut rsc.secret_random_generator,
    );

    let ksk = allocate_and_generate_new_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.polynomial_size,
        noiseless_distribution,
        ciphertext_modulus,
        &mut rsc.encryption_random_generator,
    );

    let output_glwe_sk =
        GlweSecretKey::from_container(output_lwe_sk.as_ref(), shape.polynomial_size);
    let mut decrypted = PlaintextList::new(
        OutputScalar::ZERO,
        PlaintextCount(ksk.glwe_ciphertext_count().0 * shape.polynomial_size.0),
    );
    decrypt_glwe_ciphertext_list(
        &output_glwe_sk,
        &ksk.as_glwe_ciphertext_list(),
        &mut decrypted,
    );

    let base_log = shape.decomp_base_log.0;
    let level_count = shape.decomp_level_count.0;
    let multiple_count = 1 << (base_log - 1);

    for (position, decrypted) in decrypted.iter().enumerate() {
        let input_key_element_index = position / (level_count * multiple_count);

        if input_key_element_index >= shape.input_lwe_dimension.0 {
            // The coefficients past the last multiple encrypt zero
            assert_eq!(
                *decrypted.0,
                OutputScalar::ZERO,
                "{shape:?}, position {position}"
            );
            continue;
        }

        let level = position / multiple_count % level_count + 1;
        let multiple = position % multiple_count + 1;
        let input_key_element = input_lwe_sk.as_ref()[input_key_element_index];
        let expected = OutputScalar::cast_from(multiple as u64 * input_key_element)
            << (OutputScalar::BITS - base_log * level);

        assert_eq!(*decrypted.0, expected, "{shape:?}, position {position}");

        let (glwe_index, coefficient) =
            ksk.multiple_position(input_key_element_index, DecompositionLevel(level), multiple);
        assert_eq!(
            glwe_index * shape.polynomial_size.0 + coefficient.0,
            position,
            "{shape:?}"
        );
    }
}

fn lwe_one_hot_keyswitch_key_parallel_generation_equivalence<OutputScalar>(
    shape: OneHotKeyswitchShape,
) where
    OutputScalar: UnsignedTorus + CastFrom<u64> + CastFrom<usize> + Sync + Send,
{
    let ciphertext_modulus = CiphertextModulus::<OutputScalar>::new_native();
    let ks_noise_distribution =
        DynamicDistribution::<OutputScalar>::new_gaussian_from_std_dev(KS_NOISE_STD_DEV);

    let mut rsc = TestResources::new();
    let mask_seed = rsc.seeder.seed();
    let deterministic_seeder_seed = rsc.seeder.seed();

    let input_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<u64, _>(
        shape.input_lwe_dimension,
        &mut rsc.secret_random_generator,
    );
    let output_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<OutputScalar, _>(
        shape.output_lwe_dimension,
        &mut rsc.secret_random_generator,
    );

    let mut encryption_generator = EncryptionRandomGenerator::<DefaultRandomGenerator>::new(
        mask_seed,
        &mut DeterministicSeeder::<DefaultRandomGenerator>::new(deterministic_seeder_seed),
    );
    let sequential_ksk = allocate_and_generate_new_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.polynomial_size,
        ks_noise_distribution,
        ciphertext_modulus,
        &mut encryption_generator,
    );

    let mut encryption_generator = EncryptionRandomGenerator::<DefaultRandomGenerator>::new(
        mask_seed,
        &mut DeterministicSeeder::<DefaultRandomGenerator>::new(deterministic_seeder_seed),
    );
    let parallel_ksk = par_allocate_and_generate_new_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.polynomial_size,
        ks_noise_distribution,
        ciphertext_modulus,
        &mut encryption_generator,
    );

    assert_eq!(sequential_ksk, parallel_ksk, "{shape:?}");
}

/// Check that a seeded key decompresses, sequentially or in parallel, to the key generated from an
/// encryption generator built from the same seeds, and that its parallel generation gives the same
/// seeded key.
fn seeded_lwe_one_hot_keyswitch_key_generation_equivalence<OutputScalar>(
    shape: OneHotKeyswitchShape,
) where
    OutputScalar: UnsignedTorus + CastFrom<u64> + CastFrom<usize> + Sync + Send,
{
    let ciphertext_modulus = CiphertextModulus::<OutputScalar>::new_native();
    let ks_noise_distribution =
        DynamicDistribution::<OutputScalar>::new_gaussian_from_std_dev(KS_NOISE_STD_DEV);

    let mut rsc = TestResources::new();
    let mask_seed = rsc.seeder.seed();
    let deterministic_seeder_seed = rsc.seeder.seed();

    let input_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<u64, _>(
        shape.input_lwe_dimension,
        &mut rsc.secret_random_generator,
    );
    let output_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<OutputScalar, _>(
        shape.output_lwe_dimension,
        &mut rsc.secret_random_generator,
    );

    let mut encryption_generator = EncryptionRandomGenerator::<DefaultRandomGenerator>::new(
        mask_seed,
        &mut DeterministicSeeder::<DefaultRandomGenerator>::new(deterministic_seeder_seed),
    );
    let ksk = allocate_and_generate_new_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.polynomial_size,
        ks_noise_distribution,
        ciphertext_modulus,
        &mut encryption_generator,
    );

    let new_seeded_ksk = || {
        SeededLweOneHotKeyswitchKey::new(
            OutputScalar::ZERO,
            shape.decomp_base_log,
            shape.decomp_level_count,
            shape.input_lwe_dimension,
            shape.output_lwe_dimension,
            shape.polynomial_size,
            mask_seed.into(),
            ciphertext_modulus,
        )
    };

    let mut seeded_ksk = new_seeded_ksk();
    generate_seeded_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        &mut seeded_ksk,
        ks_noise_distribution,
        &mut DeterministicSeeder::<DefaultRandomGenerator>::new(deterministic_seeder_seed),
    );

    let mut par_seeded_ksk = new_seeded_ksk();
    par_generate_seeded_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        &mut par_seeded_ksk,
        ks_noise_distribution,
        &mut DeterministicSeeder::<DefaultRandomGenerator>::new(deterministic_seeder_seed),
    );

    assert_eq!(seeded_ksk, par_seeded_ksk, "{shape:?}");

    let decompressed_ksk = seeded_ksk
        .as_view()
        .decompress_into_lwe_one_hot_keyswitch_key();
    assert_eq!(ksk, decompressed_ksk, "{shape:?}");

    let par_decompressed_ksk = seeded_ksk
        .as_view()
        .par_decompress_into_lwe_one_hot_keyswitch_key();
    assert_eq!(ksk, par_decompressed_ksk, "{shape:?}");
}

#[test]
fn test_seeded_lwe_one_hot_keyswitch_key_generation_equivalence() {
    for shape in SHAPES {
        seeded_lwe_one_hot_keyswitch_key_generation_equivalence::<u64>(shape);
        seeded_lwe_one_hot_keyswitch_key_generation_equivalence::<u32>(shape);
    }
}

#[test]
fn test_lwe_one_hot_keyswitch_key_parallel_generation_equivalence() {
    for shape in SHAPES {
        lwe_one_hot_keyswitch_key_parallel_generation_equivalence::<u64>(shape);
        lwe_one_hot_keyswitch_key_parallel_generation_equivalence::<u32>(shape);
    }
}

#[test]
fn test_lwe_one_hot_keyswitch_key_generation_u64() {
    for shape in SHAPES {
        lwe_one_hot_keyswitch_key_generation::<u64>(shape);
    }
}

#[test]
fn test_lwe_one_hot_keyswitch_key_generation_u32() {
    for shape in SHAPES {
        lwe_one_hot_keyswitch_key_generation::<u32>(shape);
    }
}

fn generate_lwe_one_hot_keyswitch_key<Scalar>(
    shape: OneHotKeyswitchShape,
    ciphertext_modulus: CiphertextModulus<Scalar>,
) -> LweOneHotKeyswitchKeyOwned<Scalar>
where
    Scalar: UnsignedTorus + CastFrom<usize>,
{
    let mut rsc = TestResources::new();

    let input_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<Scalar, _>(
        shape.input_lwe_dimension,
        &mut rsc.secret_random_generator,
    );
    let output_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<Scalar, _>(
        shape.output_lwe_dimension,
        &mut rsc.secret_random_generator,
    );

    allocate_and_generate_new_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.polynomial_size,
        DynamicDistribution::<Scalar>::new_gaussian_from_std_dev(KS_NOISE_STD_DEV),
        ciphertext_modulus,
        &mut rsc.encryption_random_generator,
    )
}

/// A key that the keyswitch cannot use: `SignedDecomposer` cannot decompose all the bits of the
/// input scalar
#[test]
#[should_panic(expected = "smaller than the InputScalar bit count")]
fn test_lwe_one_hot_keyswitch_key_generation_of_all_the_input_bits_panics() {
    generate_lwe_one_hot_keyswitch_key::<u32>(
        THIRTY_TWO_DECOMPOSED_BITS,
        CiphertextModulus::new_native(),
    );
}

#[test]
#[should_panic(expected = "no greater than the bit count of the LweOneHotKeyswitchKey")]
fn test_lwe_one_hot_keyswitch_key_generation_past_the_modulus_bits_panics() {
    // 12 decomposed bits for a modulus of 2^8
    generate_lwe_one_hot_keyswitch_key::<u64>(
        FOUR_TABLES_A_GLWE_PADDED,
        CiphertextModulus::try_new_power_of_2(8).unwrap(),
    );
}
