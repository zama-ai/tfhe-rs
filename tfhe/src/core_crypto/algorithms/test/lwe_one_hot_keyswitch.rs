use super::*;
use crate::conformance::ParameterSetConformant;
use crate::core_crypto::algorithms::lwe_one_hot_keyswitch::one_hot_keyswitch_list_max_group_size;
use crate::core_crypto::commons::math::random::{CompressionSeed, Seed};

const NB_TESTS: usize = 10;

const MESSAGE_MODULUS_LOG: usize = 4;

// DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
// computations
const INPUT_NOISE_STD_DEV: StandardDev = StandardDev(0.00000000000000029403601535432533);
pub(super) const KS_NOISE_STD_DEV: StandardDev = StandardDev(0.000007069849454709433);

#[derive(Clone, Copy, Debug)]
pub(super) struct OneHotKeyswitchShape {
    pub(super) input_lwe_dimension: LweDimension,
    pub(super) output_lwe_dimension: LweDimension,
    pub(super) polynomial_size: PolynomialSize,
    pub(super) decomp_base_log: DecompositionBaseLog,
    pub(super) decomp_level_count: DecompositionLevelCount,
}

/// The multiples of an input key element at a level fill one GLWE ciphertext
const ONE_TABLE_A_GLWE: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(2048),
    output_lwe_dimension: LweDimension(768),
    polynomial_size: PolynomialSize(32),
    decomp_base_log: DecompositionBaseLog(6),
    decomp_level_count: DecompositionLevelCount(3),
};

/// The multiples of four input key elements and levels fill a GLWE ciphertext, half of the last
/// ciphertext encrypts zeros
pub(super) const FOUR_TABLES_A_GLWE_PADDED: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(742),
    output_lwe_dimension: LweDimension(768),
    polynomial_size: PolynomialSize(32),
    decomp_base_log: DecompositionBaseLog(4),
    decomp_level_count: DecompositionLevelCount(3),
};

/// Each multiple is an LWE ciphertext of its own
const ONE_MULTIPLE_A_GLWE: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(512),
    output_lwe_dimension: LweDimension(256),
    polynomial_size: PolynomialSize(1),
    decomp_base_log: DecompositionBaseLog(4),
    decomp_level_count: DecompositionLevelCount(3),
};

/// A base of 2, hence one multiple for each input key element and level, in GLWE ciphertexts of
/// GLWE dimension 1
const BASE_TWO_GLWE_DIMENSION_ONE: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(256),
    output_lwe_dimension: LweDimension(128),
    polynomial_size: PolynomialSize(128),
    decomp_base_log: DecompositionBaseLog(1),
    decomp_level_count: DecompositionLevelCount(16),
};

/// A single level
const ONE_LEVEL: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(256),
    output_lwe_dimension: LweDimension(128),
    polynomial_size: PolynomialSize(32),
    decomp_base_log: DecompositionBaseLog(12),
    decomp_level_count: DecompositionLevelCount(1),
};

pub(super) const SHAPES: [OneHotKeyswitchShape; 5] = [
    ONE_TABLE_A_GLWE,
    FOUR_TABLES_A_GLWE_PADDED,
    ONE_MULTIPLE_A_GLWE,
    BASE_TWO_GLWE_DIMENSION_ONE,
    ONE_LEVEL,
];

/// Two multiples a GLWE ciphertext, four GLWE ciphertexts for the multiples of an input key
/// element and a level
const PACKING_DEGREE_TWO: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(512),
    output_lwe_dimension: LweDimension(256),
    polynomial_size: PolynomialSize(2),
    decomp_base_log: DecompositionBaseLog(4),
    decomp_level_count: DecompositionLevelCount(3),
};

/// The shape of the keyswitch key of the shortint parameters
/// `V1_9_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_SECURITY_160_2M128`, from the LWE secret
/// key of a GLWE secret key of dimension 2 and polynomial size 2048: 32 GLWE ciphertexts for the
/// multiples of an input key element and a level, 1.14 GB at 32 bits
const KS32_ONE_HOT_SECURITY_160: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(4096),
    output_lwe_dimension: LweDimension(1056),
    polynomial_size: PolynomialSize(32),
    decomp_base_log: DecompositionBaseLog(11),
    decomp_level_count: DecompositionLevelCount(2),
};

/// The decomposition covers 32 bits: all the bits of a u32
pub(super) const THIRTY_TWO_DECOMPOSED_BITS: OneHotKeyswitchShape = OneHotKeyswitchShape {
    input_lwe_dimension: LweDimension(256),
    output_lwe_dimension: LweDimension(128),
    polynomial_size: PolynomialSize(64),
    decomp_base_log: DecompositionBaseLog(8),
    decomp_level_count: DecompositionLevelCount(4),
};

/// The body of the classic keyswitch, the reference for the body of the one-hot keyswitch: with a
/// key of zeros, the classic keyswitch outputs a zero mask and that body
fn classic_keyswitch_body<Scalar: UnsignedTorus>(
    input_lwe_ciphertext: &LweCiphertextOwned<Scalar>,
    output_lwe_dimension: LweDimension,
    output_ciphertext_modulus: CiphertextModulus<Scalar>,
) -> Scalar {
    let zero_ksk = LweKeyswitchKey::new(
        Scalar::ZERO,
        DecompositionBaseLog(1),
        DecompositionLevelCount(1),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        output_lwe_dimension,
        output_ciphertext_modulus,
    );
    let mut output_lwe_ciphertext = LweCiphertext::new(
        Scalar::ZERO,
        output_lwe_dimension.to_lwe_size(),
        output_ciphertext_modulus,
    );

    keyswitch_lwe_ciphertext(&zero_ksk, input_lwe_ciphertext, &mut output_lwe_ciphertext);

    assert!(output_lwe_ciphertext
        .get_mask()
        .as_ref()
        .iter()
        .all(|&element| element == Scalar::ZERO));
    *output_lwe_ciphertext.get_body().data
}

/// [`classic_keyswitch_body`] when the keyswitch goes to a smaller scalar type
fn classic_keyswitch_body_with_scalar_change<InputScalar, OutputScalar>(
    input_lwe_ciphertext: &LweCiphertextOwned<InputScalar>,
    output_lwe_dimension: LweDimension,
    output_ciphertext_modulus: CiphertextModulus<OutputScalar>,
) -> OutputScalar
where
    InputScalar: UnsignedTorus,
    OutputScalar: UnsignedTorus + CastFrom<InputScalar>,
{
    let zero_ksk = LweKeyswitchKey::new(
        OutputScalar::ZERO,
        DecompositionBaseLog(1),
        DecompositionLevelCount(1),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        output_lwe_dimension,
        output_ciphertext_modulus,
    );
    let mut output_lwe_ciphertext = LweCiphertext::new(
        OutputScalar::ZERO,
        output_lwe_dimension.to_lwe_size(),
        output_ciphertext_modulus,
    );

    keyswitch_lwe_ciphertext_with_scalar_change(
        &zero_ksk,
        input_lwe_ciphertext,
        &mut output_lwe_ciphertext,
    );

    assert!(output_lwe_ciphertext
        .get_mask()
        .as_ref()
        .iter()
        .all(|&element| element == OutputScalar::ZERO));
    *output_lwe_ciphertext.get_body().data
}

/// The one-hot keyswitch computed with the sample extraction of TFHE-rs: for each digit `d` that is
/// not zero, the LWE ciphertext extracted from the key at the position of the multiple `|d|` in the
/// layout of [`LweOneHotKeyswitchKey`], subtracted for a positive digit and added for a negative
/// one. The body starts from `body`.
fn one_hot_keyswitch_reference<InputScalar, OutputScalar>(
    lwe_one_hot_keyswitch_key: &LweOneHotKeyswitchKeyOwned<OutputScalar>,
    input_lwe_ciphertext: &LweCiphertextOwned<InputScalar>,
    body: OutputScalar,
) -> LweCiphertextOwned<OutputScalar>
where
    InputScalar: UnsignedTorus + CastInto<usize>,
    OutputScalar: UnsignedTorus,
{
    let output_lwe_size = lwe_one_hot_keyswitch_key
        .output_key_lwe_dimension()
        .to_lwe_size();
    let ciphertext_modulus = lwe_one_hot_keyswitch_key.ciphertext_modulus();
    let mut output_lwe_ciphertext =
        LweCiphertext::new(OutputScalar::ZERO, output_lwe_size, ciphertext_modulus);
    *output_lwe_ciphertext.get_mut_body().data = body;
    let mut extracted_lwe_ciphertext =
        LweCiphertext::new(OutputScalar::ZERO, output_lwe_size, ciphertext_modulus);

    let decomposer = SignedDecomposer::<InputScalar>::new(
        lwe_one_hot_keyswitch_key.decomposition_base_log(),
        lwe_one_hot_keyswitch_key.decomposition_level_count(),
    );
    let level_count = lwe_one_hot_keyswitch_key.decomposition_level_count().0;
    let multiple_count = 1 << (lwe_one_hot_keyswitch_key.decomposition_base_log().0 - 1);
    let polynomial_size = lwe_one_hot_keyswitch_key.polynomial_size().0;
    let glwe_list = lwe_one_hot_keyswitch_key.as_glwe_ciphertext_list();

    for (input_key_element_index, &input_mask_element) in
        input_lwe_ciphertext.get_mask().as_ref().iter().enumerate()
    {
        for term in decomposer.decompose(input_mask_element) {
            let digit = term.value();
            if digit == InputScalar::ZERO {
                continue;
            }

            let is_negative = digit >> (InputScalar::BITS - 1) == InputScalar::ONE;
            let multiple: usize = if is_negative {
                digit.wrapping_neg()
            } else {
                digit
            }
            .cast_into();
            assert!((1..=multiple_count).contains(&multiple));

            let position = (input_key_element_index * level_count + term.level().0 - 1)
                * multiple_count
                + multiple
                - 1;
            extract_lwe_sample_from_glwe_ciphertext(
                &glwe_list.get(position / polynomial_size),
                &mut extracted_lwe_ciphertext,
                MonomialDegree(position % polynomial_size),
            );

            if is_negative {
                lwe_ciphertext_add_assign(&mut output_lwe_ciphertext, &extracted_lwe_ciphertext);
            } else {
                lwe_ciphertext_sub_assign(&mut output_lwe_ciphertext, &extracted_lwe_ciphertext);
            }
        }
    }

    output_lwe_ciphertext
}

/// Keyswitch encryptions of every message, check each output bit for bit against
/// [`one_hot_keyswitch_reference`] with the body of the classic keyswitch, then decrypt it
fn lwe_encrypt_one_hot_ks_decrypt<InputScalar, OutputScalar>(
    shape: OneHotKeyswitchShape,
    input_ciphertext_modulus: CiphertextModulus<InputScalar>,
    output_ciphertext_modulus: CiphertextModulus<OutputScalar>,
    classic_keyswitch_body: fn(
        &LweCiphertextOwned<InputScalar>,
        LweDimension,
        CiphertextModulus<OutputScalar>,
    ) -> OutputScalar,
) where
    InputScalar: UnsignedTorus + CastFrom<u64> + CastInto<OutputScalar> + CastInto<usize>,
    OutputScalar: UnsignedTorus + CastFrom<u64> + CastFrom<usize>,
{
    let input_noise_distribution =
        DynamicDistribution::<InputScalar>::new_gaussian_from_std_dev(INPUT_NOISE_STD_DEV);
    let ks_noise_distribution =
        DynamicDistribution::<OutputScalar>::new_gaussian_from_std_dev(KS_NOISE_STD_DEV);

    let msg_modulus = 1u64 << MESSAGE_MODULUS_LOG;
    let input_delta =
        get_encoding_with_padding(input_ciphertext_modulus) / InputScalar::cast_from(msg_modulus);
    let output_msg_modulus = OutputScalar::cast_from(msg_modulus);
    let output_delta = get_encoding_with_padding(output_ciphertext_modulus) / output_msg_modulus;

    let mut rsc = TestResources::new();

    let input_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<InputScalar, _>(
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
        ks_noise_distribution,
        output_ciphertext_modulus,
        &mut rsc.encryption_random_generator,
    );

    assert!(check_encrypted_content_respects_mod(
        &ksk,
        output_ciphertext_modulus
    ));

    for msg in 0..msg_modulus {
        for _ in 0..NB_TESTS {
            let ct = allocate_and_encrypt_new_lwe_ciphertext(
                &input_lwe_sk,
                Plaintext(InputScalar::cast_from(msg) * input_delta),
                input_noise_distribution,
                input_ciphertext_modulus,
                &mut rsc.encryption_random_generator,
            );

            let mut output_ct = LweCiphertext::new(
                OutputScalar::ZERO,
                output_lwe_sk.lwe_dimension().to_lwe_size(),
                output_ciphertext_modulus,
            );

            one_hot_keyswitch_lwe_ciphertext(&ksk, &ct, &mut output_ct);

            assert!(check_encrypted_content_respects_mod(
                &output_ct,
                output_ciphertext_modulus
            ));

            let body =
                classic_keyswitch_body(&ct, shape.output_lwe_dimension, output_ciphertext_modulus);
            let reference = one_hot_keyswitch_reference(&ksk, &ct, body);
            assert_eq!(output_ct, reference, "{shape:?}");

            let decrypted = decrypt_lwe_ciphertext(&output_lwe_sk, &output_ct);

            let decoded = round_decode(decrypted.0, output_delta) % output_msg_modulus;

            assert_eq!(decoded, OutputScalar::cast_from(msg), "{shape:?}");
        }
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_decrypt_native_mod() {
    for shape in SHAPES {
        lwe_encrypt_one_hot_ks_decrypt::<u64, u64>(
            shape,
            CiphertextModulus::new_native(),
            CiphertextModulus::new_native(),
            classic_keyswitch_body,
        );
        lwe_encrypt_one_hot_ks_decrypt::<u32, u32>(
            shape,
            CiphertextModulus::new_native(),
            CiphertextModulus::new_native(),
            classic_keyswitch_body,
        );
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_switch_mod_decrypt_custom_mod() {
    for shape in SHAPES {
        lwe_encrypt_one_hot_ks_decrypt::<u64, u64>(
            shape,
            CiphertextModulus::new_native(),
            CiphertextModulus::try_new_power_of_2(32).unwrap(),
            classic_keyswitch_body,
        );
        lwe_encrypt_one_hot_ks_decrypt::<u64, u64>(
            shape,
            CiphertextModulus::try_new_power_of_2(48).unwrap(),
            CiphertextModulus::try_new_power_of_2(32).unwrap(),
            classic_keyswitch_body,
        );
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_switch_scalar_decrypt_native_mod() {
    for shape in SHAPES.into_iter().chain([THIRTY_TWO_DECOMPOSED_BITS]) {
        lwe_encrypt_one_hot_ks_decrypt::<u64, u32>(
            shape,
            CiphertextModulus::new_native(),
            CiphertextModulus::new_native(),
            classic_keyswitch_body_with_scalar_change,
        );
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_switch_scalar_decrypt_custom_mod() {
    for shape in SHAPES {
        lwe_encrypt_one_hot_ks_decrypt::<u64, u32>(
            shape,
            CiphertextModulus::try_new_power_of_2(48).unwrap(),
            CiphertextModulus::try_new_power_of_2(24).unwrap(),
            classic_keyswitch_body_with_scalar_change,
        );
    }
}

/// Keyswitch lists of encryptions of messages, of 0, 1, an odd number of ciphertexts and more than
/// one group of [`one_hot_keyswitch_lwe_ciphertext_list`], check each output bit for bit against
/// the keyswitch of its input alone, then decrypt it
fn lwe_encrypt_one_hot_ks_list_decrypt<InputScalar, OutputScalar>(
    shape: OneHotKeyswitchShape,
    input_ciphertext_modulus: CiphertextModulus<InputScalar>,
    output_ciphertext_modulus: CiphertextModulus<OutputScalar>,
) where
    InputScalar: UnsignedTorus + CastFrom<u64> + CastInto<OutputScalar> + CastInto<usize> + Sync,
    OutputScalar: UnsignedTorus + CastFrom<u64> + CastFrom<usize> + Send + Sync,
{
    let input_noise_distribution =
        DynamicDistribution::<InputScalar>::new_gaussian_from_std_dev(INPUT_NOISE_STD_DEV);
    let ks_noise_distribution =
        DynamicDistribution::<OutputScalar>::new_gaussian_from_std_dev(KS_NOISE_STD_DEV);

    let msg_modulus = 1u64 << MESSAGE_MODULUS_LOG;
    let input_delta =
        get_encoding_with_padding(input_ciphertext_modulus) / InputScalar::cast_from(msg_modulus);
    let output_msg_modulus = OutputScalar::cast_from(msg_modulus);
    let output_delta = get_encoding_with_padding(output_ciphertext_modulus) / output_msg_modulus;

    let mut rsc = TestResources::new();

    let input_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<InputScalar, _>(
        shape.input_lwe_dimension,
        &mut rsc.secret_random_generator,
    );
    let output_lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<OutputScalar, _>(
        shape.output_lwe_dimension,
        &mut rsc.secret_random_generator,
    );

    let ksk = par_allocate_and_generate_new_lwe_one_hot_keyswitch_key(
        &input_lwe_sk,
        &output_lwe_sk,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.polynomial_size,
        ks_noise_distribution,
        output_ciphertext_modulus,
        &mut rsc.encryption_random_generator,
    );

    let output_lwe_size = shape.output_lwe_dimension.to_lwe_size();
    let max_group_size = one_hot_keyswitch_list_max_group_size::<OutputScalar>(output_lwe_size);

    for ciphertext_count in [0, 1, 7, max_group_size + 3] {
        let msgs: Vec<u64> = (0..ciphertext_count as u64)
            .map(|index| index % msg_modulus)
            .collect();
        let plaintext_list = PlaintextList::from_container(
            msgs.iter()
                .map(|&msg| InputScalar::cast_from(msg) * input_delta)
                .collect::<Vec<_>>(),
        );

        let mut input_lwe_list = LweCiphertextList::new(
            InputScalar::ZERO,
            shape.input_lwe_dimension.to_lwe_size(),
            LweCiphertextCount(ciphertext_count),
            input_ciphertext_modulus,
        );
        // An empty list has no ciphertext to encrypt
        if ciphertext_count != 0 {
            encrypt_lwe_ciphertext_list(
                &input_lwe_sk,
                &mut input_lwe_list,
                &plaintext_list,
                input_noise_distribution,
                &mut rsc.encryption_random_generator,
            );
        }

        // The keyswitch overwrites the outputs
        let mut output_lwe_list = LweCiphertextList::new(
            OutputScalar::MAX,
            output_lwe_size,
            LweCiphertextCount(ciphertext_count),
            output_ciphertext_modulus,
        );

        one_hot_keyswitch_lwe_ciphertext_list(&ksk, &input_lwe_list, &mut output_lwe_list);

        let mut output_ct = LweCiphertext::new(
            OutputScalar::ZERO,
            output_lwe_size,
            output_ciphertext_modulus,
        );

        for ((input_ct, output_ct_of_list), &msg) in input_lwe_list
            .iter()
            .zip(output_lwe_list.iter())
            .zip(msgs.iter())
        {
            one_hot_keyswitch_lwe_ciphertext(&ksk, &input_ct, &mut output_ct);
            assert_eq!(
                output_ct_of_list.as_ref(),
                output_ct.as_ref(),
                "{shape:?}, {ciphertext_count} ciphertexts"
            );

            assert!(check_encrypted_content_respects_mod(
                &output_ct_of_list,
                output_ciphertext_modulus
            ));

            let decrypted = decrypt_lwe_ciphertext(&output_lwe_sk, &output_ct_of_list);

            let decoded = round_decode(decrypted.0, output_delta) % output_msg_modulus;

            assert_eq!(decoded, OutputScalar::cast_from(msg), "{shape:?}");
        }
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_list_decrypt_native_mod() {
    for shape in SHAPES.into_iter().chain([PACKING_DEGREE_TWO]) {
        lwe_encrypt_one_hot_ks_list_decrypt::<u64, u64>(
            shape,
            CiphertextModulus::new_native(),
            CiphertextModulus::new_native(),
        );
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_list_switch_mod_decrypt_custom_mod() {
    for shape in SHAPES.into_iter().chain([PACKING_DEGREE_TWO]) {
        lwe_encrypt_one_hot_ks_list_decrypt::<u64, u64>(
            shape,
            CiphertextModulus::try_new_power_of_2(48).unwrap(),
            CiphertextModulus::try_new_power_of_2(32).unwrap(),
        );
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_list_switch_scalar_decrypt_native_mod() {
    for shape in SHAPES
        .into_iter()
        .chain([PACKING_DEGREE_TWO, THIRTY_TWO_DECOMPOSED_BITS])
    {
        lwe_encrypt_one_hot_ks_list_decrypt::<u64, u32>(
            shape,
            CiphertextModulus::new_native(),
            CiphertextModulus::new_native(),
        );
    }
}

#[test]
fn test_lwe_encrypt_one_hot_ks_list_switch_scalar_decrypt_custom_mod() {
    for shape in SHAPES.into_iter().chain([PACKING_DEGREE_TWO]) {
        lwe_encrypt_one_hot_ks_list_decrypt::<u64, u32>(
            shape,
            CiphertextModulus::try_new_power_of_2(48).unwrap(),
            CiphertextModulus::try_new_power_of_2(24).unwrap(),
        );
    }
}

/// The keyswitch of the KeySwitch32 atomic pattern with a key of 1.14 GB
#[test]
fn test_lwe_encrypt_one_hot_ks_list_switch_scalar_decrypt_ks32_one_hot_security_160() {
    lwe_encrypt_one_hot_ks_list_decrypt::<u64, u32>(
        KS32_ONE_HOT_SECURITY_160,
        CiphertextModulus::new_native(),
        CiphertextModulus::new_native(),
    );
}

#[test]
#[should_panic(expected = "Mismatched LweCiphertextCount")]
fn test_one_hot_keyswitch_list_of_mismatched_counts_panics() {
    let shape = FOUR_TABLES_A_GLWE_PADDED;
    let ciphertext_modulus = CiphertextModulus::<u64>::new_native();
    let ksk = new_key(shape, ciphertext_modulus);
    let input_list = LweCiphertextList::new(
        0u64,
        shape.input_lwe_dimension.to_lwe_size(),
        LweCiphertextCount(2),
        ciphertext_modulus,
    );
    let mut output_list = LweCiphertextList::new(
        0u64,
        shape.output_lwe_dimension.to_lwe_size(),
        LweCiphertextCount(3),
        ciphertext_modulus,
    );

    one_hot_keyswitch_lwe_ciphertext_list(&ksk, &input_list, &mut output_list);
}

/// `SignedDecomposer` cannot decompose all the bits of the input scalar
#[test]
#[should_panic(expected = "smaller than the InputScalar bit count")]
fn test_one_hot_keyswitch_of_all_the_input_bits_panics() {
    let shape = THIRTY_TWO_DECOMPOSED_BITS;
    let ciphertext_modulus = CiphertextModulus::<u32>::new_native();
    let ksk = new_key(shape, ciphertext_modulus);
    let input_ct = LweCiphertext::new(
        0u32,
        shape.input_lwe_dimension.to_lwe_size(),
        ciphertext_modulus,
    );
    let mut output_ct = LweCiphertext::new(
        0u32,
        shape.output_lwe_dimension.to_lwe_size(),
        ciphertext_modulus,
    );

    one_hot_keyswitch_lwe_ciphertext(&ksk, &input_ct, &mut output_ct);
}

#[test]
#[should_panic(expected = "no greater than the bit count of the output CiphertextModulus")]
fn test_one_hot_keyswitch_past_the_output_modulus_bits_panics() {
    // 12 decomposed bits for an output modulus of 2^8
    let shape = FOUR_TABLES_A_GLWE_PADDED;
    let output_ciphertext_modulus = CiphertextModulus::<u64>::try_new_power_of_2(8).unwrap();
    let ksk = new_key(shape, output_ciphertext_modulus);
    let input_ct = LweCiphertext::new(
        0u64,
        shape.input_lwe_dimension.to_lwe_size(),
        CiphertextModulus::new_native(),
    );
    let mut output_ct = LweCiphertext::new(
        0u64,
        shape.output_lwe_dimension.to_lwe_size(),
        output_ciphertext_modulus,
    );

    one_hot_keyswitch_lwe_ciphertext(&ksk, &input_ct, &mut output_ct);
}

fn conformance_params(shape: OneHotKeyswitchShape) -> LweOneHotKeyswitchKeyConformanceParams<u64> {
    LweOneHotKeyswitchKeyConformanceParams {
        decomp_base_log: shape.decomp_base_log,
        decomp_level_count: shape.decomp_level_count,
        input_lwe_dimension: shape.input_lwe_dimension,
        output_lwe_dimension: shape.output_lwe_dimension,
        polynomial_size: shape.polynomial_size,
        ciphertext_modulus: CiphertextModulus::new_native(),
    }
}

fn new_key<Scalar: UnsignedInteger>(
    shape: OneHotKeyswitchShape,
    ciphertext_modulus: CiphertextModulus<Scalar>,
) -> LweOneHotKeyswitchKeyOwned<Scalar> {
    LweOneHotKeyswitchKey::new(
        Scalar::ZERO,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.input_lwe_dimension,
        shape.output_lwe_dimension,
        shape.polynomial_size,
        ciphertext_modulus,
    )
}

fn new_native_key(shape: OneHotKeyswitchShape) -> LweOneHotKeyswitchKeyOwned<u64> {
    new_key(shape, CiphertextModulus::new_native())
}

fn new_native_seeded_key(shape: OneHotKeyswitchShape) -> SeededLweOneHotKeyswitchKeyOwned<u64> {
    SeededLweOneHotKeyswitchKey::new(
        0u64,
        shape.decomp_base_log,
        shape.decomp_level_count,
        shape.input_lwe_dimension,
        shape.output_lwe_dimension,
        shape.polynomial_size,
        CompressionSeed::from(Seed(0)),
        CiphertextModulus::new_native(),
    )
}

/// The keys of the conformance tests: the standard key and the seeded key share their conformance
/// parameters
trait ConformanceTestKey:
    AsRef<[u64]>
    + serde::Serialize
    + serde::de::DeserializeOwned
    + ParameterSetConformant<ParameterSet = LweOneHotKeyswitchKeyConformanceParams<u64>>
{
    fn new_native(shape: OneHotKeyswitchShape) -> Self;

    /// The number of elements of a GLWE ciphertext of the key
    fn glwe_ciphertext_len(shape: OneHotKeyswitchShape) -> usize;
}

impl ConformanceTestKey for LweOneHotKeyswitchKeyOwned<u64> {
    fn new_native(shape: OneHotKeyswitchShape) -> Self {
        new_native_key(shape)
    }

    fn glwe_ciphertext_len(shape: OneHotKeyswitchShape) -> usize {
        lwe_one_hot_keyswitch_key_glwe_size(shape.output_lwe_dimension, shape.polynomial_size).0
            * shape.polynomial_size.0
    }
}

impl ConformanceTestKey for SeededLweOneHotKeyswitchKeyOwned<u64> {
    fn new_native(shape: OneHotKeyswitchShape) -> Self {
        new_native_seeded_key(shape)
    }

    fn glwe_ciphertext_len(shape: OneHotKeyswitchShape) -> usize {
        // Only the body of the ciphertext is stored
        shape.polynomial_size.0
    }
}

fn lwe_one_hot_keyswitch_key_conformance<Key: ConformanceTestKey>() {
    let shape = FOUR_TABLES_A_GLWE_PADDED;
    let ksk = Key::new_native(shape);
    assert!(ksk.is_conformant(&conformance_params(shape)));

    let wrong_shapes = [
        OneHotKeyswitchShape {
            decomp_base_log: DecompositionBaseLog(shape.decomp_base_log.0 + 1),
            ..shape
        },
        OneHotKeyswitchShape {
            decomp_level_count: DecompositionLevelCount(shape.decomp_level_count.0 + 1),
            ..shape
        },
        OneHotKeyswitchShape {
            input_lwe_dimension: LweDimension(shape.input_lwe_dimension.0 + 1),
            ..shape
        },
        OneHotKeyswitchShape {
            output_lwe_dimension: LweDimension(
                shape.output_lwe_dimension.0 + shape.polynomial_size.0,
            ),
            ..shape
        },
        OneHotKeyswitchShape {
            polynomial_size: PolynomialSize(shape.polynomial_size.0 * 2),
            ..shape
        },
    ];
    // As many multiples as `shape`, hence keys of the same length: only the comparisons of the
    // parameters tell them apart
    let same_length_wrong_shapes = [
        OneHotKeyswitchShape {
            decomp_base_log: DecompositionBaseLog(3),
            decomp_level_count: DecompositionLevelCount(6),
            ..shape
        },
        OneHotKeyswitchShape {
            input_lwe_dimension: LweDimension(1113),
            decomp_level_count: DecompositionLevelCount(2),
            ..shape
        },
    ];
    for wrong_shape in same_length_wrong_shapes {
        assert_eq!(
            Key::new_native(wrong_shape).as_ref().len(),
            ksk.as_ref().len()
        );
    }
    for wrong_shape in wrong_shapes.into_iter().chain(same_length_wrong_shapes) {
        assert!(!ksk.is_conformant(&conformance_params(wrong_shape)));
        assert!(!Key::new_native(wrong_shape).is_conformant(&conformance_params(shape)));
    }

    let wrong_modulus = LweOneHotKeyswitchKeyConformanceParams {
        ciphertext_modulus: CiphertextModulus::try_new_power_of_2(32).unwrap(),
        ..conformance_params(shape)
    };
    assert!(!ksk.is_conformant(&wrong_modulus));

    // Parameters that no key can have are refused without a panic
    let impossible_shapes = [
        OneHotKeyswitchShape {
            polynomial_size: PolynomialSize(0),
            ..shape
        },
        OneHotKeyswitchShape {
            output_lwe_dimension: LweDimension(shape.output_lwe_dimension.0 + 1),
            ..shape
        },
        OneHotKeyswitchShape {
            decomp_base_log: DecompositionBaseLog(0),
            ..shape
        },
        OneHotKeyswitchShape {
            decomp_level_count: DecompositionLevelCount(65),
            ..shape
        },
    ];
    for impossible_shape in impossible_shapes {
        assert!(!ksk.is_conformant(&conformance_params(impossible_shape)));
    }
}

#[test]
fn test_lwe_one_hot_keyswitch_key_conformance() {
    lwe_one_hot_keyswitch_key_conformance::<LweOneHotKeyswitchKeyOwned<u64>>();
}

#[test]
fn test_seeded_lwe_one_hot_keyswitch_key_conformance() {
    lwe_one_hot_keyswitch_key_conformance::<SeededLweOneHotKeyswitchKeyOwned<u64>>();
}

fn lwe_one_hot_keyswitch_key_with_tampered_length_is_not_conformant<Key: ConformanceTestKey>() {
    let shape = FOUR_TABLES_A_GLWE_PADDED;
    let ksk = Key::new_native(shape);

    // bincode writes the length of the container as a little-endian u64, then its elements: drop
    // the last ciphertext of the key
    let mut bytes = bincode::serialize(&ksk).unwrap();
    let len = ksk.as_ref().len();
    let tampered_len = len - Key::glwe_ciphertext_len(shape);
    assert_eq!(bytes[..8], (len as u64).to_le_bytes());
    bytes[..8].copy_from_slice(&(tampered_len as u64).to_le_bytes());
    bytes.drain(8 + tampered_len * 8..8 + len * 8);

    let tampered: Key = bincode::deserialize(&bytes).unwrap();
    assert_eq!(tampered.as_ref().len(), tampered_len);
    assert!(!tampered.is_conformant(&conformance_params(shape)));
}

#[test]
fn test_lwe_one_hot_keyswitch_key_with_tampered_length_is_not_conformant() {
    lwe_one_hot_keyswitch_key_with_tampered_length_is_not_conformant::<
        LweOneHotKeyswitchKeyOwned<u64>,
    >();
}

#[test]
fn test_seeded_lwe_one_hot_keyswitch_key_with_tampered_length_is_not_conformant() {
    lwe_one_hot_keyswitch_key_with_tampered_length_is_not_conformant::<
        SeededLweOneHotKeyswitchKeyOwned<u64>,
    >();
}

fn lwe_one_hot_keyswitch_key_with_tampered_parameters_is_not_conformant<Key: ConformanceTestKey>() {
    let shape = FOUR_TABLES_A_GLWE_PADDED;
    let ksk = Key::new_native(shape);
    let bytes = bincode::serialize(&ksk).unwrap();

    // bincode writes the container, its length as a little-endian u64 then its elements, then each
    // parameter as a little-endian u64, in the order of the fields of the key
    let parameters = [
        shape.decomp_base_log.0,
        shape.decomp_level_count.0,
        shape.input_lwe_dimension.0,
        shape.output_lwe_dimension.0,
        shape.polynomial_size.0,
    ];
    let parameters_offset = 8 + ksk.as_ref().len() * 8;

    for (index, parameter) in parameters.into_iter().enumerate() {
        let offset = parameters_offset + index * 8;
        let mut tampered_bytes = bytes.clone();
        assert_eq!(
            tampered_bytes[offset..offset + 8],
            (parameter as u64).to_le_bytes()
        );
        tampered_bytes[offset..offset + 8].copy_from_slice(&(parameter as u64 + 1).to_le_bytes());

        // The container keeps its length: only the comparison of the parameter rejects the key
        let tampered: Key = bincode::deserialize(&tampered_bytes).unwrap();
        assert_eq!(tampered.as_ref().len(), ksk.as_ref().len());
        assert!(
            !tampered.is_conformant(&conformance_params(shape)),
            "parameter {index}"
        );
    }
}

#[test]
fn test_lwe_one_hot_keyswitch_key_with_tampered_parameters_is_not_conformant() {
    lwe_one_hot_keyswitch_key_with_tampered_parameters_is_not_conformant::<
        LweOneHotKeyswitchKeyOwned<u64>,
    >();
}

#[test]
fn test_seeded_lwe_one_hot_keyswitch_key_with_tampered_parameters_is_not_conformant() {
    lwe_one_hot_keyswitch_key_with_tampered_parameters_is_not_conformant::<
        SeededLweOneHotKeyswitchKeyOwned<u64>,
    >();
}
