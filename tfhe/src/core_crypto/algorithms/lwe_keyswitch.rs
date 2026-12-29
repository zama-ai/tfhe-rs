//! Module containing primitives pertaining to [`LWE ciphertext
//! keyswitch`](`LweKeyswitchKey#lwe-keyswitch`).

use crate::core_crypto::algorithms::slice_algorithms::*;
use crate::core_crypto::commons::ciphertext_modulus::CiphertextModulusKind;
use crate::core_crypto::commons::math::decomposition::{
    SignedDecomposer, SignedDecomposerNonNative,
};
use crate::core_crypto::commons::parameters::{
    DecompositionBaseLog, DecompositionLevelCount, LweSize, ThreadCount,
};
use crate::core_crypto::commons::traits::*;
use crate::core_crypto::entities::*;
use rayon::prelude::*;

/// Keyswitch an [`LWE ciphertext`](`LweCiphertext`) encrypted under an
/// [`LWE secret key`](`LweSecretKey`) to another [`LWE secret key`](`LweSecretKey`).
///
/// Automatically dispatches to [`keyswitch_lwe_ciphertext_native_mod_compatible`] or
/// [`keyswitch_lwe_ciphertext_other_mod`] depending on the ciphertext modulus of the input
/// `lwe_keyswitch_key`.
///
/// # Formal Definition
///
/// See [`LWE keyswitch key`](`LweKeyswitchKey#lwe-keyswitch`).
///
/// # Example
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
/// // computations
/// // Define parameters for LweKeyswitchKey creation
/// let input_lwe_dimension = LweDimension(742);
/// let lwe_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.000007069849454709433), 0.0);
/// let output_lwe_dimension = LweDimension(2048);
/// let decomp_base_log = DecompositionBaseLog(3);
/// let decomp_level_count = DecompositionLevelCount(5);
/// let ciphertext_modulus = CiphertextModulus::new_native();
///
/// // Create the PRNG
/// let mut seeder = new_seeder();
/// let seeder = seeder.as_mut();
/// let mut encryption_generator =
///     EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
/// let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
///
/// // Create the LweSecretKey
/// let input_lwe_secret_key =
///     allocate_and_generate_new_binary_lwe_secret_key(input_lwe_dimension, &mut secret_generator);
/// let output_lwe_secret_key = allocate_and_generate_new_binary_lwe_secret_key(
///     output_lwe_dimension,
///     &mut secret_generator,
/// );
///
/// let ksk = allocate_and_generate_new_lwe_keyswitch_key(
///     &input_lwe_secret_key,
///     &output_lwe_secret_key,
///     decomp_base_log,
///     decomp_level_count,
///     lwe_noise_distribution,
///     ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// // Create the plaintext
/// let msg = 3u64;
/// let plaintext = Plaintext(msg << 60);
///
/// // Create a new LweCiphertext
/// let input_lwe = allocate_and_encrypt_new_lwe_ciphertext(
///     &input_lwe_secret_key,
///     plaintext,
///     lwe_noise_distribution,
///     ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// let mut output_lwe = LweCiphertext::new(
///     0,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     ciphertext_modulus,
/// );
///
/// keyswitch_lwe_ciphertext(&ksk, &input_lwe, &mut output_lwe);
///
/// let decrypted_plaintext = decrypt_lwe_ciphertext(&output_lwe_secret_key, &output_lwe);
///
/// // Round and remove encoding
/// // First create a decomposer working on the high 4 bits corresponding to our encoding.
/// let decomposer = SignedDecomposer::new(DecompositionBaseLog(4), DecompositionLevelCount(1));
///
/// let rounded = decomposer.closest_representable(decrypted_plaintext.0);
///
/// // Remove the encoding
/// let cleartext = rounded >> 60;
///
/// // Check we recovered the original message
/// assert_eq!(cleartext, msg);
/// ```
pub fn keyswitch_lwe_ciphertext<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
) where
    Scalar: UnsignedInteger,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    let ciphertext_modulus = lwe_keyswitch_key.ciphertext_modulus();

    if ciphertext_modulus.is_compatible_with_native_modulus() {
        keyswitch_lwe_ciphertext_native_mod_compatible(
            lwe_keyswitch_key,
            input_lwe_ciphertext,
            output_lwe_ciphertext,
        )
    } else {
        keyswitch_lwe_ciphertext_other_mod(
            lwe_keyswitch_key,
            input_lwe_ciphertext,
            output_lwe_ciphertext,
        )
    }
}

/// Specialized implementation of an LWE keyswitch when inputs have power of two moduli.
///
/// # Panics
///
/// Panics if the modulus of the inputs are not power of twos.
/// Panics if the output `output_lwe_ciphertext` modulus is not equal to the `lwe_keyswitch_key`
/// modulus.
pub fn keyswitch_lwe_ciphertext_native_mod_compatible<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
) where
    Scalar: UnsignedInteger,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    assert!(
        lwe_keyswitch_key.input_key_lwe_dimension()
            == input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched input LweDimension. \
        LweKeyswitchKey input LweDimension: {:?}, input LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );
    assert!(
        lwe_keyswitch_key.output_key_lwe_dimension()
            == output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched output LweDimension. \
        LweKeyswitchKey output LweDimension: {:?}, output LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );

    let output_ciphertext_modulus = output_lwe_ciphertext.ciphertext_modulus();

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus,
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, output LweCiphertext CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus
    );
    assert!(
        output_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    let input_ciphertext_modulus = input_lwe_ciphertext.ciphertext_modulus();

    assert!(
        input_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    // Clear the output ciphertext, as it will get updated gradually
    output_lwe_ciphertext.as_mut().fill(Scalar::ZERO);

    // Copy the input body to the output ciphertext
    *output_lwe_ciphertext.get_mut_body().data = *input_lwe_ciphertext.get_body().data;

    // If the moduli are not the same, we need to round the body in the output ciphertext
    if output_ciphertext_modulus != input_ciphertext_modulus
        && !output_ciphertext_modulus.is_native_modulus()
    {
        let modulus_bits = output_ciphertext_modulus.get_custom_modulus().ilog2() as usize;
        let output_decomposer = SignedDecomposer::new(
            DecompositionBaseLog(modulus_bits),
            DecompositionLevelCount(1),
        );

        *output_lwe_ciphertext.get_mut_body().data =
            output_decomposer.closest_representable(*output_lwe_ciphertext.get_mut_body().data);
    }

    // We instantiate a decomposer
    let decomposer = SignedDecomposer::new(
        lwe_keyswitch_key.decomposition_base_log(),
        lwe_keyswitch_key.decomposition_level_count(),
    );

    for (keyswitch_key_block, &input_mask_element) in lwe_keyswitch_key
        .iter()
        .zip(input_lwe_ciphertext.get_mask().as_ref())
    {
        let decomposition_iter = decomposer.decompose(input_mask_element);
        // Loop over the levels
        for (level_key_ciphertext, decomposed) in keyswitch_key_block.iter().zip(decomposition_iter)
        {
            slice_wrapping_sub_scalar_mul_assign(
                output_lwe_ciphertext.as_mut(),
                level_key_ciphertext.as_ref(),
                decomposed.value(),
            );
        }
    }
}

/// Specialized implementation of an LWE keyswitch when inputs have non power of two moduli.
///
/// # Panics
///
/// Panics if the modulus of the inputs are power of twos.
/// Panics if the modulus of the inputs are not all equal.
pub fn keyswitch_lwe_ciphertext_other_mod<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
) where
    Scalar: UnsignedInteger,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    assert!(
        lwe_keyswitch_key.input_key_lwe_dimension()
            == input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched input LweDimension. \
        LweKeyswitchKey input LweDimension: {:?}, input LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );
    assert!(
        lwe_keyswitch_key.output_key_lwe_dimension()
            == output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched output LweDimension. \
        LweKeyswitchKey output LweDimension: {:?}, output LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        output_lwe_ciphertext.ciphertext_modulus(),
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, output LweCiphertext CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        output_lwe_ciphertext.ciphertext_modulus()
    );

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        input_lwe_ciphertext.ciphertext_modulus(),
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, input LweCiphertext CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        input_lwe_ciphertext.ciphertext_modulus()
    );

    let ciphertext_modulus = lwe_keyswitch_key.ciphertext_modulus();

    assert!(
        !ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports non power of 2 moduli"
    );

    // Clear the output ciphertext, as it will get updated gradually
    output_lwe_ciphertext.as_mut().fill(Scalar::ZERO);

    // Copy the input body to the output ciphertext
    *output_lwe_ciphertext.get_mut_body().data = *input_lwe_ciphertext.get_body().data;

    // We instantiate a decomposer
    let decomposer = SignedDecomposerNonNative::new(
        lwe_keyswitch_key.decomposition_base_log(),
        lwe_keyswitch_key.decomposition_level_count(),
        ciphertext_modulus,
    );

    for (keyswitch_key_block, &input_mask_element) in lwe_keyswitch_key
        .iter()
        .zip(input_lwe_ciphertext.get_mask().as_ref())
    {
        let decomposition_iter = decomposer.decompose(input_mask_element);
        // Loop over the levels
        for (level_key_ciphertext, decomposed) in keyswitch_key_block.iter().zip(decomposition_iter)
        {
            slice_wrapping_sub_scalar_mul_assign_custom_modulus(
                output_lwe_ciphertext.as_mut(),
                level_key_ciphertext.as_ref(),
                decomposed.modular_value(),
                ciphertext_modulus.get_custom_modulus().cast_into(),
            );
        }
    }
}

/// Keyswitch an [`LWE ciphertext`](`LweCiphertext`) with a certain InputScalar type to represent
/// data encrypted under an [`LWE secret key`](`LweSecretKey`) to another [`LWE secret
/// key`](`LweSecretKey`) using a different OutputScalar type to represent data.
///
/// # Notes
///
/// This function only supports power of 2 moduli and going from a large InputScalar with
/// `input_bits` to a a smaller OutputScalar with `output_bits` and `output_bits` < `input_bits`.
///
/// The product of the `lwe_keyswitch_key`'s
/// [`DecompositionBaseLog`](`crate::core_crypto::commons::parameters::DecompositionBaseLog`) and
/// [`DecompositionLevelCount`](`crate::core_crypto::commons::parameters::DecompositionLevelCount`)
/// needs to be smaller than `output_bits`.
pub fn keyswitch_lwe_ciphertext_with_scalar_change<
    InputScalar,
    OutputScalar,
    KSKCont,
    InputCont,
    OutputCont,
>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
) where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger + CastFrom<InputScalar>,
    KSKCont: Container<Element = OutputScalar>,
    InputCont: Container<Element = InputScalar>,
    OutputCont: ContainerMut<Element = OutputScalar>,
{
    assert!(
        InputScalar::BITS > OutputScalar::BITS,
        "This operation only supports going from a large InputScalar type \
        to a strictly smaller OutputScalar type."
    );
    assert!(
        lwe_keyswitch_key.decomposition_base_log().0
            * lwe_keyswitch_key.decomposition_level_count().0
            <= OutputScalar::BITS,
        "This operation only supports a DecompositionBaseLog and DecompositionLevelCount product \
        smaller than the OutputScalar bit count."
    );

    assert!(
        lwe_keyswitch_key.input_key_lwe_dimension()
            == input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched input LweDimension. \
        LweKeyswitchKey input LweDimension: {:?}, input LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );
    assert!(
        lwe_keyswitch_key.output_key_lwe_dimension()
            == output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched output LweDimension. \
        LweKeyswitchKey output LweDimension: {:?}, output LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );

    let output_ciphertext_modulus = output_lwe_ciphertext.ciphertext_modulus();

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus,
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, output LweCiphertext CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus
    );
    assert!(
        output_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    let input_ciphertext_modulus = input_lwe_ciphertext.ciphertext_modulus();

    assert!(
        input_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    // Clear the output ciphertext, as it will get updated gradually
    output_lwe_ciphertext.as_mut().fill(OutputScalar::ZERO);

    let output_modulus_bits = match output_ciphertext_modulus.kind() {
        CiphertextModulusKind::Native => OutputScalar::BITS,
        CiphertextModulusKind::NonNativePowerOfTwo => {
            output_ciphertext_modulus.get_custom_modulus().ilog2() as usize
        }
        CiphertextModulusKind::Other => unreachable!(),
    };

    let input_body_decomposer = SignedDecomposer::new(
        DecompositionBaseLog(output_modulus_bits),
        DecompositionLevelCount(1),
    );

    // Power of two are encoded in the MSBs of the types so we need to scale the type to the other
    // one without having to worry about the moduli
    let input_to_output_scaling_factor = InputScalar::BITS - OutputScalar::BITS;

    let rounded_downscaled_body = input_body_decomposer
        .closest_representable(*input_lwe_ciphertext.get_body().data)
        >> input_to_output_scaling_factor;

    *output_lwe_ciphertext.get_mut_body().data = rounded_downscaled_body.cast_into();

    // We instantiate a decomposer
    let input_decomposer = SignedDecomposer::<InputScalar>::new(
        lwe_keyswitch_key.decomposition_base_log(),
        lwe_keyswitch_key.decomposition_level_count(),
    );

    for (keyswitch_key_block, &input_mask_element) in lwe_keyswitch_key
        .iter()
        .zip(input_lwe_ciphertext.get_mask().as_ref())
    {
        let decomposition_iter = input_decomposer.decompose(input_mask_element);
        // Loop over the levels
        for (level_key_ciphertext, decomposed) in keyswitch_key_block.iter().zip(decomposition_iter)
        {
            slice_wrapping_sub_scalar_mul_assign(
                output_lwe_ciphertext.as_mut(),
                level_key_ciphertext.as_ref(),
                decomposed.value().cast_into(),
            );
        }
    }
}

/// Parallel variant of [`keyswitch_lwe_ciphertext`].
///
/// This will use all threads available in the current rayon thread pool.
///
/// Automatically dispatches to
/// [`par_keyswitch_lwe_ciphertext_with_thread_count_native_mod_compatible`] or
/// [`par_keyswitch_lwe_ciphertext_with_thread_count_other_mod`] depending on the ciphertext modulus
/// of the input `lwe_keyswitch_key`.
///
/// # Example
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
/// // computations
/// // Define parameters for LweKeyswitchKey creation
/// let input_lwe_dimension = LweDimension(742);
/// let lwe_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.000007069849454709433), 0.0);
/// let output_lwe_dimension = LweDimension(2048);
/// let decomp_base_log = DecompositionBaseLog(3);
/// let decomp_level_count = DecompositionLevelCount(5);
/// let ciphertext_modulus = CiphertextModulus::new_native();
///
/// // Create the PRNG
/// let mut seeder = new_seeder();
/// let seeder = seeder.as_mut();
/// let mut encryption_generator =
///     EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
/// let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
///
/// // Create the LweSecretKey
/// let input_lwe_secret_key =
///     allocate_and_generate_new_binary_lwe_secret_key(input_lwe_dimension, &mut secret_generator);
/// let output_lwe_secret_key = allocate_and_generate_new_binary_lwe_secret_key(
///     output_lwe_dimension,
///     &mut secret_generator,
/// );
///
/// let ksk = allocate_and_generate_new_lwe_keyswitch_key(
///     &input_lwe_secret_key,
///     &output_lwe_secret_key,
///     decomp_base_log,
///     decomp_level_count,
///     lwe_noise_distribution,
///     ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// // Create the plaintext
/// let msg = 3u64;
/// let plaintext = Plaintext(msg << 60);
///
/// // Create a new LweCiphertext
/// let input_lwe = allocate_and_encrypt_new_lwe_ciphertext(
///     &input_lwe_secret_key,
///     plaintext,
///     lwe_noise_distribution,
///     ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// let mut output_lwe = LweCiphertext::new(
///     0,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     ciphertext_modulus,
/// );
///
/// // Use all threads available in the current rayon thread pool
/// par_keyswitch_lwe_ciphertext(&ksk, &input_lwe, &mut output_lwe);
///
/// let decrypted_plaintext = decrypt_lwe_ciphertext(&output_lwe_secret_key, &output_lwe);
///
/// // Round and remove encoding
/// // First create a decomposer working on the high 4 bits corresponding to our encoding.
/// let decomposer = SignedDecomposer::new(DecompositionBaseLog(4), DecompositionLevelCount(1));
///
/// let rounded = decomposer.closest_representable(decrypted_plaintext.0);
///
/// // Remove the encoding
/// let cleartext = rounded >> 60;
///
/// // Check we recovered the original message
/// assert_eq!(cleartext, msg);
/// ```
pub fn par_keyswitch_lwe_ciphertext<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
) where
    Scalar: UnsignedInteger + Send + Sync,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    let thread_count = ThreadCount(rayon::current_num_threads());
    par_keyswitch_lwe_ciphertext_with_thread_count(
        lwe_keyswitch_key,
        input_lwe_ciphertext,
        output_lwe_ciphertext,
        thread_count,
    );
}

/// Parallel variant of [`keyswitch_lwe_ciphertext`].
///
/// This will try to use `thread_count` threads for the computation, if this number is bigger than
/// the available number of threads in the current rayon thread pool then only the number of
/// available threads will be used. Note that `thread_count` cannot be 0.
///
/// Automatically dispatches to
/// [`par_keyswitch_lwe_ciphertext_with_thread_count_native_mod_compatible`] or
/// [`par_keyswitch_lwe_ciphertext_with_thread_count_other_mod`] depending on the ciphertext modulus
/// of the input `lwe_keyswitch_key`.
///
/// # Example
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
/// // computations
/// // Define parameters for LweKeyswitchKey creation
/// let input_lwe_dimension = LweDimension(742);
/// let lwe_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.000007069849454709433), 0.0);
/// let output_lwe_dimension = LweDimension(2048);
/// let decomp_base_log = DecompositionBaseLog(3);
/// let decomp_level_count = DecompositionLevelCount(5);
/// let ciphertext_modulus = CiphertextModulus::new_native();
///
/// // Create the PRNG
/// let mut seeder = new_seeder();
/// let seeder = seeder.as_mut();
/// let mut encryption_generator =
///     EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
/// let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
///
/// // Create the LweSecretKey
/// let input_lwe_secret_key =
///     allocate_and_generate_new_binary_lwe_secret_key(input_lwe_dimension, &mut secret_generator);
/// let output_lwe_secret_key = allocate_and_generate_new_binary_lwe_secret_key(
///     output_lwe_dimension,
///     &mut secret_generator,
/// );
///
/// let ksk = allocate_and_generate_new_lwe_keyswitch_key(
///     &input_lwe_secret_key,
///     &output_lwe_secret_key,
///     decomp_base_log,
///     decomp_level_count,
///     lwe_noise_distribution,
///     ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// // Create the plaintext
/// let msg = 3u64;
/// let plaintext = Plaintext(msg << 60);
///
/// // Create a new LweCiphertext
/// let input_lwe = allocate_and_encrypt_new_lwe_ciphertext(
///     &input_lwe_secret_key,
///     plaintext,
///     lwe_noise_distribution,
///     ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// let mut output_lwe = LweCiphertext::new(
///     0,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     ciphertext_modulus,
/// );
///
/// // Try to use 4 threads for the keyswitch if enough are available
/// // in the current rayon thread pool
/// par_keyswitch_lwe_ciphertext_with_thread_count(
///     &ksk,
///     &input_lwe,
///     &mut output_lwe,
///     ThreadCount(4),
/// );
///
/// let decrypted_plaintext = decrypt_lwe_ciphertext(&output_lwe_secret_key, &output_lwe);
///
/// // Round and remove encoding
/// // First create a decomposer working on the high 4 bits corresponding to our encoding.
/// let decomposer = SignedDecomposer::new(DecompositionBaseLog(4), DecompositionLevelCount(1));
///
/// let rounded = decomposer.closest_representable(decrypted_plaintext.0);
///
/// // Remove the encoding
/// let cleartext = rounded >> 60;
///
/// // Check we recovered the original message
/// assert_eq!(cleartext, msg);
/// ```
pub fn par_keyswitch_lwe_ciphertext_with_thread_count<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
    thread_count: ThreadCount,
) where
    Scalar: UnsignedInteger + Send + Sync,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    let ciphertext_modulus = lwe_keyswitch_key.ciphertext_modulus();

    if ciphertext_modulus.is_compatible_with_native_modulus() {
        par_keyswitch_lwe_ciphertext_with_thread_count_native_mod_compatible(
            lwe_keyswitch_key,
            input_lwe_ciphertext,
            output_lwe_ciphertext,
            thread_count,
        )
    } else {
        par_keyswitch_lwe_ciphertext_with_thread_count_other_mod(
            lwe_keyswitch_key,
            input_lwe_ciphertext,
            output_lwe_ciphertext,
            thread_count,
        )
    }
}

/// Specialized implementation of a parallel LWE keyswitch when inputs have power of two moduli.
///
/// # Panics
///
/// Panics if the modulus of the inputs are not power of twos.
/// Panics if the output `output_lwe_ciphertext` modulus is not equal to the `lwe_keyswitch_key`
/// modulus.
pub fn par_keyswitch_lwe_ciphertext_with_thread_count_native_mod_compatible<
    Scalar,
    KSKCont,
    InputCont,
    OutputCont,
>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
    thread_count: ThreadCount,
) where
    Scalar: UnsignedInteger + Send + Sync,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    assert!(
        lwe_keyswitch_key.input_key_lwe_dimension()
            == input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched input LweDimension. \
        LweKeyswitchKey input LweDimension: {:?}, input LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );
    assert!(
        lwe_keyswitch_key.output_key_lwe_dimension()
            == output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched output LweDimension. \
        LweKeyswitchKey output LweDimension: {:?}, output LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );

    let output_ciphertext_modulus = output_lwe_ciphertext.ciphertext_modulus();

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus,
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, output LweCiphertext CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus
    );
    assert!(
        output_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    let input_ciphertext_modulus = input_lwe_ciphertext.ciphertext_modulus();

    assert!(
        input_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    assert!(
        thread_count.0 != 0,
        "Got thread_count == 0, this is not supported"
    );

    // Clear the output ciphertext, as it will get updated gradually
    output_lwe_ciphertext.as_mut().fill(Scalar::ZERO);

    let output_lwe_size = output_lwe_ciphertext.lwe_size();

    // Copy the input body to the output ciphertext
    *output_lwe_ciphertext.get_mut_body().data = *input_lwe_ciphertext.get_body().data;

    // If the moduli are not the same, we need to round the body in the output ciphertext
    if output_ciphertext_modulus != input_ciphertext_modulus
        && !output_ciphertext_modulus.is_native_modulus()
    {
        let modulus_bits = output_ciphertext_modulus.get_custom_modulus().ilog2() as usize;
        let output_decomposer = SignedDecomposer::new(
            DecompositionBaseLog(modulus_bits),
            DecompositionLevelCount(1),
        );

        *output_lwe_ciphertext.get_mut_body().data =
            output_decomposer.closest_representable(*output_lwe_ciphertext.get_mut_body().data);
    }

    // We instantiate a decomposer
    let decomposer = SignedDecomposer::new(
        lwe_keyswitch_key.decomposition_base_log(),
        lwe_keyswitch_key.decomposition_level_count(),
    );

    // Don't go above the current number of threads
    let thread_count = thread_count.0.min(rayon::current_num_threads());
    let mut intermediate_accumulators = Vec::with_capacity(thread_count);

    // Smallest chunk_size such that thread_count * chunk_size >= input_lwe_size
    let chunk_size = input_lwe_ciphertext.lwe_size().0.div_ceil(thread_count);

    lwe_keyswitch_key
        .par_chunks(chunk_size)
        .zip(
            input_lwe_ciphertext
                .get_mask()
                .as_ref()
                .par_chunks(chunk_size),
        )
        .map(|(keyswitch_key_block_chunk, input_mask_element_chunk)| {
            let mut buffer =
                LweCiphertext::new(Scalar::ZERO, output_lwe_size, output_ciphertext_modulus);

            for (keyswitch_key_block, &input_mask_element) in keyswitch_key_block_chunk
                .iter()
                .zip(input_mask_element_chunk.iter())
            {
                let decomposition_iter = decomposer.decompose(input_mask_element);
                // Loop over the levels
                for (level_key_ciphertext, decomposed) in
                    keyswitch_key_block.iter().zip(decomposition_iter)
                {
                    slice_wrapping_sub_scalar_mul_assign(
                        buffer.as_mut(),
                        level_key_ciphertext.as_ref(),
                        decomposed.value(),
                    );
                }
            }
            buffer
        })
        .collect_into_vec(&mut intermediate_accumulators);

    let reduced = intermediate_accumulators
        .par_iter_mut()
        .reduce_with(|lhs, rhs| {
            lhs.as_mut()
                .iter_mut()
                .zip(rhs.as_ref().iter())
                .for_each(|(dst, &src)| *dst = (*dst).wrapping_add(src));

            lhs
        })
        .unwrap();

    output_lwe_ciphertext
        .get_mut_mask()
        .as_mut()
        .copy_from_slice(reduced.get_mask().as_ref());
    let reduced_ksed_body = *reduced.get_body().data;

    // Add the reduced body of the keyswitch to the output body to complete the keyswitch
    *output_lwe_ciphertext.get_mut_body().data =
        (*output_lwe_ciphertext.get_mut_body().data).wrapping_add(reduced_ksed_body);
}

/// Specialized implementation of a parallel LWE keyswitch when inputs have non power of two moduli.
///
/// # Panics
///
/// Panics if the modulus of the inputs are power of twos.
/// Panics if the modulus of the inputs are not all equal.
pub fn par_keyswitch_lwe_ciphertext_with_thread_count_other_mod<
    Scalar,
    KSKCont,
    InputCont,
    OutputCont,
>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
    thread_count: ThreadCount,
) where
    Scalar: UnsignedInteger + Send + Sync,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    assert!(
        lwe_keyswitch_key.input_key_lwe_dimension()
            == input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched input LweDimension. \
        LweKeyswitchKey input LweDimension: {:?}, input LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );
    assert!(
        lwe_keyswitch_key.output_key_lwe_dimension()
            == output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched output LweDimension. \
        LweKeyswitchKey output LweDimension: {:?}, output LweCiphertext LweDimension {:?}.",
        lwe_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        output_lwe_ciphertext.ciphertext_modulus(),
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, output LweCiphertext CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        output_lwe_ciphertext.ciphertext_modulus()
    );

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        input_lwe_ciphertext.ciphertext_modulus(),
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, input LweCiphertext CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        input_lwe_ciphertext.ciphertext_modulus()
    );

    let ciphertext_modulus = lwe_keyswitch_key.ciphertext_modulus();

    assert!(
        !ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports non power of 2 moduli"
    );

    let ciphertext_modulus_as_scalar: Scalar = ciphertext_modulus.get_custom_modulus().cast_into();

    assert!(
        thread_count.0 != 0,
        "Got thread_count == 0, this is not supported"
    );

    // Clear the output ciphertext, as it will get updated gradually
    output_lwe_ciphertext.as_mut().fill(Scalar::ZERO);

    let output_lwe_size = output_lwe_ciphertext.lwe_size();

    // Copy the input body to the output ciphertext
    *output_lwe_ciphertext.get_mut_body().data = *input_lwe_ciphertext.get_body().data;

    // We instantiate a decomposer
    let decomposer = SignedDecomposerNonNative::new(
        lwe_keyswitch_key.decomposition_base_log(),
        lwe_keyswitch_key.decomposition_level_count(),
        ciphertext_modulus,
    );

    // Don't go above the current number of threads
    let thread_count = thread_count.0.min(rayon::current_num_threads());
    let mut intermediate_accumulators = Vec::with_capacity(thread_count);

    // Smallest chunk_size such that thread_count * chunk_size >= input_lwe_size
    let chunk_size = input_lwe_ciphertext.lwe_size().0.div_ceil(thread_count);

    lwe_keyswitch_key
        .par_chunks(chunk_size)
        .zip(
            input_lwe_ciphertext
                .get_mask()
                .as_ref()
                .par_chunks(chunk_size),
        )
        .map(|(keyswitch_key_block_chunk, input_mask_element_chunk)| {
            let mut buffer = LweCiphertext::new(Scalar::ZERO, output_lwe_size, ciphertext_modulus);

            for (keyswitch_key_block, &input_mask_element) in keyswitch_key_block_chunk
                .iter()
                .zip(input_mask_element_chunk.iter())
            {
                let decomposition_iter = decomposer.decompose(input_mask_element);
                // Loop over the levels
                for (level_key_ciphertext, decomposed) in
                    keyswitch_key_block.iter().zip(decomposition_iter)
                {
                    slice_wrapping_sub_scalar_mul_assign_custom_modulus(
                        buffer.as_mut(),
                        level_key_ciphertext.as_ref(),
                        decomposed.modular_value(),
                        ciphertext_modulus_as_scalar,
                    );
                }
            }
            buffer
        })
        .collect_into_vec(&mut intermediate_accumulators);

    let reduced = intermediate_accumulators
        .par_iter_mut()
        .reduce_with(|lhs, rhs| {
            lhs.as_mut()
                .iter_mut()
                .zip(rhs.as_ref().iter())
                .for_each(|(dst, &src)| {
                    *dst = (*dst).wrapping_add_custom_mod(src, ciphertext_modulus_as_scalar)
                });

            lhs
        })
        .unwrap();

    output_lwe_ciphertext
        .get_mut_mask()
        .as_mut()
        .copy_from_slice(reduced.get_mask().as_ref());
    let reduced_ksed_body = *reduced.get_body().data;

    // Add the reduced body of the keyswitch to the output body to complete the keyswitch
    *output_lwe_ciphertext.get_mut_body().data = (*output_lwe_ciphertext.get_mut_body().data)
        .wrapping_add_custom_mod(reduced_ksed_body, ciphertext_modulus_as_scalar);
}

/// Upper bound on the size in bytes of the outputs of the ciphertexts keyswitched in one pass over
/// the key by [`keyswitch_lwe_ciphertext_list`] and its variants.
///
/// Each row of the key read in a pass updates the outputs of the whole group: these outputs must
/// stay in the caches of the core while the key, usually much larger than the caches, streams from
/// memory. 256 KiB hold 32 outputs of dimension 1023 with 64 bit integers, a fraction of the L2
/// cache of a core of current servers (1 to 2 MiB), which leaves room for the rows of the key and
/// for another hardware thread of the core.
const LWE_KEYSWITCH_LIST_MAX_GROUP_BYTES: usize = 256 * 1024;

/// The largest number of ciphertexts of `output_lwe_size` whose outputs take at most
/// [`LWE_KEYSWITCH_LIST_MAX_GROUP_BYTES`], at least one.
pub(super) fn lwe_keyswitch_list_max_group_size<OutputScalar>(output_lwe_size: LweSize) -> usize {
    let output_bytes = output_lwe_size.0 * std::mem::size_of::<OutputScalar>();
    (LWE_KEYSWITCH_LIST_MAX_GROUP_BYTES / output_bytes).max(1)
}

/// Keyswitch each [`LWE ciphertext`](`LweCiphertext`) of an [`LWE ciphertext
/// list`](`LweCiphertextList`) encrypted under an [`LWE secret key`](`LweSecretKey`) to another
/// [`LWE secret key`](`LweSecretKey`), reading the key once for a group of ciphertexts.
///
/// The ciphertext of index `i` in `output_lwe_ciphertext_list` receives the keyswitch of the
/// ciphertext of index `i` in `input_lwe_ciphertext_list`, equal bit for bit to the output of
/// [`keyswitch_lwe_ciphertext`] for that ciphertext. Like [`keyswitch_lwe_ciphertext`], this
/// supports power of two moduli (native or not) and other moduli.
///
/// # Algorithm
///
/// The key holds, for each coefficient of the input mask and each decomposition level, a row: an
/// LWE ciphertext of the output dimension, which the keyswitch subtracts from the output multiplied
/// by the digit of that coefficient at that level. [`keyswitch_lwe_ciphertext`] reads these rows
/// for each ciphertext. A key from a large input dimension (e.g. the LWE secret key obtained from a
/// GLWE secret key) usually does not fit in the caches, so keyswitching ciphertexts one after the
/// other streams the key from memory for each of them.
///
/// This function processes the ciphertexts in groups whose outputs take at most 256 KiB (32
/// ciphertexts of dimension 1023 with 64 bit integers). For each coefficient of the input masks, it
/// decomposes that coefficient of every ciphertext of the group, then reads each row of the key
/// once and subtracts it, multiplied by the digit, from the output of every ciphertext of the group
/// whose digit is not zero. The key is read once per group instead of once per ciphertext, while
/// the outputs of the group stay in the caches. Each output receives the same products as with
/// [`keyswitch_lwe_ciphertext`], in the same order.
///
/// See [`par_keyswitch_lwe_ciphertext_list`] for the parallel variant.
///
/// # Panics
///
/// Panics if the lists do not have the same number of ciphertexts, if their
/// [`LweDimension`](`crate::core_crypto::commons::parameters::LweDimension`) does not match the
/// key, or if their moduli are not supported by [`keyswitch_lwe_ciphertext`].
///
/// # Example
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
/// // computations
/// // Define parameters for LweKeyswitchKey creation
/// let input_lwe_dimension = LweDimension(742);
/// let lwe_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.000007069849454709433), 0.0);
/// let output_lwe_dimension = LweDimension(2048);
/// let decomp_base_log = DecompositionBaseLog(3);
/// let decomp_level_count = DecompositionLevelCount(5);
/// let ciphertext_modulus = CiphertextModulus::new_native();
///
/// // Create the PRNG
/// let mut seeder = new_seeder();
/// let seeder = seeder.as_mut();
/// let mut encryption_generator =
///     EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
/// let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
///
/// // Create the LweSecretKey
/// let input_lwe_secret_key =
///     allocate_and_generate_new_binary_lwe_secret_key(input_lwe_dimension, &mut secret_generator);
/// let output_lwe_secret_key = allocate_and_generate_new_binary_lwe_secret_key(
///     output_lwe_dimension,
///     &mut secret_generator,
/// );
///
/// let ksk = allocate_and_generate_new_lwe_keyswitch_key(
///     &input_lwe_secret_key,
///     &output_lwe_secret_key,
///     decomp_base_log,
///     decomp_level_count,
///     lwe_noise_distribution,
///     ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// // Create the plaintexts
/// let msgs = [0u64, 1, 2, 3];
/// let plaintext_list = PlaintextList::from_container(msgs.map(|msg| msg << 60).to_vec());
///
/// // Create a new LweCiphertextList
/// let mut input_lwe_list = LweCiphertextList::new(
///     0,
///     input_lwe_dimension.to_lwe_size(),
///     LweCiphertextCount(msgs.len()),
///     ciphertext_modulus,
/// );
///
/// encrypt_lwe_ciphertext_list(
///     &input_lwe_secret_key,
///     &mut input_lwe_list,
///     &plaintext_list,
///     lwe_noise_distribution,
///     &mut encryption_generator,
/// );
///
/// let mut output_lwe_list = LweCiphertextList::new(
///     0,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     LweCiphertextCount(msgs.len()),
///     ciphertext_modulus,
/// );
///
/// keyswitch_lwe_ciphertext_list(&ksk, &input_lwe_list, &mut output_lwe_list);
///
/// // The outputs are those of the keyswitch of each ciphertext
/// let mut output_lwe = LweCiphertext::new(
///     0,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     ciphertext_modulus,
/// );
/// for (input_lwe, output_lwe_of_list) in input_lwe_list.iter().zip(output_lwe_list.iter()) {
///     keyswitch_lwe_ciphertext(&ksk, &input_lwe, &mut output_lwe);
///     assert_eq!(output_lwe.as_ref(), output_lwe_of_list.as_ref());
/// }
///
/// let mut decrypted_plaintext_list = PlaintextList::new(0, PlaintextCount(msgs.len()));
/// decrypt_lwe_ciphertext_list(
///     &output_lwe_secret_key,
///     &output_lwe_list,
///     &mut decrypted_plaintext_list,
/// );
///
/// // Round and remove encoding
/// // First create a decomposer working on the high 4 bits corresponding to our encoding.
/// let decomposer = SignedDecomposer::new(DecompositionBaseLog(4), DecompositionLevelCount(1));
///
/// for (decrypted_plaintext, msg) in decrypted_plaintext_list.iter().zip(msgs) {
///     let rounded = decomposer.closest_representable(*decrypted_plaintext.0);
///
///     // Remove the encoding
///     let cleartext = rounded >> 60;
///
///     // Check we recovered the original message
///     assert_eq!(cleartext, msg);
/// }
/// ```
pub fn keyswitch_lwe_ciphertext_list<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &mut LweCiphertextList<OutputCont>,
) where
    Scalar: UnsignedInteger,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    keyswitch_lwe_ciphertext_list_with_thread_count(
        lwe_keyswitch_key,
        input_lwe_ciphertext_list,
        output_lwe_ciphertext_list,
        ThreadCount(1),
    );
}

/// Parallel variant of [`keyswitch_lwe_ciphertext_list`].
///
/// This will use all threads available in the current rayon thread pool: the lists are split into
/// contiguous parts, at most two per thread unless the group size of
/// [`keyswitch_lwe_ciphertext_list`] limits them, keyswitched in parallel. Up to two ciphertexts
/// per thread, each part is a single ciphertext, and the key is read once for each. The outputs
/// are the same as with [`keyswitch_lwe_ciphertext_list`].
///
/// # Panics
///
/// See [`keyswitch_lwe_ciphertext_list`].
pub fn par_keyswitch_lwe_ciphertext_list<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &mut LweCiphertextList<OutputCont>,
) where
    Scalar: UnsignedInteger,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    keyswitch_lwe_ciphertext_list_with_thread_count(
        lwe_keyswitch_key,
        input_lwe_ciphertext_list,
        output_lwe_ciphertext_list,
        ThreadCount(rayon::current_num_threads()),
    );
}

/// Keyswitch each [`LWE ciphertext`](`LweCiphertext`) of an [`LWE ciphertext
/// list`](`LweCiphertextList`) with a certain InputScalar type to another [`LWE secret
/// key`](`LweSecretKey`) using a different OutputScalar type, reading the key once for a group of
/// ciphertexts.
///
/// The ciphertext of index `i` in `output_lwe_ciphertext_list` receives the output of
/// [`keyswitch_lwe_ciphertext_with_scalar_change`] for the ciphertext of index `i` in
/// `input_lwe_ciphertext_list`, bit for bit. See [`keyswitch_lwe_ciphertext_list`] for the
/// algorithm, and [`par_keyswitch_lwe_ciphertext_list_with_scalar_change`] for the parallel
/// variant.
///
/// # Panics
///
/// Panics if the lists do not have the same number of ciphertexts, if their
/// [`LweDimension`](`crate::core_crypto::commons::parameters::LweDimension`) does not match the
/// key, or if the scalar types, moduli or decomposition are not supported by
/// [`keyswitch_lwe_ciphertext_with_scalar_change`].
pub fn keyswitch_lwe_ciphertext_list_with_scalar_change<
    InputScalar,
    OutputScalar,
    KSKCont,
    InputCont,
    OutputCont,
>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &mut LweCiphertextList<OutputCont>,
) where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger + CastFrom<InputScalar>,
    KSKCont: Container<Element = OutputScalar>,
    InputCont: Container<Element = InputScalar>,
    OutputCont: ContainerMut<Element = OutputScalar>,
{
    keyswitch_lwe_ciphertext_list_with_scalar_change_and_thread_count(
        lwe_keyswitch_key,
        input_lwe_ciphertext_list,
        output_lwe_ciphertext_list,
        ThreadCount(1),
    );
}

/// Parallel variant of [`keyswitch_lwe_ciphertext_list_with_scalar_change`].
///
/// This will use all threads available in the current rayon thread pool, splitting the lists as
/// [`par_keyswitch_lwe_ciphertext_list`] does. The outputs are the same as with
/// [`keyswitch_lwe_ciphertext_list_with_scalar_change`].
///
/// # Panics
///
/// See [`keyswitch_lwe_ciphertext_list_with_scalar_change`].
pub fn par_keyswitch_lwe_ciphertext_list_with_scalar_change<
    InputScalar,
    OutputScalar,
    KSKCont,
    InputCont,
    OutputCont,
>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &mut LweCiphertextList<OutputCont>,
) where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger + CastFrom<InputScalar>,
    KSKCont: Container<Element = OutputScalar>,
    InputCont: Container<Element = InputScalar>,
    OutputCont: ContainerMut<Element = OutputScalar>,
{
    keyswitch_lwe_ciphertext_list_with_scalar_change_and_thread_count(
        lwe_keyswitch_key,
        input_lwe_ciphertext_list,
        output_lwe_ciphertext_list,
        ThreadCount(rayon::current_num_threads()),
    );
}

/// [`keyswitch_lwe_ciphertext_list`] on `thread_count` threads.
fn keyswitch_lwe_ciphertext_list_with_thread_count<Scalar, KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &mut LweCiphertextList<OutputCont>,
    thread_count: ThreadCount,
) where
    Scalar: UnsignedInteger,
    KSKCont: Container<Element = Scalar>,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    assert_lwe_keyswitch_list_shapes(
        lwe_keyswitch_key,
        input_lwe_ciphertext_list,
        output_lwe_ciphertext_list,
    );

    let ciphertext_modulus = lwe_keyswitch_key.ciphertext_modulus();

    assert_eq!(
        ciphertext_modulus,
        output_lwe_ciphertext_list.ciphertext_modulus(),
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, output LweCiphertextList CiphertextModulus {:?}.",
        ciphertext_modulus,
        output_lwe_ciphertext_list.ciphertext_modulus()
    );

    let input_ciphertext_modulus = input_lwe_ciphertext_list.ciphertext_modulus();

    if ciphertext_modulus.is_compatible_with_native_modulus() {
        assert!(
            input_ciphertext_modulus.is_compatible_with_native_modulus(),
            "This operation currently only supports power of 2 moduli"
        );

        // If the moduli are not the same, the body is rounded to the output modulus
        let output_body_decomposer = (ciphertext_modulus != input_ciphertext_modulus
            && !ciphertext_modulus.is_native_modulus())
        .then(|| {
            SignedDecomposer::new(
                DecompositionBaseLog(ciphertext_modulus.get_custom_modulus().ilog2() as usize),
                DecompositionLevelCount(1),
            )
        });

        let decomposer = SignedDecomposer::new(
            lwe_keyswitch_key.decomposition_base_log(),
            lwe_keyswitch_key.decomposition_level_count(),
        );

        keyswitch_lwe_ciphertext_list_by_groups(
            lwe_keyswitch_key.as_view(),
            input_lwe_ciphertext_list.as_view(),
            output_lwe_ciphertext_list.as_mut_view(),
            thread_count,
            |input_body| {
                output_body_decomposer
                    .as_ref()
                    .map_or(input_body, |decomposer| {
                        decomposer.closest_representable(input_body)
                    })
            },
            |input_mask_element| {
                decomposer
                    .decompose(input_mask_element)
                    .map(|decomposed| decomposed.value())
            },
            slice_wrapping_sub_scalar_mul_assign,
        );
    } else {
        assert_eq!(
            ciphertext_modulus, input_ciphertext_modulus,
            "Mismatched CiphertextModulus. \
            LweKeyswitchKey CiphertextModulus: {ciphertext_modulus:?}, \
            input LweCiphertextList CiphertextModulus {input_ciphertext_modulus:?}.",
        );

        let ciphertext_modulus_as_scalar: Scalar =
            ciphertext_modulus.get_custom_modulus().cast_into();

        let decomposer = SignedDecomposerNonNative::new(
            lwe_keyswitch_key.decomposition_base_log(),
            lwe_keyswitch_key.decomposition_level_count(),
            ciphertext_modulus,
        );

        keyswitch_lwe_ciphertext_list_by_groups(
            lwe_keyswitch_key.as_view(),
            input_lwe_ciphertext_list.as_view(),
            output_lwe_ciphertext_list.as_mut_view(),
            thread_count,
            |input_body| input_body,
            |input_mask_element| {
                decomposer
                    .decompose(input_mask_element)
                    .map(|decomposed| decomposed.modular_value())
            },
            |output, key_row, digit| {
                slice_wrapping_sub_scalar_mul_assign_custom_modulus(
                    output,
                    key_row,
                    digit,
                    ciphertext_modulus_as_scalar,
                );
            },
        );
    }
}

/// [`keyswitch_lwe_ciphertext_list_with_scalar_change`] on `thread_count` threads.
fn keyswitch_lwe_ciphertext_list_with_scalar_change_and_thread_count<
    InputScalar,
    OutputScalar,
    KSKCont,
    InputCont,
    OutputCont,
>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &mut LweCiphertextList<OutputCont>,
    thread_count: ThreadCount,
) where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger + CastFrom<InputScalar>,
    KSKCont: Container<Element = OutputScalar>,
    InputCont: Container<Element = InputScalar>,
    OutputCont: ContainerMut<Element = OutputScalar>,
{
    assert!(
        InputScalar::BITS > OutputScalar::BITS,
        "This operation only supports going from a large InputScalar type \
        to a strictly smaller OutputScalar type."
    );
    assert!(
        lwe_keyswitch_key.decomposition_base_log().0
            * lwe_keyswitch_key.decomposition_level_count().0
            <= OutputScalar::BITS,
        "This operation only supports a DecompositionBaseLog and DecompositionLevelCount product \
        smaller than the OutputScalar bit count."
    );

    assert_lwe_keyswitch_list_shapes(
        lwe_keyswitch_key,
        input_lwe_ciphertext_list,
        output_lwe_ciphertext_list,
    );

    let output_ciphertext_modulus = output_lwe_ciphertext_list.ciphertext_modulus();

    assert_eq!(
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus,
        "Mismatched CiphertextModulus. \
        LweKeyswitchKey CiphertextModulus: {:?}, output LweCiphertextList CiphertextModulus {:?}.",
        lwe_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus
    );
    assert!(
        output_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );
    assert!(
        input_lwe_ciphertext_list
            .ciphertext_modulus()
            .is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    let output_modulus_bits = match output_ciphertext_modulus.kind() {
        CiphertextModulusKind::Native => OutputScalar::BITS,
        CiphertextModulusKind::NonNativePowerOfTwo => {
            output_ciphertext_modulus.get_custom_modulus().ilog2() as usize
        }
        CiphertextModulusKind::Other => unreachable!(),
    };

    let input_body_decomposer = SignedDecomposer::new(
        DecompositionBaseLog(output_modulus_bits),
        DecompositionLevelCount(1),
    );

    // Power of two are encoded in the MSBs of the types so we need to scale the type to the other
    // one without having to worry about the moduli
    let input_to_output_scaling_factor = InputScalar::BITS - OutputScalar::BITS;

    let input_decomposer = SignedDecomposer::<InputScalar>::new(
        lwe_keyswitch_key.decomposition_base_log(),
        lwe_keyswitch_key.decomposition_level_count(),
    );

    keyswitch_lwe_ciphertext_list_by_groups(
        lwe_keyswitch_key.as_view(),
        input_lwe_ciphertext_list.as_view(),
        output_lwe_ciphertext_list.as_mut_view(),
        thread_count,
        |input_body| {
            (input_body_decomposer.closest_representable(input_body)
                >> input_to_output_scaling_factor)
                .cast_into()
        },
        |input_mask_element| {
            input_decomposer
                .decompose(input_mask_element)
                .map(|decomposed| decomposed.value().cast_into())
        },
        slice_wrapping_sub_scalar_mul_assign,
    );
}

fn assert_lwe_keyswitch_list_shapes<KSKCont, InputCont, OutputCont>(
    lwe_keyswitch_key: &LweKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &LweCiphertextList<OutputCont>,
) where
    KSKCont: Container,
    KSKCont::Element: UnsignedInteger,
    InputCont: Container,
    InputCont::Element: UnsignedInteger,
    OutputCont: Container,
    OutputCont::Element: UnsignedInteger,
{
    assert_eq!(
        lwe_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext_list.lwe_size().to_lwe_dimension(),
        "Mismatched input LweDimension. \
        LweKeyswitchKey input LweDimension: {:?}, input LweCiphertextList LweDimension {:?}.",
        lwe_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext_list.lwe_size().to_lwe_dimension(),
    );
    assert_eq!(
        lwe_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext_list.lwe_size().to_lwe_dimension(),
        "Mismatched output LweDimension. \
        LweKeyswitchKey output LweDimension: {:?}, output LweCiphertextList LweDimension {:?}.",
        lwe_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext_list.lwe_size().to_lwe_dimension(),
    );
    assert_eq!(
        input_lwe_ciphertext_list.lwe_ciphertext_count(),
        output_lwe_ciphertext_list.lwe_ciphertext_count(),
        "Mismatched LweCiphertextCount. \
        input LweCiphertextList LweCiphertextCount: {:?}, \
        output LweCiphertextList LweCiphertextCount {:?}.",
        input_lwe_ciphertext_list.lwe_ciphertext_count(),
        output_lwe_ciphertext_list.lwe_ciphertext_count(),
    );
}

/// Keyswitch the lists by groups of ciphertexts ([`keyswitch_lwe_ciphertext_group`]) whose outputs
/// take at most [`LWE_KEYSWITCH_LIST_MAX_GROUP_BYTES`], on `thread_count` threads.
///
/// The output body of each ciphertext is `output_body` of its input body, the digits of an input
/// mask coefficient are given by `decompose` in the order of the levels of the key, and a row of
/// the key multiplied by a digit is subtracted from an output by `sub_scalar_mul_assign`.
fn keyswitch_lwe_ciphertext_list_by_groups<InputScalar, OutputScalar, Digits>(
    lwe_keyswitch_key: LweKeyswitchKeyView<'_, OutputScalar>,
    input_lwe_ciphertext_list: LweCiphertextListView<'_, InputScalar>,
    mut output_lwe_ciphertext_list: LweCiphertextListMutView<'_, OutputScalar>,
    thread_count: ThreadCount,
    output_body: impl Fn(InputScalar) -> OutputScalar + Sync,
    decompose: impl Fn(InputScalar) -> Digits + Sync,
    sub_scalar_mul_assign: impl Fn(&mut [OutputScalar], &[OutputScalar], OutputScalar) + Sync,
) where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger,
    Digits: Iterator<Item = OutputScalar>,
{
    assert!(
        thread_count.0 != 0,
        "Got thread_count == 0, this is not supported"
    );

    let ciphertext_count = input_lwe_ciphertext_list.lwe_ciphertext_count().0;
    if ciphertext_count == 0 {
        return;
    }

    let max_group_size =
        lwe_keyswitch_list_max_group_size::<OutputScalar>(output_lwe_ciphertext_list.lwe_size());

    let keyswitch_part =
        |input_part: LweCiphertextListView<'_, InputScalar>,
         mut output_part: LweCiphertextListMutView<'_, OutputScalar>| {
            for (mut output, input) in output_part.iter_mut().zip(input_part.iter()) {
                // Clear the output ciphertext, as it will get updated gradually
                output.as_mut().fill(OutputScalar::ZERO);
                *output.get_mut_body().data = output_body(*input.get_body().data);
            }

            // Groups of sizes as equal as possible
            let part_count = input_part.lwe_ciphertext_count().0;
            let group_count = part_count.div_ceil(max_group_size);
            let group_size = part_count.div_ceil(group_count);

            for (input_group, mut output_group) in input_part
                .chunks(group_size)
                .zip(output_part.chunks_mut(group_size))
            {
                keyswitch_lwe_ciphertext_group(
                    &lwe_keyswitch_key,
                    &input_group,
                    &mut output_group,
                    &decompose,
                    &sub_scalar_mul_assign,
                );
            }
        };

    if thread_count.0 == 1 {
        keyswitch_part(input_lwe_ciphertext_list, output_lwe_ciphertext_list);
    } else {
        // One to two parts per thread for lists longer than two ciphertexts per thread, more if
        // the group size limits the parts, and one ciphertext per part for shorter lists, so that
        // threads running at different speeds (other work in the thread pool, cores of
        // different kinds) can share the work, each part keyswitched as one group
        let part_size = ciphertext_count
            .div_ceil(2 * thread_count.0)
            .min(max_group_size);

        input_lwe_ciphertext_list
            .par_chunks(part_size)
            .zip(output_lwe_ciphertext_list.par_chunks_mut(part_size))
            .for_each(|(input_part, output_part)| keyswitch_part(input_part, output_part));
    }
}

/// Subtract from each output, whose body is already set, the rows of the key multiplied by the
/// digits of the mask of its input, in one pass over the key.
///
/// For each coefficient of the input masks, the digits of all the inputs are computed first, then
/// each row of the key block of that coefficient is read once for all the outputs whose digit is
/// not zero. A row whose digit is zero for every input is not read at all.
fn keyswitch_lwe_ciphertext_group<InputScalar, OutputScalar, Digits>(
    lwe_keyswitch_key: &LweKeyswitchKeyView<'_, OutputScalar>,
    input_lwe_ciphertext_group: &LweCiphertextListView<'_, InputScalar>,
    output_lwe_ciphertext_group: &mut LweCiphertextListMutView<'_, OutputScalar>,
    decompose: &impl Fn(InputScalar) -> Digits,
    sub_scalar_mul_assign: &impl Fn(&mut [OutputScalar], &[OutputScalar], OutputScalar),
) where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger,
    Digits: Iterator<Item = OutputScalar>,
{
    let group_size = input_lwe_ciphertext_group.lwe_ciphertext_count().0;
    let input_lwe_size = input_lwe_ciphertext_group.lwe_size().0;
    let output_lwe_size = output_lwe_ciphertext_group.lwe_size().0;

    let input_masks: Vec<&[InputScalar]> = input_lwe_ciphertext_group
        .as_ref()
        .chunks_exact(input_lwe_size)
        .map(|input| &input[..input_lwe_size - 1])
        .collect();
    let mut outputs: Vec<&mut [OutputScalar]> = output_lwe_ciphertext_group
        .as_mut()
        .chunks_exact_mut(output_lwe_size)
        .collect();

    // The digits of the current mask coefficient, level by level: the digit of the input of index
    // `i` at level `l` is at `l * group_size + i`
    let mut digits =
        vec![OutputScalar::ZERO; lwe_keyswitch_key.decomposition_level_count().0 * group_size];

    for (mask_index, keyswitch_key_block) in lwe_keyswitch_key.iter().enumerate() {
        for (input_index, input_mask) in input_masks.iter().enumerate() {
            for (level_digits, digit) in digits
                .chunks_exact_mut(group_size)
                .zip(decompose(input_mask[mask_index]))
            {
                level_digits[input_index] = digit;
            }
        }

        // Loop over the levels
        for (level_key_ciphertext, level_digits) in keyswitch_key_block
            .iter()
            .zip(digits.chunks_exact(group_size))
        {
            for (output, &digit) in outputs.iter_mut().zip(level_digits) {
                if digit != OutputScalar::ZERO {
                    sub_scalar_mul_assign(output, level_key_ciphertext.as_ref(), digit);
                }
            }
        }
    }
}

// ============== Noise measurement trait implementations ============== //
use crate::core_crypto::commons::noise_formulas::noise_simulation::traits::{
    AllocateLweKeyswitchResult, LweKeyswitch,
};
use crate::core_crypto::fft_impl::fft64::math::fft::id;
use std::any::TypeId;

impl<Scalar: UnsignedInteger, KeyCont: Container<Element = Scalar>> AllocateLweKeyswitchResult
    for LweKeyswitchKey<KeyCont>
{
    type Output = LweCiphertextOwned<Scalar>;
    type SideResources = ();

    fn allocate_lwe_keyswitch_result(
        &self,
        _side_resources: &mut Self::SideResources,
    ) -> Self::Output {
        Self::Output::new(
            Scalar::ZERO,
            self.output_lwe_size(),
            self.ciphertext_modulus(),
        )
    }
}

impl<
        InputScalar: UnsignedInteger,
        OutputScalar: UnsignedInteger + CastFrom<InputScalar>,
        KeyCont: Container<Element = OutputScalar>,
        InputCont: Container<Element = InputScalar>,
        OutputCont: ContainerMut<Element = OutputScalar>,
    > LweKeyswitch<LweCiphertext<InputCont>, LweCiphertext<OutputCont>>
    for LweKeyswitchKey<KeyCont>
{
    type SideResources = ();

    fn lwe_keyswitch(
        &self,
        input: &LweCiphertext<InputCont>,
        output: &mut LweCiphertext<OutputCont>,
        _side_resources: &mut Self::SideResources,
    ) {
        // We are forced to do this because rust complains of conflicting trait implementations
        // even though generics are different, it's not enough to rule that actual
        // concrete types are different, but in our case they would be mutually
        // exclusive
        if TypeId::of::<InputScalar>() == TypeId::of::<OutputScalar>() {
            // Cannot use Any as Any requires a type to be 'static (lifetime information is not
            // available at runtime, it's lost during compilation and only used for the rust
            // borrock "proofs", so types need to be 'static to use the dynamic
            // runtime Any facilities) Let's operate on views, we know types are
            // supposed to be the same, so convert the slice (as we already have
            // the primitive) and cast the modulus which will be a no-op
            // in practice
            let input_content = input.as_ref();
            let input_as_output_scalar = LweCiphertext::from_container(
                id(input_content),
                input.ciphertext_modulus().try_to().unwrap(),
            );
            keyswitch_lwe_ciphertext(self, &input_as_output_scalar, output);
        } else {
            keyswitch_lwe_ciphertext_with_scalar_change(self, input, output);
        }
    }
}
