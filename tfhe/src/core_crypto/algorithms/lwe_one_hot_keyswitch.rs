//! Module containing primitives pertaining to the [`LWE one-hot
//! keyswitch`](`LweOneHotKeyswitchKey#one-hot-keyswitch-key`).

use crate::core_crypto::commons::math::decomposition::{DecompositionLevel, SignedDecomposer};
use crate::core_crypto::commons::parameters::{
    DecompositionBaseLog, DecompositionLevelCount, MonomialDegree,
};
use crate::core_crypto::commons::traits::*;
use crate::core_crypto::entities::*;

/// Keyswitch an [`LWE ciphertext`](`LweCiphertext`) encrypted under an
/// [`LWE secret key`](`LweSecretKey`) to another [`LWE secret key`](`LweSecretKey`) with an
/// [`LWE one-hot keyswitch key`](`LweOneHotKeyswitchKey`), possibly to a smaller OutputScalar type.
///
/// # Notes
///
/// This function only supports power of 2 moduli and going from an InputScalar with `input_bits`
/// to an OutputScalar with `output_bits` <= `input_bits`. The body of the input is rounded to the
/// output modulus.
///
/// The product of the `lwe_one_hot_keyswitch_key`'s
/// [`DecompositionBaseLog`](`crate::core_crypto::commons::parameters::DecompositionBaseLog`) and
/// [`DecompositionLevelCount`](`crate::core_crypto::commons::parameters::DecompositionLevelCount`)
/// needs to be smaller than `input_bits` and at most the bit count of the output ciphertext
/// modulus, `output_bits` for the native modulus.
///
/// # Formal Definition
///
/// See [`LWE one-hot keyswitch key`](`LweOneHotKeyswitchKey#one-hot-keyswitch-key`).
///
/// # Example
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
/// // computations
/// // Define parameters for LweOneHotKeyswitchKey creation
/// let input_lwe_dimension = LweDimension(2048);
/// let input_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.00000000000000029403601535432533), 0.0);
/// let lwe_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.000007069849454709433), 0.0);
/// let output_lwe_dimension = LweDimension(768);
/// let polynomial_size = PolynomialSize(32);
/// let decomp_base_log = DecompositionBaseLog(6);
/// let decomp_level_count = DecompositionLevelCount(3);
/// let input_ciphertext_modulus = CiphertextModulus::<u64>::new_native();
/// let output_ciphertext_modulus = CiphertextModulus::<u32>::new_native();
///
/// // Create the PRNG
/// let mut seeder = new_seeder();
/// let seeder = seeder.as_mut();
/// let mut encryption_generator =
///     EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
/// let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
///
/// // Create the LweSecretKey
/// let input_lwe_secret_key: LweSecretKeyOwned<u64> =
///     allocate_and_generate_new_binary_lwe_secret_key(input_lwe_dimension, &mut secret_generator);
/// let output_lwe_secret_key: LweSecretKeyOwned<u32> =
///     allocate_and_generate_new_binary_lwe_secret_key(
///         output_lwe_dimension,
///         &mut secret_generator,
///     );
///
/// let ksk = allocate_and_generate_new_lwe_one_hot_keyswitch_key(
///     &input_lwe_secret_key,
///     &output_lwe_secret_key,
///     decomp_base_log,
///     decomp_level_count,
///     polynomial_size,
///     lwe_noise_distribution,
///     output_ciphertext_modulus,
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
///     input_noise_distribution,
///     input_ciphertext_modulus,
///     &mut encryption_generator,
/// );
///
/// let mut output_lwe = LweCiphertext::new(
///     0u32,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     output_ciphertext_modulus,
/// );
///
/// one_hot_keyswitch_lwe_ciphertext(&ksk, &input_lwe, &mut output_lwe);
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
/// let cleartext = rounded >> 28;
///
/// // Check we recovered the original message
/// assert_eq!(cleartext, msg as u32);
/// ```
pub fn one_hot_keyswitch_lwe_ciphertext<InputScalar, OutputScalar, KSKCont, InputCont, OutputCont>(
    lwe_one_hot_keyswitch_key: &LweOneHotKeyswitchKey<KSKCont>,
    input_lwe_ciphertext: &LweCiphertext<InputCont>,
    output_lwe_ciphertext: &mut LweCiphertext<OutputCont>,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar> + CastInto<usize>,
    OutputScalar: UnsignedInteger,
    KSKCont: Container<Element = OutputScalar>,
    InputCont: Container<Element = InputScalar>,
    OutputCont: ContainerMut<Element = OutputScalar>,
{
    assert!(
        InputScalar::BITS >= OutputScalar::BITS,
        "This operation only supports going from an InputScalar type \
        to an OutputScalar type of the same size or smaller."
    );
    let decomposed_bit_count = lwe_one_hot_keyswitch_key.decomposition_base_log().0
        * lwe_one_hot_keyswitch_key.decomposition_level_count().0;
    assert!(
        decomposed_bit_count < InputScalar::BITS,
        "This operation only supports a DecompositionBaseLog and DecompositionLevelCount product \
        smaller than the InputScalar bit count. Product: {decomposed_bit_count}, \
        InputScalar bit count: {}.",
        InputScalar::BITS
    );
    assert!(
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension()
            == input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched input LweDimension. \
        LweOneHotKeyswitchKey input LweDimension: {:?}, input LweCiphertext LweDimension {:?}.",
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );
    assert!(
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension()
            == output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        "Mismatched output LweDimension. \
        LweOneHotKeyswitchKey output LweDimension: {:?}, output LweCiphertext LweDimension {:?}.",
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
    );

    let output_ciphertext_modulus = output_lwe_ciphertext.ciphertext_modulus();

    assert_eq!(
        lwe_one_hot_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus,
        "Mismatched CiphertextModulus. \
        LweOneHotKeyswitchKey CiphertextModulus: {:?}, output LweCiphertext CiphertextModulus {:?}.",
        lwe_one_hot_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus
    );
    assert!(
        output_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    let output_modulus_bits = output_ciphertext_modulus.into_modulus_log().0;

    assert!(
        decomposed_bit_count <= output_modulus_bits,
        "This operation only supports a DecompositionBaseLog and DecompositionLevelCount product \
        no greater than the bit count of the output CiphertextModulus. \
        Product: {decomposed_bit_count}, output CiphertextModulus bit count: {output_modulus_bits}."
    );

    let input_ciphertext_modulus = input_lwe_ciphertext.ciphertext_modulus();

    assert!(
        input_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    // Clear the output ciphertext, as it will get updated gradually
    output_lwe_ciphertext.as_mut().fill(OutputScalar::ZERO);

    // Power of two are encoded in the MSBs of the types so we need to scale the type to the other
    // one without having to worry about the moduli
    let input_to_output_scaling_factor = InputScalar::BITS - OutputScalar::BITS;

    let input_body = *input_lwe_ciphertext.get_body().data;
    let rounded_input_body = if output_modulus_bits < InputScalar::BITS {
        SignedDecomposer::new(
            DecompositionBaseLog(output_modulus_bits),
            DecompositionLevelCount(1),
        )
        .closest_representable(input_body)
    } else {
        input_body
    };

    *output_lwe_ciphertext.get_mut_body().data =
        (rounded_input_body >> input_to_output_scaling_factor).cast_into();

    // We instantiate a decomposer
    let input_decomposer = SignedDecomposer::<InputScalar>::new(
        lwe_one_hot_keyswitch_key.decomposition_base_log(),
        lwe_one_hot_keyswitch_key.decomposition_level_count(),
    );

    let glwe_list = lwe_one_hot_keyswitch_key.as_glwe_ciphertext_list();

    // The GLWE ciphertexts a digit selects are scattered over the key: those of the next element
    // of the input mask are prefetched while the current one is accumulated, so that their reads
    // from memory overlap with that work.
    let input_mask = input_lwe_ciphertext.get_mask();
    let input_mask = input_mask.as_ref();
    let level_count = lwe_one_hot_keyswitch_key.decomposition_level_count().0;
    let digits_of = |mask_element: InputScalar, digits: &mut [InputScalar]| {
        for decomposed in input_decomposer.decompose(mask_element) {
            digits[decomposed.level().0 - 1] = decomposed.value();
        }
    };
    let mut current_digits = vec![InputScalar::ZERO; level_count];
    let mut next_digits = vec![InputScalar::ZERO; level_count];
    if let Some(&first_mask_element) = input_mask.first() {
        digits_of(first_mask_element, &mut current_digits);
    }

    for input_key_element_index in 0..input_mask.len() {
        if let Some(&next_mask_element) = input_mask.get(input_key_element_index + 1) {
            digits_of(next_mask_element, &mut next_digits);
            for (level_index, &digit) in next_digits.iter().enumerate() {
                if digit != InputScalar::ZERO {
                    let digit_is_negative = digit >> (InputScalar::BITS - 1) == InputScalar::ONE;
                    let multiple: usize = if digit_is_negative {
                        digit.wrapping_neg()
                    } else {
                        digit
                    }
                    .cast_into();
                    let (glwe_index, _) = lwe_one_hot_keyswitch_key.multiple_position(
                        input_key_element_index + 1,
                        DecompositionLevel(level_index + 1),
                        multiple,
                    );
                    prefetch_for_read(glwe_list.get(glwe_index).as_ref());
                }
            }
        }

        for (level_index, &digit) in current_digits.iter().enumerate() {
            if digit == InputScalar::ZERO {
                continue;
            }
            let digit_is_negative = digit >> (InputScalar::BITS - 1) == InputScalar::ONE;
            let multiple: usize = if digit_is_negative {
                digit.wrapping_neg()
            } else {
                digit
            }
            .cast_into();

            let (glwe_index, coefficient) = lwe_one_hot_keyswitch_key.multiple_position(
                input_key_element_index,
                DecompositionLevel(level_index + 1),
                multiple,
            );
            let glwe = glwe_list.get(glwe_index);

            // Subtract the encryption of the digit times the input key element: the multiple of
            // the absolute value of the digit for a positive digit, its opposite for a negative one
            if digit_is_negative {
                accumulate_extracted_lwe_sample::<_, _, _, true>(
                    output_lwe_ciphertext,
                    &glwe,
                    coefficient,
                );
            } else {
                accumulate_extracted_lwe_sample::<_, _, _, false>(
                    output_lwe_ciphertext,
                    &glwe,
                    coefficient,
                );
            }
        }

        std::mem::swap(&mut current_digits, &mut next_digits);
    }
}

/// Asks the processor to bring the cache lines of `data` into its caches, as `data` is read soon.
/// A hint only: it changes no value and reads nothing that can fault.
#[inline(always)]
fn prefetch_for_read<T>(data: &[T]) {
    #[cfg(target_arch = "x86_64")]
    {
        use core::arch::x86_64::{_mm_prefetch, _MM_HINT_T0};
        let start = data.as_ptr().cast::<i8>();
        for offset in (0..std::mem::size_of_val(data)).step_by(64) {
            // SAFETY: a prefetch accesses no memory, and the address is inside `data`
            unsafe { _mm_prefetch::<_MM_HINT_T0>(start.add(offset)) };
        }
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = data;
}

/// Subtract from `output_lwe` the LWE ciphertext of coefficient `coefficient` of the plaintext of
/// the GLWE ciphertext `glwe`, as extracted by
/// [`extract_lwe_sample_from_glwe_ciphertext`](`super::extract_lwe_sample_from_glwe_ciphertext`),
/// or add it if `ADD` is true.
///
/// The extracted mask is computed on the fly: with $h$ the coefficient and $N$ the polynomial
/// size, coefficient $t$ of the extracted mask polynomial of a mask polynomial $A$ is $A\_{h - t}$
/// for $t \leq h$ and $-A\_{N + h - t}$ for $t > h$.
#[inline(always)]
fn accumulate_extracted_lwe_sample<Scalar, OutputCont, GlweCont, const ADD: bool>(
    output_lwe: &mut LweCiphertext<OutputCont>,
    glwe: &GlweCiphertext<GlweCont>,
    coefficient: MonomialDegree,
) where
    Scalar: UnsignedInteger,
    OutputCont: ContainerMut<Element = Scalar>,
    GlweCont: Container<Element = Scalar>,
{
    let polynomial_size = glwe.polynomial_size().0;
    let (glwe_mask, glwe_body) = glwe.get_mask_and_body();
    let (mut output_mask, output_body) = output_lwe.get_mut_mask_and_body();
    let head_len = coefficient.0 + 1;

    for (output_polynomial, mask_polynomial) in output_mask
        .as_mut()
        .chunks_exact_mut(polynomial_size)
        .zip(glwe_mask.as_ref().chunks_exact(polynomial_size))
    {
        let (output_head, output_tail) = output_polynomial.split_at_mut(head_len);
        let (mask_head, mask_tail) = mask_polynomial.split_at(head_len);

        for (output, &mask) in output_head.iter_mut().zip(mask_head.iter().rev()) {
            *output = if ADD {
                output.wrapping_add(mask)
            } else {
                output.wrapping_sub(mask)
            };
        }
        // The extracted coefficients past h are negated
        for (output, &mask) in output_tail.iter_mut().zip(mask_tail.iter().rev()) {
            *output = if ADD {
                output.wrapping_sub(mask)
            } else {
                output.wrapping_add(mask)
            };
        }
    }

    let body = glwe_body.as_ref()[coefficient.0];
    *output_body.data = if ADD {
        output_body.data.wrapping_add(body)
    } else {
        output_body.data.wrapping_sub(body)
    };
}
