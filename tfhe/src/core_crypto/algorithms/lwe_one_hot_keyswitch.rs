//! Module containing primitives pertaining to the [`LWE one-hot
//! keyswitch`](`LweOneHotKeyswitchKey#one-hot-keyswitch-key`).

use crate::core_crypto::commons::math::decomposition::{DecompositionLevel, SignedDecomposer};
use crate::core_crypto::commons::parameters::{
    CiphertextModulus, DecompositionBaseLog, DecompositionLevelCount, LweDimension, LweSize,
    MonomialDegree,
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
    let output_modulus_bits = check_one_hot_keyswitch_parameters(
        lwe_one_hot_keyswitch_key,
        input_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        input_lwe_ciphertext.ciphertext_modulus(),
        output_lwe_ciphertext.lwe_size().to_lwe_dimension(),
        output_lwe_ciphertext.ciphertext_modulus(),
        "LweCiphertext",
    );

    // Clear the output ciphertext, as it will get updated gradually
    output_lwe_ciphertext.as_mut().fill(OutputScalar::ZERO);

    *output_lwe_ciphertext.get_mut_body().data =
        one_hot_keyswitch_output_body(*input_lwe_ciphertext.get_body().data, output_modulus_bits);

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
                    let (_, multiple) = digit_sign_and_multiple(digit);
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
            let (digit_is_negative, multiple) = digit_sign_and_multiple(digit);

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

/// Upper bound on the size in bytes of the outputs of the ciphertexts keyswitched together by
/// [`one_hot_keyswitch_lwe_ciphertext_list`].
///
/// The outputs of a group are updated for each element of the input key while the key, much larger
/// than the caches, streams from memory: they must stay in the caches of the core. 256 KiB hold 62
/// outputs of dimension 1056 with 32 bit integers, a fraction of the L2 cache of a core of current
/// servers (1 to 2 MiB), which leaves room for the GLWE ciphertexts of the key being read.
const LWE_ONE_HOT_KEYSWITCH_LIST_MAX_GROUP_BYTES: usize = 256 * 1024;

/// The largest number of ciphertexts of `output_lwe_size` keyswitched together by
/// [`one_hot_keyswitch_lwe_ciphertext_list`], whose outputs take at most
/// [`LWE_ONE_HOT_KEYSWITCH_LIST_MAX_GROUP_BYTES`], at least one.
pub(crate) fn one_hot_keyswitch_list_max_group_size<OutputScalar>(
    output_lwe_size: LweSize,
) -> usize {
    let output_bytes = output_lwe_size.0 * std::mem::size_of::<OutputScalar>();
    (LWE_ONE_HOT_KEYSWITCH_LIST_MAX_GROUP_BYTES / output_bytes).max(1)
}

/// Keyswitch each [`LWE ciphertext`](`LweCiphertext`) of an [`LWE ciphertext
/// list`](`LweCiphertextList`) encrypted under an [`LWE secret key`](`LweSecretKey`) to another
/// [`LWE secret key`](`LweSecretKey`) with an [`LWE one-hot keyswitch
/// key`](`LweOneHotKeyswitchKey`), possibly to a smaller OutputScalar type, reading each GLWE
/// ciphertext of the key once for a group of ciphertexts.
///
/// The ciphertext of index `i` in `output_lwe_ciphertext_list` receives the output of
/// [`one_hot_keyswitch_lwe_ciphertext`] for the ciphertext of index `i` in
/// `input_lwe_ciphertext_list`, bit for bit. The list is keyswitched on the calling thread.
///
/// # Algorithm
///
/// For each element of the input mask and each level, [`one_hot_keyswitch_lwe_ciphertext`] reads
/// the GLWE ciphertext of the key holding the multiple selected by the digit, somewhere among the
/// GLWE ciphertexts of that element and level. The key, usually much larger than the caches,
/// streams from memory for each ciphertext.
///
/// This function processes the ciphertexts in groups whose outputs take at most 256 KiB (62
/// ciphertexts of dimension 1056 with 32 bit integers). For each element of the input masks, it
/// decomposes that element of every ciphertext of the group; for each level, it sorts the non-zero
/// digits by the GLWE ciphertext holding their multiple, then reads each selected GLWE ciphertext
/// once, in the order of the key, and subtracts from the output of every ciphertext whose digit
/// selects one of its multiples the extraction of that multiple, or adds it for a negative digit.
/// A GLWE ciphertext of the key selected by several ciphertexts of the group comes from memory
/// once instead of once per ciphertext, while the outputs of the group stay in the caches. The
/// multiples of an element and a level fill $\frac{B}{2N}$ GLWE ciphertexts when the polynomial
/// size $N$ of the key divides half the base $B$ of the decomposition (32 for a base of $2^{11}$
/// and $N = 32$): the more ciphertexts in a group, the more of them share each read.
///
/// # Panics
///
/// Panics if the lists do not have the same number of ciphertexts, or for the parameters on which
/// [`one_hot_keyswitch_lwe_ciphertext`] panics.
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
/// // Create the plaintexts
/// let msgs = [0u64, 1, 2, 3];
/// let plaintext_list = PlaintextList::from_container(msgs.map(|msg| msg << 60).to_vec());
///
/// // Create a new LweCiphertextList
/// let mut input_lwe_list = LweCiphertextList::new(
///     0u64,
///     input_lwe_dimension.to_lwe_size(),
///     LweCiphertextCount(msgs.len()),
///     input_ciphertext_modulus,
/// );
///
/// encrypt_lwe_ciphertext_list(
///     &input_lwe_secret_key,
///     &mut input_lwe_list,
///     &plaintext_list,
///     input_noise_distribution,
///     &mut encryption_generator,
/// );
///
/// let mut output_lwe_list = LweCiphertextList::new(
///     0u32,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     LweCiphertextCount(msgs.len()),
///     output_ciphertext_modulus,
/// );
///
/// one_hot_keyswitch_lwe_ciphertext_list(&ksk, &input_lwe_list, &mut output_lwe_list);
///
/// // The outputs are those of the keyswitch of each ciphertext
/// let mut output_lwe = LweCiphertext::new(
///     0u32,
///     output_lwe_secret_key.lwe_dimension().to_lwe_size(),
///     output_ciphertext_modulus,
/// );
/// for (input_lwe, output_lwe_of_list) in input_lwe_list.iter().zip(output_lwe_list.iter()) {
///     one_hot_keyswitch_lwe_ciphertext(&ksk, &input_lwe, &mut output_lwe);
///     assert_eq!(output_lwe.as_ref(), output_lwe_of_list.as_ref());
/// }
///
/// let mut decrypted_plaintext_list = PlaintextList::new(0u32, PlaintextCount(msgs.len()));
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
///     let cleartext = rounded >> 28;
///
///     // Check we recovered the original message
///     assert_eq!(cleartext, msg as u32);
/// }
/// ```
pub fn one_hot_keyswitch_lwe_ciphertext_list<
    InputScalar,
    OutputScalar,
    KSKCont,
    InputCont,
    OutputCont,
>(
    lwe_one_hot_keyswitch_key: &LweOneHotKeyswitchKey<KSKCont>,
    input_lwe_ciphertext_list: &LweCiphertextList<InputCont>,
    output_lwe_ciphertext_list: &mut LweCiphertextList<OutputCont>,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar> + CastInto<usize>,
    OutputScalar: UnsignedInteger,
    KSKCont: Container<Element = OutputScalar>,
    InputCont: Container<Element = InputScalar>,
    OutputCont: ContainerMut<Element = OutputScalar>,
{
    assert_eq!(
        input_lwe_ciphertext_list.lwe_ciphertext_count(),
        output_lwe_ciphertext_list.lwe_ciphertext_count(),
        "Mismatched LweCiphertextCount. \
        input LweCiphertextList LweCiphertextCount: {:?}, \
        output LweCiphertextList LweCiphertextCount {:?}.",
        input_lwe_ciphertext_list.lwe_ciphertext_count(),
        output_lwe_ciphertext_list.lwe_ciphertext_count(),
    );

    let output_modulus_bits = check_one_hot_keyswitch_parameters(
        lwe_one_hot_keyswitch_key,
        input_lwe_ciphertext_list.lwe_size().to_lwe_dimension(),
        input_lwe_ciphertext_list.ciphertext_modulus(),
        output_lwe_ciphertext_list.lwe_size().to_lwe_dimension(),
        output_lwe_ciphertext_list.ciphertext_modulus(),
        "LweCiphertextList",
    );

    let ciphertext_count = input_lwe_ciphertext_list.lwe_ciphertext_count().0;
    if ciphertext_count == 0 {
        return;
    }

    for (mut output_lwe_ciphertext, input_lwe_ciphertext) in output_lwe_ciphertext_list
        .iter_mut()
        .zip(input_lwe_ciphertext_list.iter())
    {
        // Clear the output ciphertext, as it will get updated gradually
        output_lwe_ciphertext.as_mut().fill(OutputScalar::ZERO);

        *output_lwe_ciphertext.get_mut_body().data = one_hot_keyswitch_output_body(
            *input_lwe_ciphertext.get_body().data,
            output_modulus_bits,
        );
    }

    // Groups of sizes as equal as possible
    let max_group_size = one_hot_keyswitch_list_max_group_size::<OutputScalar>(
        output_lwe_ciphertext_list.lwe_size(),
    );
    let group_count = ciphertext_count.div_ceil(max_group_size);
    let group_size = ciphertext_count.div_ceil(group_count);

    // The digits of the current element of the input masks, level by level: the digit of the
    // input of index `i` at level `l` is at `(l - 1) * group_size + i`
    let mut digits = vec![
        InputScalar::ZERO;
        lwe_one_hot_keyswitch_key.decomposition_level_count().0 * group_size
    ];
    let mut selected_multiples = Vec::with_capacity(group_size);

    let lwe_one_hot_keyswitch_key = lwe_one_hot_keyswitch_key.as_view();

    for (input_group, mut output_group) in input_lwe_ciphertext_list
        .chunks(group_size)
        .zip(output_lwe_ciphertext_list.chunks_mut(group_size))
    {
        one_hot_keyswitch_lwe_ciphertext_group(
            &lwe_one_hot_keyswitch_key,
            &input_group,
            &mut output_group,
            &mut digits,
            &mut selected_multiples,
        );
    }
}

/// A non-zero digit of the decomposition of an input of a group, for an element of the input key
/// and a level: the GLWE ciphertext of the key and the coefficient of its plaintext holding the
/// multiple of its absolute value, the index of the input in the group, and its sign.
struct SelectedMultiple {
    glwe_index: usize,
    coefficient: MonomialDegree,
    input_index: usize,
    digit_is_negative: bool,
}

/// Subtract from each output, whose body is already set, the extractions selected by the digits of
/// the mask of its input, reading each selected GLWE ciphertext of the key once for the group.
///
/// `digits` holds at least the digits of an element of the input masks for the group, and
/// `selected_multiples` is a buffer kept from one group to the next.
fn one_hot_keyswitch_lwe_ciphertext_group<InputScalar, OutputScalar>(
    lwe_one_hot_keyswitch_key: &LweOneHotKeyswitchKeyView<'_, OutputScalar>,
    input_lwe_ciphertext_group: &LweCiphertextListView<'_, InputScalar>,
    output_lwe_ciphertext_group: &mut LweCiphertextListMutView<'_, OutputScalar>,
    digits: &mut [InputScalar],
    selected_multiples: &mut Vec<SelectedMultiple>,
) where
    InputScalar: UnsignedInteger + CastInto<usize>,
    OutputScalar: UnsignedInteger,
{
    let group_size = input_lwe_ciphertext_group.lwe_ciphertext_count().0;
    let input_lwe_size = input_lwe_ciphertext_group.lwe_size().0;

    let input_decomposer = SignedDecomposer::<InputScalar>::new(
        lwe_one_hot_keyswitch_key.decomposition_base_log(),
        lwe_one_hot_keyswitch_key.decomposition_level_count(),
    );

    let glwe_list = lwe_one_hot_keyswitch_key.as_glwe_ciphertext_list();

    let input_masks: Vec<&[InputScalar]> = input_lwe_ciphertext_group
        .as_ref()
        .chunks_exact(input_lwe_size)
        .map(|input| &input[..input_lwe_size - 1])
        .collect();
    let mut outputs: Vec<LweCiphertextMutView<'_, OutputScalar>> =
        output_lwe_ciphertext_group.iter_mut().collect();

    let digits =
        &mut digits[..lwe_one_hot_keyswitch_key.decomposition_level_count().0 * group_size];

    for input_key_element_index in 0..lwe_one_hot_keyswitch_key.input_key_lwe_dimension().0 {
        for (input_index, input_mask) in input_masks.iter().enumerate() {
            for decomposed in input_decomposer.decompose(input_mask[input_key_element_index]) {
                digits[(decomposed.level().0 - 1) * group_size + input_index] = decomposed.value();
            }
        }

        for (level_index, level_digits) in digits.chunks_exact(group_size).enumerate() {
            let level = DecompositionLevel(level_index + 1);

            selected_multiples.clear();
            for (input_index, &digit) in level_digits.iter().enumerate() {
                if digit == InputScalar::ZERO {
                    continue;
                }
                let (digit_is_negative, multiple) = digit_sign_and_multiple(digit);
                let (glwe_index, coefficient) = lwe_one_hot_keyswitch_key.multiple_position(
                    input_key_element_index,
                    level,
                    multiple,
                );
                selected_multiples.push(SelectedMultiple {
                    glwe_index,
                    coefficient,
                    input_index,
                    digit_is_negative,
                });
            }

            selected_multiples
                .sort_unstable_by_key(|selected_multiple| selected_multiple.glwe_index);

            // Each selected GLWE ciphertext is read once, in the order of the key, for all the
            // inputs whose digit selects one of its multiples
            for selected_multiples_of_glwe in
                selected_multiples.chunk_by(|first, second| first.glwe_index == second.glwe_index)
            {
                let glwe = glwe_list.get(selected_multiples_of_glwe[0].glwe_index);

                // Subtract the encryption of the digit times the input key element: the multiple
                // of the absolute value of the digit for a positive digit, its opposite for a
                // negative one
                for selected_multiple in selected_multiples_of_glwe {
                    let output = &mut outputs[selected_multiple.input_index];
                    if selected_multiple.digit_is_negative {
                        accumulate_extracted_lwe_sample::<_, _, _, true>(
                            output,
                            &glwe,
                            selected_multiple.coefficient,
                        );
                    } else {
                        accumulate_extracted_lwe_sample::<_, _, _, false>(
                            output,
                            &glwe,
                            selected_multiple.coefficient,
                        );
                    }
                }
            }
        }
    }
}

/// Check that `lwe_one_hot_keyswitch_key` can keyswitch ciphertexts of `input_lwe_dimension` and
/// `input_ciphertext_modulus` to ciphertexts of `output_lwe_dimension` and
/// `output_ciphertext_modulus`, `entity` naming the ciphertexts in the panic messages, and return
/// the bit count of the output modulus.
fn check_one_hot_keyswitch_parameters<InputScalar, OutputScalar, KSKCont>(
    lwe_one_hot_keyswitch_key: &LweOneHotKeyswitchKey<KSKCont>,
    input_lwe_dimension: LweDimension,
    input_ciphertext_modulus: CiphertextModulus<InputScalar>,
    output_lwe_dimension: LweDimension,
    output_ciphertext_modulus: CiphertextModulus<OutputScalar>,
    entity: &str,
) -> usize
where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger,
    KSKCont: Container<Element = OutputScalar>,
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
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension() == input_lwe_dimension,
        "Mismatched input LweDimension. \
        LweOneHotKeyswitchKey input LweDimension: {:?}, input {entity} LweDimension {:?}.",
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension(),
        input_lwe_dimension,
    );
    assert!(
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension() == output_lwe_dimension,
        "Mismatched output LweDimension. \
        LweOneHotKeyswitchKey output LweDimension: {:?}, output {entity} LweDimension {:?}.",
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension(),
        output_lwe_dimension,
    );

    assert_eq!(
        lwe_one_hot_keyswitch_key.ciphertext_modulus(),
        output_ciphertext_modulus,
        "Mismatched CiphertextModulus. \
        LweOneHotKeyswitchKey CiphertextModulus: {:?}, output {entity} CiphertextModulus {:?}.",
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

    assert!(
        input_ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );

    output_modulus_bits
}

/// The body of the keyswitch of an input of body `input_body`: the input body rounded to the
/// output modulus of `output_modulus_bits` bits, in the output scalar type.
#[inline(always)]
fn one_hot_keyswitch_output_body<InputScalar, OutputScalar>(
    input_body: InputScalar,
    output_modulus_bits: usize,
) -> OutputScalar
where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: UnsignedInteger,
{
    let rounded_input_body = if output_modulus_bits < InputScalar::BITS {
        SignedDecomposer::new(
            DecompositionBaseLog(output_modulus_bits),
            DecompositionLevelCount(1),
        )
        .closest_representable(input_body)
    } else {
        input_body
    };

    // Power of two are encoded in the MSBs of the types so we need to scale the type to the other
    // one without having to worry about the moduli
    (rounded_input_body >> (InputScalar::BITS - OutputScalar::BITS)).cast_into()
}

/// The sign of a non-zero digit of the decomposition, in $[-\frac{B}{2}, \frac{B}{2}]$ and stored
/// modulo 2^InputScalar::BITS, and its absolute value: whether the keyswitch adds the multiple of
/// that absolute value instead of subtracting it, and the multiple.
#[inline(always)]
fn digit_sign_and_multiple<InputScalar>(digit: InputScalar) -> (bool, usize)
where
    InputScalar: UnsignedInteger + CastInto<usize>,
{
    let digit_is_negative = digit >> (InputScalar::BITS - 1) == InputScalar::ONE;
    let multiple = if digit_is_negative {
        digit.wrapping_neg()
    } else {
        digit
    }
    .cast_into();
    (digit_is_negative, multiple)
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
