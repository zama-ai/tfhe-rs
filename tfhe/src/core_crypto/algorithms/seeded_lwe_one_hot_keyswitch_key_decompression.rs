//! Module with primitives pertaining to [`SeededLweOneHotKeyswitchKey`] decompression.

use crate::core_crypto::algorithms::*;
use crate::core_crypto::commons::generators::MaskRandomGenerator;
use crate::core_crypto::commons::math::random::Uniform;
use crate::core_crypto::commons::traits::*;
use crate::core_crypto::entities::*;
use rayon::prelude::*;

/// Convenience function to share the core logic of the decompression algorithm for
/// [`SeededLweOneHotKeyswitchKey`] between all functions needing it.
pub fn decompress_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator<
    Scalar,
    InputCont,
    OutputCont,
    Gen,
>(
    output_ksk: &mut LweOneHotKeyswitchKey<OutputCont>,
    input_ksk: &SeededLweOneHotKeyswitchKey<InputCont>,
    generator: &mut MaskRandomGenerator<Gen>,
) where
    Scalar: UnsignedTorus,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
    Gen: ByteRandomGenerator,
{
    check_lwe_one_hot_keyswitch_key_decompression_inputs(output_ksk, input_ksk);

    // The key generation forks the generator in one child for each GLWE ciphertext: the masks are
    // generated again by the same children
    let gen_iter = generator
        .try_fork_from_config(input_ksk.decompression_fork_config(Uniform))
        .unwrap();

    for ((mut glwe_out, glwe_in), mut loop_generator) in output_ksk
        .as_mut_glwe_ciphertext_list()
        .iter_mut()
        .zip(input_ksk.as_seeded_glwe_ciphertext_list().iter())
        .zip(gen_iter)
    {
        decompress_seeded_glwe_ciphertext_with_pre_seeded_generator(
            &mut glwe_out,
            &glwe_in,
            &mut loop_generator,
        );
    }
}

/// Decompress a [`SeededLweOneHotKeyswitchKey`], without consuming it, into a standard
/// [`LweOneHotKeyswitchKey`].
pub fn decompress_seeded_lwe_one_hot_keyswitch_key<Scalar, InputCont, OutputCont, Gen>(
    output_ksk: &mut LweOneHotKeyswitchKey<OutputCont>,
    input_ksk: &SeededLweOneHotKeyswitchKey<InputCont>,
) where
    Scalar: UnsignedTorus,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
    Gen: ByteRandomGenerator,
{
    let mut generator = MaskRandomGenerator::<Gen>::new(input_ksk.compression_seed());
    decompress_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator::<_, _, _, Gen>(
        output_ksk,
        input_ksk,
        &mut generator,
    );
}

/// Parallel variant of [`decompress_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator`].
pub fn par_decompress_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator<
    Scalar,
    InputCont,
    OutputCont,
    Gen,
>(
    output_ksk: &mut LweOneHotKeyswitchKey<OutputCont>,
    input_ksk: &SeededLweOneHotKeyswitchKey<InputCont>,
    generator: &mut MaskRandomGenerator<Gen>,
) where
    Scalar: UnsignedTorus + Send + Sync,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
    Gen: ParallelByteRandomGenerator,
{
    check_lwe_one_hot_keyswitch_key_decompression_inputs(output_ksk, input_ksk);

    let gen_iter = generator
        .par_try_fork_from_config(input_ksk.decompression_fork_config(Uniform))
        .unwrap();

    output_ksk
        .as_mut_glwe_ciphertext_list()
        .par_iter_mut()
        .zip(input_ksk.as_seeded_glwe_ciphertext_list().par_iter())
        .zip(gen_iter)
        .for_each(|((mut glwe_out, glwe_in), mut loop_generator)| {
            decompress_seeded_glwe_ciphertext_with_pre_seeded_generator(
                &mut glwe_out,
                &glwe_in,
                &mut loop_generator,
            );
        });
}

/// Parallel variant of [`decompress_seeded_lwe_one_hot_keyswitch_key`].
pub fn par_decompress_seeded_lwe_one_hot_keyswitch_key<Scalar, InputCont, OutputCont, Gen>(
    output_ksk: &mut LweOneHotKeyswitchKey<OutputCont>,
    input_ksk: &SeededLweOneHotKeyswitchKey<InputCont>,
) where
    Scalar: UnsignedTorus + Send + Sync,
    InputCont: Container<Element = Scalar>,
    OutputCont: ContainerMut<Element = Scalar>,
    Gen: ParallelByteRandomGenerator,
{
    let mut generator = MaskRandomGenerator::<Gen>::new(input_ksk.compression_seed());
    par_decompress_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator::<_, _, _, Gen>(
        output_ksk,
        input_ksk,
        &mut generator,
    );
}

fn check_lwe_one_hot_keyswitch_key_decompression_inputs<Scalar, InputCont, OutputCont>(
    output_ksk: &LweOneHotKeyswitchKey<OutputCont>,
    input_ksk: &SeededLweOneHotKeyswitchKey<InputCont>,
) where
    Scalar: UnsignedInteger,
    InputCont: Container<Element = Scalar>,
    OutputCont: Container<Element = Scalar>,
{
    assert_eq!(
        output_ksk.decomposition_base_log(),
        input_ksk.decomposition_base_log(),
        "Mismatched DecompositionBaseLog between input SeededLweOneHotKeyswitchKey and \
        output LweOneHotKeyswitchKey"
    );
    assert_eq!(
        output_ksk.decomposition_level_count(),
        input_ksk.decomposition_level_count(),
        "Mismatched DecompositionLevelCount between input SeededLweOneHotKeyswitchKey and \
        output LweOneHotKeyswitchKey"
    );
    assert_eq!(
        output_ksk.input_key_lwe_dimension(),
        input_ksk.input_key_lwe_dimension(),
        "Mismatched input LweDimension between input SeededLweOneHotKeyswitchKey and \
        output LweOneHotKeyswitchKey"
    );
    assert_eq!(
        output_ksk.output_key_lwe_dimension(),
        input_ksk.output_key_lwe_dimension(),
        "Mismatched output LweDimension between input SeededLweOneHotKeyswitchKey and \
        output LweOneHotKeyswitchKey"
    );
    assert_eq!(
        output_ksk.polynomial_size(),
        input_ksk.polynomial_size(),
        "Mismatched PolynomialSize between input SeededLweOneHotKeyswitchKey and \
        output LweOneHotKeyswitchKey"
    );
    assert_eq!(
        output_ksk.ciphertext_modulus(),
        input_ksk.ciphertext_modulus(),
        "Mismatched CiphertextModulus between input SeededLweOneHotKeyswitchKey ({:?}) and \
        output LweOneHotKeyswitchKey ({:?})",
        input_ksk.ciphertext_modulus(),
        output_ksk.ciphertext_modulus(),
    );
}
