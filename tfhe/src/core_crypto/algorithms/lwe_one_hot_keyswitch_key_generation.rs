//! Module containing primitives pertaining to [`LWE one-hot keyswitch keys
//! generation`](`LweOneHotKeyswitchKey#one-hot-keyswitch-key`), seeded or not.

use crate::core_crypto::algorithms::{
    encrypt_glwe_ciphertext, fill_glwe_mask_and_body_for_encryption,
};
use crate::core_crypto::commons::generators::EncryptionRandomGenerator;
use crate::core_crypto::commons::math::decomposition::{DecompositionLevel, DecompositionTerm};
use crate::core_crypto::commons::math::random::{DefaultRandomGenerator, Distribution, Uniform};
use crate::core_crypto::commons::parameters::*;
use crate::core_crypto::commons::traits::*;
use crate::core_crypto::entities::*;
use rayon::prelude::*;

/// Fill an [`LWE one-hot keyswitch key`](`LweOneHotKeyswitchKey`) with an actual keyswitching key
/// constructed from an input and an output [`LWE secret key`](`LweSecretKey`).
///
/// Consider using [`par_generate_lwe_one_hot_keyswitch_key`] for better key generation times.
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
/// // computations
/// // Define parameters for LweOneHotKeyswitchKey creation
/// let input_lwe_dimension = LweDimension(2048);
/// let lwe_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.000007069849454709433), 0.0);
/// let output_lwe_dimension = LweDimension(768);
/// let polynomial_size = PolynomialSize(32);
/// let decomp_base_log = DecompositionBaseLog(6);
/// let decomp_level_count = DecompositionLevelCount(3);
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
/// let input_lwe_secret_key: LweSecretKeyOwned<u64> =
///     allocate_and_generate_new_binary_lwe_secret_key(input_lwe_dimension, &mut secret_generator);
/// let output_lwe_secret_key: LweSecretKeyOwned<u64> =
///     allocate_and_generate_new_binary_lwe_secret_key(
///         output_lwe_dimension,
///         &mut secret_generator,
///     );
///
/// let mut ksk = LweOneHotKeyswitchKey::new(
///     0u64,
///     decomp_base_log,
///     decomp_level_count,
///     input_lwe_dimension,
///     output_lwe_dimension,
///     polynomial_size,
///     ciphertext_modulus,
/// );
///
/// generate_lwe_one_hot_keyswitch_key(
///     &input_lwe_secret_key,
///     &output_lwe_secret_key,
///     &mut ksk,
///     lwe_noise_distribution,
///     &mut encryption_generator,
/// );
///
/// assert!(!ksk.as_ref().iter().all(|&x| x == 0));
/// ```
pub fn generate_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    KSKeyCont,
    Gen,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    lwe_one_hot_keyswitch_key: &mut LweOneHotKeyswitchKey<KSKeyCont>,
    noise_distribution: NoiseDistribution,
    generator: &mut EncryptionRandomGenerator<Gen>,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize>,
    NoiseDistribution: Distribution,
    InputKeyCont: Container<Element = InputScalar>,
    OutputKeyCont: Container<Element = OutputScalar>,
    KSKeyCont: ContainerMut<Element = OutputScalar>,
    Gen: ByteRandomGenerator,
{
    check_lwe_one_hot_keyswitch_key_generation_inputs(
        input_lwe_sk,
        output_lwe_sk,
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.decomposition_base_log(),
        lwe_one_hot_keyswitch_key.decomposition_level_count(),
        lwe_one_hot_keyswitch_key.ciphertext_modulus(),
    );

    let decomp_base_log = lwe_one_hot_keyswitch_key.decomposition_base_log();
    let decomp_level_count = lwe_one_hot_keyswitch_key.decomposition_level_count();
    let polynomial_size = lwe_one_hot_keyswitch_key.polynomial_size();
    let ciphertext_modulus = lwe_one_hot_keyswitch_key.ciphertext_modulus();

    let output_glwe_sk = GlweSecretKey::from_container(output_lwe_sk.as_ref(), polynomial_size);

    let gen_iter = generator
        .try_fork_from_config(
            lwe_one_hot_keyswitch_key.encryption_fork_config(Uniform, noise_distribution),
        )
        .unwrap();

    // The plaintexts encrypted in a GLWE ciphertext will be stored in this buffer
    let mut plaintexts =
        PlaintextListOwned::new(OutputScalar::ZERO, PlaintextCount(polynomial_size.0));

    for ((glwe_index, mut glwe), mut generator) in lwe_one_hot_keyswitch_key
        .as_mut_glwe_ciphertext_list()
        .iter_mut()
        .enumerate()
        .zip(gen_iter)
    {
        fill_lwe_one_hot_keyswitch_key_plaintexts(
            input_lwe_sk,
            decomp_base_log,
            decomp_level_count,
            ciphertext_modulus,
            glwe_index,
            &mut plaintexts,
        );

        encrypt_glwe_ciphertext(
            &output_glwe_sk,
            &mut glwe,
            &plaintexts,
            noise_distribution,
            &mut generator,
        );
    }
}

/// Allocate a new [`LWE one-hot keyswitch key`](`LweOneHotKeyswitchKey`) and fill it with an
/// actual keyswitching key constructed from an input and an output
/// [`LWE secret key`](`LweSecretKey`).
///
/// Consider using [`par_allocate_and_generate_new_lwe_one_hot_keyswitch_key`] for better key
/// generation times.
///
/// See [`one_hot_keyswitch_lwe_ciphertext`](`super::one_hot_keyswitch_lwe_ciphertext`) for usage.
#[allow(clippy::too_many_arguments)]
pub fn allocate_and_generate_new_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    Gen,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    polynomial_size: PolynomialSize,
    noise_distribution: NoiseDistribution,
    ciphertext_modulus: CiphertextModulus<OutputScalar>,
    generator: &mut EncryptionRandomGenerator<Gen>,
) -> LweOneHotKeyswitchKeyOwned<OutputScalar>
where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize>,
    NoiseDistribution: Distribution,
    InputKeyCont: Container<Element = InputScalar>,
    OutputKeyCont: Container<Element = OutputScalar>,
    Gen: ByteRandomGenerator,
{
    let mut new_lwe_one_hot_keyswitch_key = LweOneHotKeyswitchKeyOwned::new(
        OutputScalar::ZERO,
        decomp_base_log,
        decomp_level_count,
        input_lwe_sk.lwe_dimension(),
        output_lwe_sk.lwe_dimension(),
        polynomial_size,
        ciphertext_modulus,
    );

    generate_lwe_one_hot_keyswitch_key(
        input_lwe_sk,
        output_lwe_sk,
        &mut new_lwe_one_hot_keyswitch_key,
        noise_distribution,
        generator,
    );

    new_lwe_one_hot_keyswitch_key
}

/// Parallel variant of [`generate_lwe_one_hot_keyswitch_key`], it is recommended to use this
/// function for better key generation times as LWE one-hot keyswitch keys can be quite large.
///
/// Both functions generate the same key from the same generator.
pub fn par_generate_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    KSKeyCont,
    Gen,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    lwe_one_hot_keyswitch_key: &mut LweOneHotKeyswitchKey<KSKeyCont>,
    noise_distribution: NoiseDistribution,
    generator: &mut EncryptionRandomGenerator<Gen>,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize> + Sync + Send,
    NoiseDistribution: Distribution + Sync,
    InputKeyCont: Container<Element = InputScalar> + Sync,
    OutputKeyCont: Container<Element = OutputScalar>,
    KSKeyCont: ContainerMut<Element = OutputScalar>,
    Gen: ParallelByteRandomGenerator,
{
    check_lwe_one_hot_keyswitch_key_generation_inputs(
        input_lwe_sk,
        output_lwe_sk,
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.decomposition_base_log(),
        lwe_one_hot_keyswitch_key.decomposition_level_count(),
        lwe_one_hot_keyswitch_key.ciphertext_modulus(),
    );

    let decomp_base_log = lwe_one_hot_keyswitch_key.decomposition_base_log();
    let decomp_level_count = lwe_one_hot_keyswitch_key.decomposition_level_count();
    let polynomial_size = lwe_one_hot_keyswitch_key.polynomial_size();
    let ciphertext_modulus = lwe_one_hot_keyswitch_key.ciphertext_modulus();

    let output_glwe_sk = GlweSecretKey::from_container(output_lwe_sk.as_ref(), polynomial_size);

    let gen_iter = generator
        .par_try_fork_from_config(
            lwe_one_hot_keyswitch_key.encryption_fork_config(Uniform, noise_distribution),
        )
        .unwrap();

    lwe_one_hot_keyswitch_key
        .as_mut_glwe_ciphertext_list()
        .par_iter_mut()
        .enumerate()
        .zip(gen_iter)
        .for_each_init(
            || PlaintextListOwned::new(OutputScalar::ZERO, PlaintextCount(polynomial_size.0)),
            |plaintexts, ((glwe_index, mut glwe), mut generator)| {
                fill_lwe_one_hot_keyswitch_key_plaintexts(
                    input_lwe_sk,
                    decomp_base_log,
                    decomp_level_count,
                    ciphertext_modulus,
                    glwe_index,
                    plaintexts,
                );

                encrypt_glwe_ciphertext(
                    &output_glwe_sk,
                    &mut glwe,
                    plaintexts,
                    noise_distribution,
                    &mut generator,
                );
            },
        );
}

/// Parallel variant of [`allocate_and_generate_new_lwe_one_hot_keyswitch_key`], it is recommended
/// to use this function for better key generation times as LWE one-hot keyswitch keys can be quite
/// large.
#[allow(clippy::too_many_arguments)]
pub fn par_allocate_and_generate_new_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    Gen,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    polynomial_size: PolynomialSize,
    noise_distribution: NoiseDistribution,
    ciphertext_modulus: CiphertextModulus<OutputScalar>,
    generator: &mut EncryptionRandomGenerator<Gen>,
) -> LweOneHotKeyswitchKeyOwned<OutputScalar>
where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize> + Sync + Send,
    NoiseDistribution: Distribution + Sync,
    InputKeyCont: Container<Element = InputScalar> + Sync,
    OutputKeyCont: Container<Element = OutputScalar>,
    Gen: ParallelByteRandomGenerator,
{
    let mut new_lwe_one_hot_keyswitch_key = LweOneHotKeyswitchKeyOwned::new(
        OutputScalar::ZERO,
        decomp_base_log,
        decomp_level_count,
        input_lwe_sk.lwe_dimension(),
        output_lwe_sk.lwe_dimension(),
        polynomial_size,
        ciphertext_modulus,
    );

    par_generate_lwe_one_hot_keyswitch_key(
        input_lwe_sk,
        output_lwe_sk,
        &mut new_lwe_one_hot_keyswitch_key,
        noise_distribution,
        generator,
    );

    new_lwe_one_hot_keyswitch_key
}

/// Fill a [`seeded LWE one-hot keyswitch key`](`SeededLweOneHotKeyswitchKey`) with an actual
/// keyswitching key constructed from an input and an output [`LWE secret key`](`LweSecretKey`).
///
/// Its masks are generated from the compression seed of the key and its noise from
/// `noise_seeder`: the key decompresses to the [`LweOneHotKeyswitchKey`] that
/// [`generate_lwe_one_hot_keyswitch_key`] generates from an [`EncryptionRandomGenerator`] built
/// from the same seeds.
///
/// Consider using [`par_generate_seeded_lwe_one_hot_keyswitch_key`] for better key generation
/// times.
///
/// ```rust
/// use tfhe::core_crypto::prelude::*;
///
/// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
/// // computations
/// // Define parameters for SeededLweOneHotKeyswitchKey creation
/// let input_lwe_dimension = LweDimension(2048);
/// let lwe_noise_distribution =
///     Gaussian::from_dispersion_parameter(StandardDev(0.000007069849454709433), 0.0);
/// let output_lwe_dimension = LweDimension(768);
/// let polynomial_size = PolynomialSize(32);
/// let decomp_base_log = DecompositionBaseLog(6);
/// let decomp_level_count = DecompositionLevelCount(3);
/// let ciphertext_modulus = CiphertextModulus::new_native();
///
/// // Create the PRNG
/// let mut seeder = new_seeder();
/// let seeder = seeder.as_mut();
/// let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());
///
/// // Create the LweSecretKey
/// let input_lwe_secret_key: LweSecretKeyOwned<u64> =
///     allocate_and_generate_new_binary_lwe_secret_key(input_lwe_dimension, &mut secret_generator);
/// let output_lwe_secret_key: LweSecretKeyOwned<u64> =
///     allocate_and_generate_new_binary_lwe_secret_key(
///         output_lwe_dimension,
///         &mut secret_generator,
///     );
///
/// let mut seeded_ksk = SeededLweOneHotKeyswitchKey::new(
///     0u64,
///     decomp_base_log,
///     decomp_level_count,
///     input_lwe_dimension,
///     output_lwe_dimension,
///     polynomial_size,
///     seeder.seed().into(),
///     ciphertext_modulus,
/// );
///
/// generate_seeded_lwe_one_hot_keyswitch_key(
///     &input_lwe_secret_key,
///     &output_lwe_secret_key,
///     &mut seeded_ksk,
///     lwe_noise_distribution,
///     seeder,
/// );
///
/// assert!(!seeded_ksk.as_ref().iter().all(|&x| x == 0));
///
/// let ksk = seeded_ksk.decompress_into_lwe_one_hot_keyswitch_key();
///
/// assert!(!ksk.as_ref().iter().all(|&x| x == 0));
/// ```
pub fn generate_seeded_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    KSKeyCont,
    NoiseSeeder,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    lwe_one_hot_keyswitch_key: &mut SeededLweOneHotKeyswitchKey<KSKeyCont>,
    noise_distribution: NoiseDistribution,
    noise_seeder: &mut NoiseSeeder,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize>,
    NoiseDistribution: Distribution,
    InputKeyCont: Container<Element = InputScalar>,
    OutputKeyCont: Container<Element = OutputScalar>,
    KSKeyCont: ContainerMut<Element = OutputScalar>,
    // Maybe Sized allows to pass Box<dyn Seeder>.
    NoiseSeeder: Seeder + ?Sized,
{
    let mut generator = EncryptionRandomGenerator::<DefaultRandomGenerator>::new(
        lwe_one_hot_keyswitch_key.compression_seed(),
        noise_seeder,
    );

    generate_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator(
        input_lwe_sk,
        output_lwe_sk,
        lwe_one_hot_keyswitch_key,
        noise_distribution,
        &mut generator,
    );
}

/// Variant of [`generate_seeded_lwe_one_hot_keyswitch_key`] taking the generator, for callers that
/// generate several keys from the same generator.
///
/// WARNING: this assumes the caller manages the coherency of calls to the generator to make sure
/// the right bytes are generated at the right time.
pub fn generate_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    KSKeyCont,
    Gen,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    lwe_one_hot_keyswitch_key: &mut SeededLweOneHotKeyswitchKey<KSKeyCont>,
    noise_distribution: NoiseDistribution,
    generator: &mut EncryptionRandomGenerator<Gen>,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize>,
    NoiseDistribution: Distribution,
    InputKeyCont: Container<Element = InputScalar>,
    OutputKeyCont: Container<Element = OutputScalar>,
    KSKeyCont: ContainerMut<Element = OutputScalar>,
    Gen: ByteRandomGenerator,
{
    check_lwe_one_hot_keyswitch_key_generation_inputs(
        input_lwe_sk,
        output_lwe_sk,
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.decomposition_base_log(),
        lwe_one_hot_keyswitch_key.decomposition_level_count(),
        lwe_one_hot_keyswitch_key.ciphertext_modulus(),
    );

    let decomp_base_log = lwe_one_hot_keyswitch_key.decomposition_base_log();
    let decomp_level_count = lwe_one_hot_keyswitch_key.decomposition_level_count();
    let polynomial_size = lwe_one_hot_keyswitch_key.polynomial_size();
    let ciphertext_modulus = lwe_one_hot_keyswitch_key.ciphertext_modulus();

    let output_glwe_sk = GlweSecretKey::from_container(output_lwe_sk.as_ref(), polynomial_size);

    let gen_iter = generator
        .try_fork_from_config(
            lwe_one_hot_keyswitch_key.encryption_fork_config(Uniform, noise_distribution),
        )
        .unwrap();

    let mut buffers = SeededGlweEncryptionBuffers::new(
        output_glwe_sk.glwe_dimension(),
        polynomial_size,
        ciphertext_modulus,
    );

    for ((glwe_index, mut glwe), mut generator) in lwe_one_hot_keyswitch_key
        .as_mut_seeded_glwe_ciphertext_list()
        .iter_mut()
        .enumerate()
        .zip(gen_iter)
    {
        fill_lwe_one_hot_keyswitch_key_plaintexts(
            input_lwe_sk,
            decomp_base_log,
            decomp_level_count,
            ciphertext_modulus,
            glwe_index,
            &mut buffers.plaintexts,
        );

        // The seeded ciphertext only keeps the body, the mask is generated in a buffer
        fill_glwe_mask_and_body_for_encryption(
            &output_glwe_sk,
            &mut buffers.mask,
            &mut glwe.get_mut_body(),
            &buffers.plaintexts,
            noise_distribution,
            &mut generator,
        );
    }
}

/// Allocate a new [`seeded LWE one-hot keyswitch key`](`SeededLweOneHotKeyswitchKey`) and fill it
/// with an actual keyswitching key constructed from an input and an output
/// [`LWE secret key`](`LweSecretKey`).
///
/// Consider using [`par_allocate_and_generate_new_seeded_lwe_one_hot_keyswitch_key`] for better
/// key generation times.
#[allow(clippy::too_many_arguments)]
pub fn allocate_and_generate_new_seeded_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    NoiseSeeder,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    polynomial_size: PolynomialSize,
    noise_distribution: NoiseDistribution,
    ciphertext_modulus: CiphertextModulus<OutputScalar>,
    noise_seeder: &mut NoiseSeeder,
) -> SeededLweOneHotKeyswitchKeyOwned<OutputScalar>
where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize>,
    NoiseDistribution: Distribution,
    InputKeyCont: Container<Element = InputScalar>,
    OutputKeyCont: Container<Element = OutputScalar>,
    // Maybe Sized allows to pass Box<dyn Seeder>.
    NoiseSeeder: Seeder + ?Sized,
{
    let mut new_lwe_one_hot_keyswitch_key = SeededLweOneHotKeyswitchKeyOwned::new(
        OutputScalar::ZERO,
        decomp_base_log,
        decomp_level_count,
        input_lwe_sk.lwe_dimension(),
        output_lwe_sk.lwe_dimension(),
        polynomial_size,
        noise_seeder.seed().into(),
        ciphertext_modulus,
    );

    generate_seeded_lwe_one_hot_keyswitch_key(
        input_lwe_sk,
        output_lwe_sk,
        &mut new_lwe_one_hot_keyswitch_key,
        noise_distribution,
        noise_seeder,
    );

    new_lwe_one_hot_keyswitch_key
}

/// Parallel variant of [`generate_seeded_lwe_one_hot_keyswitch_key`], it is recommended to use
/// this function for better key generation times as LWE one-hot keyswitch keys can be quite large.
///
/// Both functions generate the same key from the same seeds.
pub fn par_generate_seeded_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    KSKeyCont,
    NoiseSeeder,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    lwe_one_hot_keyswitch_key: &mut SeededLweOneHotKeyswitchKey<KSKeyCont>,
    noise_distribution: NoiseDistribution,
    noise_seeder: &mut NoiseSeeder,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize> + Sync + Send,
    NoiseDistribution: Distribution + Sync,
    InputKeyCont: Container<Element = InputScalar> + Sync,
    OutputKeyCont: Container<Element = OutputScalar>,
    KSKeyCont: ContainerMut<Element = OutputScalar>,
    // Maybe Sized allows to pass Box<dyn Seeder>.
    NoiseSeeder: Seeder + ?Sized,
{
    let mut generator = EncryptionRandomGenerator::<DefaultRandomGenerator>::new(
        lwe_one_hot_keyswitch_key.compression_seed(),
        noise_seeder,
    );

    par_generate_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator(
        input_lwe_sk,
        output_lwe_sk,
        lwe_one_hot_keyswitch_key,
        noise_distribution,
        &mut generator,
    );
}

/// Parallel variant of [`generate_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator`].
///
/// WARNING: this assumes the caller manages the coherency of calls to the generator to make sure
/// the right bytes are generated at the right time.
pub fn par_generate_seeded_lwe_one_hot_keyswitch_key_with_pre_seeded_generator<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    KSKeyCont,
    Gen,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    lwe_one_hot_keyswitch_key: &mut SeededLweOneHotKeyswitchKey<KSKeyCont>,
    noise_distribution: NoiseDistribution,
    generator: &mut EncryptionRandomGenerator<Gen>,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize> + Sync + Send,
    NoiseDistribution: Distribution + Sync,
    InputKeyCont: Container<Element = InputScalar> + Sync,
    OutputKeyCont: Container<Element = OutputScalar>,
    KSKeyCont: ContainerMut<Element = OutputScalar>,
    Gen: ParallelByteRandomGenerator,
{
    check_lwe_one_hot_keyswitch_key_generation_inputs(
        input_lwe_sk,
        output_lwe_sk,
        lwe_one_hot_keyswitch_key.input_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.output_key_lwe_dimension(),
        lwe_one_hot_keyswitch_key.decomposition_base_log(),
        lwe_one_hot_keyswitch_key.decomposition_level_count(),
        lwe_one_hot_keyswitch_key.ciphertext_modulus(),
    );

    let decomp_base_log = lwe_one_hot_keyswitch_key.decomposition_base_log();
    let decomp_level_count = lwe_one_hot_keyswitch_key.decomposition_level_count();
    let polynomial_size = lwe_one_hot_keyswitch_key.polynomial_size();
    let ciphertext_modulus = lwe_one_hot_keyswitch_key.ciphertext_modulus();

    let output_glwe_sk = GlweSecretKey::from_container(output_lwe_sk.as_ref(), polynomial_size);

    let gen_iter = generator
        .par_try_fork_from_config(
            lwe_one_hot_keyswitch_key.encryption_fork_config(Uniform, noise_distribution),
        )
        .unwrap();

    lwe_one_hot_keyswitch_key
        .as_mut_seeded_glwe_ciphertext_list()
        .par_iter_mut()
        .enumerate()
        .zip(gen_iter)
        .for_each_init(
            || {
                SeededGlweEncryptionBuffers::new(
                    output_glwe_sk.glwe_dimension(),
                    polynomial_size,
                    ciphertext_modulus,
                )
            },
            |buffers, ((glwe_index, mut glwe), mut generator)| {
                fill_lwe_one_hot_keyswitch_key_plaintexts(
                    input_lwe_sk,
                    decomp_base_log,
                    decomp_level_count,
                    ciphertext_modulus,
                    glwe_index,
                    &mut buffers.plaintexts,
                );

                fill_glwe_mask_and_body_for_encryption(
                    &output_glwe_sk,
                    &mut buffers.mask,
                    &mut glwe.get_mut_body(),
                    &buffers.plaintexts,
                    noise_distribution,
                    &mut generator,
                );
            },
        );
}

/// Parallel variant of [`allocate_and_generate_new_seeded_lwe_one_hot_keyswitch_key`], it is
/// recommended to use this function for better key generation times as LWE one-hot keyswitch keys
/// can be quite large.
#[allow(clippy::too_many_arguments)]
pub fn par_allocate_and_generate_new_seeded_lwe_one_hot_keyswitch_key<
    InputScalar,
    OutputScalar,
    NoiseDistribution,
    InputKeyCont,
    OutputKeyCont,
    NoiseSeeder,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    polynomial_size: PolynomialSize,
    noise_distribution: NoiseDistribution,
    ciphertext_modulus: CiphertextModulus<OutputScalar>,
    noise_seeder: &mut NoiseSeeder,
) -> SeededLweOneHotKeyswitchKeyOwned<OutputScalar>
where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: Encryptable<Uniform, NoiseDistribution> + CastFrom<usize> + Sync + Send,
    NoiseDistribution: Distribution + Sync,
    InputKeyCont: Container<Element = InputScalar> + Sync,
    OutputKeyCont: Container<Element = OutputScalar>,
    // Maybe Sized allows to pass Box<dyn Seeder>.
    NoiseSeeder: Seeder + ?Sized,
{
    let mut new_lwe_one_hot_keyswitch_key = SeededLweOneHotKeyswitchKeyOwned::new(
        OutputScalar::ZERO,
        decomp_base_log,
        decomp_level_count,
        input_lwe_sk.lwe_dimension(),
        output_lwe_sk.lwe_dimension(),
        polynomial_size,
        noise_seeder.seed().into(),
        ciphertext_modulus,
    );

    par_generate_seeded_lwe_one_hot_keyswitch_key(
        input_lwe_sk,
        output_lwe_sk,
        &mut new_lwe_one_hot_keyswitch_key,
        noise_distribution,
        noise_seeder,
    );

    new_lwe_one_hot_keyswitch_key
}

/// The plaintexts of a GLWE ciphertext of a [`SeededLweOneHotKeyswitchKey`], and the mask its
/// encryption generates, which the seeded ciphertext does not keep.
struct SeededGlweEncryptionBuffers<Scalar: UnsignedInteger> {
    plaintexts: PlaintextListOwned<Scalar>,
    mask: GlweMask<Vec<Scalar>>,
}

impl<Scalar: UnsignedInteger> SeededGlweEncryptionBuffers<Scalar> {
    fn new(
        glwe_dimension: GlweDimension,
        polynomial_size: PolynomialSize,
        ciphertext_modulus: CiphertextModulus<Scalar>,
    ) -> Self {
        Self {
            plaintexts: PlaintextListOwned::new(Scalar::ZERO, PlaintextCount(polynomial_size.0)),
            mask: GlweMask::from_container(
                vec![Scalar::ZERO; glwe_ciphertext_mask_size(glwe_dimension, polynomial_size)],
                polynomial_size,
                ciphertext_modulus,
            ),
        }
    }
}

fn check_lwe_one_hot_keyswitch_key_generation_inputs<
    InputScalar,
    OutputScalar,
    InputKeyCont,
    OutputKeyCont,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    output_lwe_sk: &LweSecretKey<OutputKeyCont>,
    key_input_lwe_dimension: LweDimension,
    key_output_lwe_dimension: LweDimension,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    ciphertext_modulus: CiphertextModulus<OutputScalar>,
) where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger,
    InputKeyCont: Container<Element = InputScalar>,
    OutputKeyCont: Container<Element = OutputScalar>,
{
    assert!(
        key_input_lwe_dimension == input_lwe_sk.lwe_dimension(),
        "The destination LweOneHotKeyswitchKey input LweDimension is not equal \
        to the input LweSecretKey LweDimension. Destination: {:?}, input: {:?}",
        key_input_lwe_dimension,
        input_lwe_sk.lwe_dimension()
    );
    assert!(
        key_output_lwe_dimension == output_lwe_sk.lwe_dimension(),
        "The destination LweOneHotKeyswitchKey output LweDimension is not equal \
        to the output LweSecretKey LweDimension. Destination: {:?}, output: {:?}",
        key_output_lwe_dimension,
        output_lwe_sk.lwe_dimension()
    );
    let decomposed_bit_count = decomp_base_log.0 * decomp_level_count.0;
    assert!(
        decomposed_bit_count < InputScalar::BITS,
        "This operation only supports a DecompositionBaseLog and DecompositionLevelCount product \
        smaller than the InputScalar bit count. Product: {decomposed_bit_count}, \
        InputScalar bit count: {}.",
        InputScalar::BITS
    );
    assert!(
        ciphertext_modulus.is_compatible_with_native_modulus(),
        "This operation currently only supports power of 2 moduli"
    );
    let modulus_bits = ciphertext_modulus.into_modulus_log().0;
    assert!(
        decomposed_bit_count <= modulus_bits,
        "This operation only supports a DecompositionBaseLog and DecompositionLevelCount product \
        no greater than the bit count of the LweOneHotKeyswitchKey CiphertextModulus. \
        Product: {decomposed_bit_count}, CiphertextModulus bit count: {modulus_bits}."
    );
}

/// Fill `plaintexts` with the multiples that the GLWE ciphertext `glwe_index` of an
/// [`LweOneHotKeyswitchKey`] encrypts, see its layout.
fn fill_lwe_one_hot_keyswitch_key_plaintexts<
    InputScalar,
    OutputScalar,
    InputKeyCont,
    PlaintextCont,
>(
    input_lwe_sk: &LweSecretKey<InputKeyCont>,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    ciphertext_modulus: CiphertextModulus<OutputScalar>,
    glwe_index: usize,
    plaintexts: &mut PlaintextList<PlaintextCont>,
) where
    InputScalar: UnsignedInteger + CastInto<OutputScalar>,
    OutputScalar: UnsignedInteger + CastFrom<usize>,
    InputKeyCont: Container<Element = InputScalar>,
    PlaintextCont: ContainerMut<Element = OutputScalar>,
{
    let polynomial_size = plaintexts.plaintext_count().0;
    let multiple_count = lwe_one_hot_keyswitch_key_multiple_count(decomp_base_log);

    // The multiples of an input key element at a level fill multiple_count consecutive
    // coefficients of the plaintexts, in the order of the input key elements then of the levels
    let multiples_of_key_count = input_lwe_sk.lwe_dimension().0 * decomp_level_count.0;

    for (coefficient, plaintext) in plaintexts.iter_mut().enumerate() {
        let position = glwe_index * polynomial_size + coefficient;
        let multiples_of_key = position / multiple_count;

        *plaintext.0 = if multiples_of_key < multiples_of_key_count {
            let input_key_element: OutputScalar =
                input_lwe_sk.as_ref()[multiples_of_key / decomp_level_count.0].cast_into();
            let level = DecompositionLevel(multiples_of_key % decomp_level_count.0 + 1);
            let multiple = OutputScalar::cast_from(position % multiple_count + 1);

            // Here we take the decomposition term from the native torus, bring it to the torus we
            // are working with by dividing by the scaling factor and the encryption will take care
            // of mapping that back to the native torus
            DecompositionTerm::new(
                level,
                decomp_base_log,
                multiple.wrapping_mul(input_key_element),
            )
            .to_recomposition_summand()
            .wrapping_div(ciphertext_modulus.get_power_of_two_scaling_to_native_torus())
        } else {
            OutputScalar::ZERO
        };
    }
}
