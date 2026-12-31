//! Module containing the definition of the [`SeededLweOneHotKeyswitchKey`].

use tfhe_versionable::Versionize;

use crate::conformance::ParameterSetConformant;
use crate::core_crypto::algorithms::*;
use crate::core_crypto::backward_compatibility::entities::seeded_lwe_one_hot_keyswitch_key::SeededLweOneHotKeyswitchKeyVersions;
use crate::core_crypto::commons::generators::{
    EncryptionRandomGeneratorForkConfig, MaskRandomGeneratorForkConfig,
};
use crate::core_crypto::commons::math::random::{
    CompressionSeed, DefaultRandomGenerator, Distribution, RandomGenerable,
};
use crate::core_crypto::commons::parameters::*;
use crate::core_crypto::commons::traits::*;
use crate::core_crypto::entities::*;

/// A [`seeded LWE one-hot keyswitch key`](`SeededLweOneHotKeyswitchKey`): an
/// [`LweOneHotKeyswitchKey`] whose GLWE ciphertexts store only their body, their masks being
/// generated again from a [`CompressionSeed`] when the key is decompressed.
///
/// The layout of the multiples in the ciphertexts is the one of [`LweOneHotKeyswitchKey`].
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Versionize)]
#[versionize(SeededLweOneHotKeyswitchKeyVersions)]
pub struct SeededLweOneHotKeyswitchKey<C: Container>
where
    C::Element: UnsignedInteger,
{
    data: C,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    input_key_lwe_dimension: LweDimension,
    output_key_lwe_dimension: LweDimension,
    polynomial_size: PolynomialSize,
    compression_seed: CompressionSeed,
    ciphertext_modulus: CiphertextModulus<C::Element>,
}

impl<T: UnsignedInteger, C: Container<Element = T>> AsRef<[T]> for SeededLweOneHotKeyswitchKey<C> {
    fn as_ref(&self) -> &[T] {
        self.data.as_ref()
    }
}

impl<T: UnsignedInteger, C: ContainerMut<Element = T>> AsMut<[T]>
    for SeededLweOneHotKeyswitchKey<C>
{
    fn as_mut(&mut self) -> &mut [T] {
        self.data.as_mut()
    }
}

/// Return the number of elements of a [`SeededLweOneHotKeyswitchKey`]: the bodies of its GLWE
/// ciphertexts.
pub fn seeded_lwe_one_hot_keyswitch_key_size(
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    input_key_lwe_dimension: LweDimension,
    polynomial_size: PolynomialSize,
) -> usize {
    lwe_one_hot_keyswitch_key_glwe_ciphertext_count(
        decomp_base_log,
        decomp_level_count,
        input_key_lwe_dimension,
        polynomial_size,
    )
    .0 * polynomial_size.0
}

impl<Scalar: UnsignedInteger, C: Container<Element = Scalar>> SeededLweOneHotKeyswitchKey<C> {
    /// Create a [`SeededLweOneHotKeyswitchKey`] from an existing container.
    ///
    /// # Note
    ///
    /// This function only wraps a container in the appropriate type. If you want to generate a
    /// [`SeededLweOneHotKeyswitchKey`] you need to call
    /// [`crate::core_crypto::algorithms::generate_seeded_lwe_one_hot_keyswitch_key`] using this key
    /// as output.
    ///
    /// This docstring exhibits [`SeededLweOneHotKeyswitchKey`] primitives usage.
    ///
    /// ```rust
    /// use tfhe::core_crypto::prelude::*;
    ///
    /// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
    /// // computations
    /// // Define parameters for SeededLweOneHotKeyswitchKey creation
    /// let input_lwe_dimension = LweDimension(2048);
    /// let output_lwe_dimension = LweDimension(768);
    /// let polynomial_size = PolynomialSize(32);
    /// let decomp_base_log = DecompositionBaseLog(6);
    /// let decomp_level_count = DecompositionLevelCount(3);
    /// let ciphertext_modulus = CiphertextModulus::new_native();
    ///
    /// // Get a seeder
    /// let mut seeder = new_seeder();
    /// let seeder = seeder.as_mut();
    ///
    /// // Create a new SeededLweOneHotKeyswitchKey
    /// let ksk = SeededLweOneHotKeyswitchKey::new(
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
    /// assert_eq!(ksk.decomposition_base_log(), decomp_base_log);
    /// assert_eq!(ksk.decomposition_level_count(), decomp_level_count);
    /// assert_eq!(ksk.input_key_lwe_dimension(), input_lwe_dimension);
    /// assert_eq!(ksk.output_key_lwe_dimension(), output_lwe_dimension);
    /// assert_eq!(ksk.polynomial_size(), polynomial_size);
    /// assert_eq!(ksk.glwe_size(), GlweSize(768 / 32 + 1));
    /// // 32 multiples for each input key element and level, and a ciphertext holds 32 multiples
    /// assert_eq!(ksk.glwe_ciphertext_count(), GlweCiphertextCount(2048 * 3));
    /// assert_eq!(ksk.ciphertext_modulus(), ciphertext_modulus);
    ///
    /// let compression_seed = ksk.compression_seed();
    ///
    /// // Demonstrate how to recover the allocated container
    /// let underlying_container: Vec<u64> = ksk.into_container();
    ///
    /// // Recreate a keyswitch key using from_container
    /// let ksk = SeededLweOneHotKeyswitchKey::from_container(
    ///     underlying_container,
    ///     decomp_base_log,
    ///     decomp_level_count,
    ///     input_lwe_dimension,
    ///     output_lwe_dimension,
    ///     polynomial_size,
    ///     compression_seed,
    ///     ciphertext_modulus,
    /// );
    ///
    /// assert_eq!(ksk.decomposition_base_log(), decomp_base_log);
    /// assert_eq!(ksk.decomposition_level_count(), decomp_level_count);
    /// assert_eq!(ksk.input_key_lwe_dimension(), input_lwe_dimension);
    /// assert_eq!(ksk.output_key_lwe_dimension(), output_lwe_dimension);
    /// assert_eq!(ksk.polynomial_size(), polynomial_size);
    /// assert_eq!(ksk.ciphertext_modulus(), ciphertext_modulus);
    ///
    /// let ksk = ksk.decompress_into_lwe_one_hot_keyswitch_key();
    ///
    /// assert_eq!(ksk.decomposition_base_log(), decomp_base_log);
    /// assert_eq!(ksk.decomposition_level_count(), decomp_level_count);
    /// assert_eq!(ksk.input_key_lwe_dimension(), input_lwe_dimension);
    /// assert_eq!(ksk.output_key_lwe_dimension(), output_lwe_dimension);
    /// assert_eq!(ksk.polynomial_size(), polynomial_size);
    /// assert_eq!(ksk.ciphertext_modulus(), ciphertext_modulus);
    /// ```
    #[allow(clippy::too_many_arguments)]
    pub fn from_container(
        container: C,
        decomp_base_log: DecompositionBaseLog,
        decomp_level_count: DecompositionLevelCount,
        input_key_lwe_dimension: LweDimension,
        output_key_lwe_dimension: LweDimension,
        polynomial_size: PolynomialSize,
        compression_seed: CompressionSeed,
        ciphertext_modulus: CiphertextModulus<C::Element>,
    ) -> Self {
        assert!(
            ciphertext_modulus.is_compatible_with_native_modulus(),
            "Seeded entities are not yet compatible with non power of 2 moduli."
        );
        assert!(
            decomp_base_log.0 > 0,
            "Got a DecompositionBaseLog of 0 to create a SeededLweOneHotKeyswitchKey"
        );
        assert!(
            polynomial_size.0 > 0 && output_key_lwe_dimension.0.is_multiple_of(polynomial_size.0),
            "The output LweDimension of a SeededLweOneHotKeyswitchKey needs to be a multiple of \
            its PolynomialSize. Got output_key_lwe_dimension: {output_key_lwe_dimension:?}, \
            polynomial_size: {polynomial_size:?}."
        );
        let expected_container_len = seeded_lwe_one_hot_keyswitch_key_size(
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            polynomial_size,
        );
        assert!(
            container.container_len() > 0,
            "Got an empty container to create a SeededLweOneHotKeyswitchKey"
        );
        assert!(
            container.container_len() == expected_container_len,
            "The provided container length is not valid. \
            Expected length: {expected_container_len}, got: {}, for \
            decomp_base_log: {decomp_base_log:?}, decomp_level_count: {decomp_level_count:?}, \
            input_key_lwe_dimension: {input_key_lwe_dimension:?}, \
            polynomial_size: {polynomial_size:?}.",
            container.container_len()
        );

        Self {
            data: container,
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            output_key_lwe_dimension,
            polynomial_size,
            compression_seed,
            ciphertext_modulus,
        }
    }

    /// Return the [`DecompositionBaseLog`] of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn decomposition_base_log(&self) -> DecompositionBaseLog {
        self.decomp_base_log
    }

    /// Return the [`DecompositionLevelCount`] of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn decomposition_level_count(&self) -> DecompositionLevelCount {
        self.decomp_level_count
    }

    /// Return the input [`LweDimension`] of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn input_key_lwe_dimension(&self) -> LweDimension {
        self.input_key_lwe_dimension
    }

    /// Return the output [`LweDimension`] of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn output_key_lwe_dimension(&self) -> LweDimension {
        self.output_key_lwe_dimension
    }

    /// Return the [`PolynomialSize`] of the GLWE ciphertexts of the
    /// [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn polynomial_size(&self) -> PolynomialSize {
        self.polynomial_size
    }

    /// Return the [`GlweSize`] of the GLWE ciphertexts of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn glwe_size(&self) -> GlweSize {
        lwe_one_hot_keyswitch_key_glwe_size(self.output_key_lwe_dimension, self.polynomial_size)
    }

    /// Return the number of GLWE ciphertexts of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn glwe_ciphertext_count(&self) -> GlweCiphertextCount {
        lwe_one_hot_keyswitch_key_glwe_ciphertext_count(
            self.decomp_base_log,
            self.decomp_level_count,
            self.input_key_lwe_dimension,
            self.polynomial_size,
        )
    }

    /// Return the [`CompressionSeed`] of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn compression_seed(&self) -> CompressionSeed {
        self.compression_seed.clone()
    }

    /// Return the [`CiphertextModulus`] of the [`SeededLweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn ciphertext_modulus(&self) -> CiphertextModulus<C::Element> {
        self.ciphertext_modulus
    }

    /// Return the configuration forking an encryption generator in one child for each GLWE
    /// ciphertext of the [`SeededLweOneHotKeyswitchKey`], the one of the [`LweOneHotKeyswitchKey`]
    /// it decompresses to.
    pub fn encryption_fork_config<MaskDistribution, NoiseDistribution>(
        &self,
        mask_distribution: MaskDistribution,
        noise_distribution: NoiseDistribution,
    ) -> EncryptionRandomGeneratorForkConfig
    where
        MaskDistribution: Distribution,
        NoiseDistribution: Distribution,
        Scalar: RandomGenerable<MaskDistribution, CustomModulus = Scalar>
            + RandomGenerable<NoiseDistribution, CustomModulus = Scalar>,
    {
        lwe_one_hot_keyswitch_key_encryption_fork_config(
            self.glwe_ciphertext_count(),
            self.glwe_size(),
            self.polynomial_size,
            mask_distribution,
            noise_distribution,
            self.ciphertext_modulus,
        )
    }

    /// Return the configuration forking a mask generator in one child for each GLWE ciphertext of
    /// the [`SeededLweOneHotKeyswitchKey`], generating the masks the encryption generators of
    /// [`Self::encryption_fork_config`] generated.
    pub fn decompression_fork_config<MaskDistribution>(
        &self,
        mask_distribution: MaskDistribution,
    ) -> MaskRandomGeneratorForkConfig
    where
        MaskDistribution: Distribution,
        Scalar: RandomGenerable<MaskDistribution, CustomModulus = Scalar>,
    {
        MaskRandomGeneratorForkConfig::new(
            self.glwe_ciphertext_count().0,
            glwe_ciphertext_encryption_mask_sample_count(
                self.glwe_size().to_glwe_dimension(),
                self.polynomial_size,
            ),
            mask_distribution,
            self.ciphertext_modulus
                .get_custom_modulus_as_optional_scalar(),
        )
    }

    /// Return a view of the [`SeededLweOneHotKeyswitchKey`]. This is useful if an algorithm takes
    /// a view by value.
    pub fn as_view(&self) -> SeededLweOneHotKeyswitchKey<&'_ [Scalar]> {
        SeededLweOneHotKeyswitchKey::from_container(
            self.as_ref(),
            self.decomp_base_log,
            self.decomp_level_count,
            self.input_key_lwe_dimension,
            self.output_key_lwe_dimension,
            self.polynomial_size,
            self.compression_seed(),
            self.ciphertext_modulus,
        )
    }

    /// Return a view of the seeded GLWE ciphertexts of the [`SeededLweOneHotKeyswitchKey`].
    pub fn as_seeded_glwe_ciphertext_list(&self) -> SeededGlweCiphertextListView<'_, Scalar> {
        SeededGlweCiphertextListView::from_container(
            self.as_ref(),
            self.glwe_size(),
            self.polynomial_size,
            self.compression_seed(),
            self.ciphertext_modulus,
        )
    }

    /// Consume the entity and return its underlying container.
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn into_container(self) -> C {
        self.data
    }

    /// Consume the [`SeededLweOneHotKeyswitchKey`] and decompress it into a standard
    /// [`LweOneHotKeyswitchKey`].
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    pub fn decompress_into_lwe_one_hot_keyswitch_key(self) -> LweOneHotKeyswitchKeyOwned<Scalar>
    where
        Scalar: UnsignedTorus,
    {
        let mut decompressed_ksk = self.new_decompressed_key();
        decompress_seeded_lwe_one_hot_keyswitch_key::<_, _, _, DefaultRandomGenerator>(
            &mut decompressed_ksk,
            &self,
        );
        decompressed_ksk
    }

    /// Parallel variant of
    /// [`decompress_into_lwe_one_hot_keyswitch_key`](`Self::decompress_into_lwe_one_hot_keyswitch_key`).
    pub fn par_decompress_into_lwe_one_hot_keyswitch_key(self) -> LweOneHotKeyswitchKeyOwned<Scalar>
    where
        Scalar: UnsignedTorus + Send + Sync,
    {
        let mut decompressed_ksk = self.new_decompressed_key();
        par_decompress_seeded_lwe_one_hot_keyswitch_key::<_, _, _, DefaultRandomGenerator>(
            &mut decompressed_ksk,
            &self,
        );
        decompressed_ksk
    }

    fn new_decompressed_key(&self) -> LweOneHotKeyswitchKeyOwned<Scalar> {
        LweOneHotKeyswitchKeyOwned::new(
            Scalar::ZERO,
            self.decomp_base_log,
            self.decomp_level_count,
            self.input_key_lwe_dimension,
            self.output_key_lwe_dimension,
            self.polynomial_size,
            self.ciphertext_modulus,
        )
    }
}

impl<Scalar: UnsignedInteger, C: ContainerMut<Element = Scalar>> SeededLweOneHotKeyswitchKey<C> {
    /// Mutable variant of [`SeededLweOneHotKeyswitchKey::as_view`].
    pub fn as_mut_view(&mut self) -> SeededLweOneHotKeyswitchKey<&'_ mut [Scalar]> {
        let decomp_base_log = self.decomp_base_log;
        let decomp_level_count = self.decomp_level_count;
        let input_key_lwe_dimension = self.input_key_lwe_dimension;
        let output_key_lwe_dimension = self.output_key_lwe_dimension;
        let polynomial_size = self.polynomial_size;
        let compression_seed = self.compression_seed();
        let ciphertext_modulus = self.ciphertext_modulus;
        SeededLweOneHotKeyswitchKey::from_container(
            self.as_mut(),
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            output_key_lwe_dimension,
            polynomial_size,
            compression_seed,
            ciphertext_modulus,
        )
    }

    /// Mutable variant of [`SeededLweOneHotKeyswitchKey::as_seeded_glwe_ciphertext_list`].
    pub fn as_mut_seeded_glwe_ciphertext_list(
        &mut self,
    ) -> SeededGlweCiphertextListMutView<'_, Scalar> {
        let glwe_size = self.glwe_size();
        let polynomial_size = self.polynomial_size;
        let compression_seed = self.compression_seed();
        let ciphertext_modulus = self.ciphertext_modulus;
        SeededGlweCiphertextListMutView::from_container(
            self.as_mut(),
            glwe_size,
            polynomial_size,
            compression_seed,
            ciphertext_modulus,
        )
    }
}

/// A [`SeededLweOneHotKeyswitchKey`] owning the memory for its own storage.
pub type SeededLweOneHotKeyswitchKeyOwned<Scalar> = SeededLweOneHotKeyswitchKey<Vec<Scalar>>;
/// A [`SeededLweOneHotKeyswitchKey`] immutably borrowing memory for its own storage.
pub type SeededLweOneHotKeyswitchKeyView<'data, Scalar> =
    SeededLweOneHotKeyswitchKey<&'data [Scalar]>;
/// A [`SeededLweOneHotKeyswitchKey`] mutably borrowing memory for its own storage.
pub type SeededLweOneHotKeyswitchKeyMutView<'data, Scalar> =
    SeededLweOneHotKeyswitchKey<&'data mut [Scalar]>;

impl<Scalar: UnsignedInteger> SeededLweOneHotKeyswitchKeyOwned<Scalar> {
    /// Allocate memory and create a new owned [`SeededLweOneHotKeyswitchKey`].
    ///
    /// # Note
    ///
    /// This function allocates a vector of the appropriate size and wraps it in the appropriate
    /// type. If you want to generate a [`SeededLweOneHotKeyswitchKey`] you need to call
    /// [`crate::core_crypto::algorithms::generate_seeded_lwe_one_hot_keyswitch_key`] using this key
    /// as output.
    ///
    /// See [`SeededLweOneHotKeyswitchKey::from_container`] for usage.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        fill_with: Scalar,
        decomp_base_log: DecompositionBaseLog,
        decomp_level_count: DecompositionLevelCount,
        input_key_lwe_dimension: LweDimension,
        output_key_lwe_dimension: LweDimension,
        polynomial_size: PolynomialSize,
        compression_seed: CompressionSeed,
        ciphertext_modulus: CiphertextModulus<Scalar>,
    ) -> Self {
        assert!(
            decomp_base_log.0 > 0,
            "Got a DecompositionBaseLog of 0 to create a SeededLweOneHotKeyswitchKey"
        );
        assert!(
            polynomial_size.0 > 0,
            "Got a PolynomialSize of 0 to create a SeededLweOneHotKeyswitchKey"
        );
        Self::from_container(
            vec![
                fill_with;
                seeded_lwe_one_hot_keyswitch_key_size(
                    decomp_base_log,
                    decomp_level_count,
                    input_key_lwe_dimension,
                    polynomial_size,
                )
            ],
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            output_key_lwe_dimension,
            polynomial_size,
            compression_seed,
            ciphertext_modulus,
        )
    }
}

impl<Scalar: UnsignedInteger, C: Container<Element = Scalar>> ParameterSetConformant
    for SeededLweOneHotKeyswitchKey<C>
{
    type ParameterSet = LweOneHotKeyswitchKeyConformanceParams<Scalar>;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self {
            data,
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            output_key_lwe_dimension,
            polynomial_size,
            compression_seed: _,
            ciphertext_modulus,
        } = self;

        let LweOneHotKeyswitchKeyConformanceParams {
            decomp_base_log: expected_decomp_base_log,
            decomp_level_count: expected_decomp_level_count,
            input_lwe_dimension: expected_input_lwe_dimension,
            output_lwe_dimension: expected_output_lwe_dimension,
            polynomial_size: expected_polynomial_size,
            ciphertext_modulus: expected_ciphertext_modulus,
        } = parameter_set;

        // Parameters that no key can have: the packing degree divides the output LWE dimension, and
        // the decomposition fits in the scalar
        let decomposed_bits = expected_decomp_base_log.0 * expected_decomp_level_count.0;
        if expected_polynomial_size.0 == 0
            || !expected_output_lwe_dimension
                .0
                .is_multiple_of(expected_polynomial_size.0)
            || decomposed_bits == 0
            || decomposed_bits > Scalar::BITS
        {
            return false;
        }

        let expected_container_len = seeded_lwe_one_hot_keyswitch_key_size(
            *expected_decomp_base_log,
            *expected_decomp_level_count,
            *expected_input_lwe_dimension,
            *expected_polynomial_size,
        );

        data.container_len() == expected_container_len
            && decomp_base_log == expected_decomp_base_log
            && decomp_level_count == expected_decomp_level_count
            && input_key_lwe_dimension == expected_input_lwe_dimension
            && output_key_lwe_dimension == expected_output_lwe_dimension
            && polynomial_size == expected_polynomial_size
            && ciphertext_modulus == expected_ciphertext_modulus
    }
}
