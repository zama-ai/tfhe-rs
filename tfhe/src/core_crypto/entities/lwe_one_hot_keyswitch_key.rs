//! Module containing the definition of the [`LweOneHotKeyswitchKey`].

use tfhe_versionable::Versionize;

use crate::conformance::ParameterSetConformant;
use crate::core_crypto::backward_compatibility::entities::lwe_one_hot_keyswitch_key::LweOneHotKeyswitchKeyVersions;
use crate::core_crypto::commons::generators::EncryptionRandomGeneratorForkConfig;
use crate::core_crypto::commons::math::decomposition::DecompositionLevel;
use crate::core_crypto::commons::math::random::{Distribution, RandomGenerable};
use crate::core_crypto::commons::parameters::*;
use crate::core_crypto::commons::traits::*;
use crate::core_crypto::entities::glwe_ciphertext::{
    glwe_ciphertext_encryption_mask_sample_count, glwe_ciphertext_encryption_noise_sample_count,
    glwe_ciphertext_size,
};
use crate::core_crypto::entities::glwe_ciphertext_list::{
    GlweCiphertextListMutView, GlweCiphertextListView,
};

/// A keyswitching key allowing to keyswitch [`an LWE ciphertext`](super::LweCiphertext) encrypted
/// under an input [`LWE secret key`](super::LweSecretKey) to an LWE ciphertext encrypted under an
/// output LWE secret key, without multiplying the noise of the key by the digits of the
/// decomposition.
///
/// # Formal Definition
///
/// ## One-hot keyswitch key
///
/// The keyswitch of an [`LweKeyswitchKey`](super::LweKeyswitchKey) subtracts, for each element
/// $a\_i$ of the input mask and each level $j$ of its decomposition in base $B$, the digit
/// $d\_{i,j} \in [-\frac{B}{2}, \frac{B}{2}]$ times an encryption of $s\_i \frac{q}{B^j}$, with
/// $s\_i$ the element of the input secret key: the noise of that encryption comes out multiplied by
/// $d\_{i,j}$. An [`LweOneHotKeyswitchKey`] holds encryptions of all the multiples
/// $w s\_i \frac{q}{B^j}$ for $1 \leq w \leq \frac{B}{2}$, so that the keyswitch subtracts the
/// encryption of $|d\_{i,j}| s\_i \frac{q}{B^j}$, or adds it for a negative digit: each non-zero
/// digit adds the noise of one encryption, which allows a larger base and fewer levels than the
/// classic key.
///
/// The multiples are the coefficients of the plaintexts of
/// [`GLWE ciphertexts`](super::GlweCiphertext) encrypted under the output LWE secret key read as a
/// [`GLWE secret key`](super::GlweSecretKey) of [`PolynomialSize`] $N$: the
/// [`sample extraction`](crate::core_crypto::algorithms::extract_lwe_sample_from_glwe_ciphertext)
/// of coefficient $h$ of such a ciphertext is an encryption of that coefficient under the output
/// LWE secret key. With $l$ levels, the multiple $w$ of input key element $i$ and level $j$ is
/// coefficient $p \bmod N$ of the GLWE ciphertext $\lfloor p / N \rfloor$, with
/// $p = (i l + j - 1) \frac{B}{2} + w - 1$; the coefficients past the last multiple encrypt zero.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, Versionize)]
#[versionize(LweOneHotKeyswitchKeyVersions)]
pub struct LweOneHotKeyswitchKey<C: Container>
where
    C::Element: UnsignedInteger,
{
    data: C,
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    input_key_lwe_dimension: LweDimension,
    output_key_lwe_dimension: LweDimension,
    polynomial_size: PolynomialSize,
    ciphertext_modulus: CiphertextModulus<C::Element>,
}

impl<T: UnsignedInteger, C: Container<Element = T>> AsRef<[T]> for LweOneHotKeyswitchKey<C> {
    fn as_ref(&self) -> &[T] {
        self.data.as_ref()
    }
}

impl<T: UnsignedInteger, C: ContainerMut<Element = T>> AsMut<[T]> for LweOneHotKeyswitchKey<C> {
    fn as_mut(&mut self) -> &mut [T] {
        self.data.as_mut()
    }
}

/// Return the number of multiples an [`LweOneHotKeyswitchKey`] holds for each input key element
/// and each level, one for each absolute value of a non-zero digit of the decomposition.
pub fn lwe_one_hot_keyswitch_key_multiple_count(decomp_base_log: DecompositionBaseLog) -> usize {
    1 << (decomp_base_log.0 - 1)
}

/// Return the number of GLWE ciphertexts of an [`LweOneHotKeyswitchKey`].
pub fn lwe_one_hot_keyswitch_key_glwe_ciphertext_count(
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    input_key_lwe_dimension: LweDimension,
    polynomial_size: PolynomialSize,
) -> GlweCiphertextCount {
    let multiple_count = input_key_lwe_dimension.0
        * decomp_level_count.0
        * lwe_one_hot_keyswitch_key_multiple_count(decomp_base_log);
    GlweCiphertextCount(multiple_count.div_ceil(polynomial_size.0))
}

/// Return the [`GlweSize`] of the ciphertexts of an [`LweOneHotKeyswitchKey`].
pub fn lwe_one_hot_keyswitch_key_glwe_size(
    output_key_lwe_dimension: LweDimension,
    polynomial_size: PolynomialSize,
) -> GlweSize {
    GlweSize(output_key_lwe_dimension.0 / polynomial_size.0 + 1)
}

/// Return the number of elements of an [`LweOneHotKeyswitchKey`].
pub fn lwe_one_hot_keyswitch_key_size(
    decomp_base_log: DecompositionBaseLog,
    decomp_level_count: DecompositionLevelCount,
    input_key_lwe_dimension: LweDimension,
    output_key_lwe_dimension: LweDimension,
    polynomial_size: PolynomialSize,
) -> usize {
    lwe_one_hot_keyswitch_key_glwe_ciphertext_count(
        decomp_base_log,
        decomp_level_count,
        input_key_lwe_dimension,
        polynomial_size,
    )
    .0 * glwe_ciphertext_size(
        lwe_one_hot_keyswitch_key_glwe_size(output_key_lwe_dimension, polynomial_size),
        polynomial_size,
    )
}

/// Return the configuration forking an encryption generator in one child for each GLWE ciphertext
/// of an [`LweOneHotKeyswitchKey`] or of a
/// [`SeededLweOneHotKeyswitchKey`](super::SeededLweOneHotKeyswitchKey).
pub fn lwe_one_hot_keyswitch_key_encryption_fork_config<
    Scalar,
    MaskDistribution,
    NoiseDistribution,
>(
    glwe_ciphertext_count: GlweCiphertextCount,
    glwe_size: GlweSize,
    polynomial_size: PolynomialSize,
    mask_distribution: MaskDistribution,
    noise_distribution: NoiseDistribution,
    ciphertext_modulus: CiphertextModulus<Scalar>,
) -> EncryptionRandomGeneratorForkConfig
where
    Scalar: UnsignedInteger
        + RandomGenerable<MaskDistribution, CustomModulus = Scalar>
        + RandomGenerable<NoiseDistribution, CustomModulus = Scalar>,
    MaskDistribution: Distribution,
    NoiseDistribution: Distribution,
{
    EncryptionRandomGeneratorForkConfig::new(
        glwe_ciphertext_count.0,
        glwe_ciphertext_encryption_mask_sample_count(
            glwe_size.to_glwe_dimension(),
            polynomial_size,
        ),
        mask_distribution,
        glwe_ciphertext_encryption_noise_sample_count(polynomial_size),
        noise_distribution,
        ciphertext_modulus.get_custom_modulus_as_optional_scalar(),
    )
}

impl<Scalar: UnsignedInteger, C: Container<Element = Scalar>> LweOneHotKeyswitchKey<C> {
    /// Create an [`LweOneHotKeyswitchKey`] from an existing container.
    ///
    /// # Note
    ///
    /// This function only wraps a container in the appropriate type. If you want to generate an
    /// [`LweOneHotKeyswitchKey`] you need to call
    /// [`crate::core_crypto::algorithms::generate_lwe_one_hot_keyswitch_key`] using this key as
    /// output.
    ///
    /// This docstring exhibits [`LweOneHotKeyswitchKey`] primitives usage.
    ///
    /// ```rust
    /// use tfhe::core_crypto::prelude::*;
    ///
    /// // DISCLAIMER: these toy example parameters are not guaranteed to be secure or yield correct
    /// // computations
    /// // Define parameters for LweOneHotKeyswitchKey creation
    /// let input_lwe_dimension = LweDimension(2048);
    /// let output_lwe_dimension = LweDimension(768);
    /// let polynomial_size = PolynomialSize(32);
    /// let decomp_base_log = DecompositionBaseLog(6);
    /// let decomp_level_count = DecompositionLevelCount(3);
    /// let ciphertext_modulus = CiphertextModulus::new_native();
    ///
    /// // Create a new LweOneHotKeyswitchKey
    /// let ksk = LweOneHotKeyswitchKey::new(
    ///     0u64,
    ///     decomp_base_log,
    ///     decomp_level_count,
    ///     input_lwe_dimension,
    ///     output_lwe_dimension,
    ///     polynomial_size,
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
    /// // Demonstrate how to recover the allocated container
    /// let underlying_container: Vec<u64> = ksk.into_container();
    ///
    /// // Recreate a keyswitch key using from_container
    /// let ksk = LweOneHotKeyswitchKey::from_container(
    ///     underlying_container,
    ///     decomp_base_log,
    ///     decomp_level_count,
    ///     input_lwe_dimension,
    ///     output_lwe_dimension,
    ///     polynomial_size,
    ///     ciphertext_modulus,
    /// );
    ///
    /// assert_eq!(ksk.decomposition_base_log(), decomp_base_log);
    /// assert_eq!(ksk.decomposition_level_count(), decomp_level_count);
    /// assert_eq!(ksk.input_key_lwe_dimension(), input_lwe_dimension);
    /// assert_eq!(ksk.output_key_lwe_dimension(), output_lwe_dimension);
    /// assert_eq!(ksk.polynomial_size(), polynomial_size);
    /// assert_eq!(ksk.ciphertext_modulus(), ciphertext_modulus);
    /// ```
    pub fn from_container(
        container: C,
        decomp_base_log: DecompositionBaseLog,
        decomp_level_count: DecompositionLevelCount,
        input_key_lwe_dimension: LweDimension,
        output_key_lwe_dimension: LweDimension,
        polynomial_size: PolynomialSize,
        ciphertext_modulus: CiphertextModulus<C::Element>,
    ) -> Self {
        assert!(
            decomp_base_log.0 > 0,
            "Got a DecompositionBaseLog of 0 to create an LweOneHotKeyswitchKey"
        );
        assert!(
            polynomial_size.0 > 0 && output_key_lwe_dimension.0.is_multiple_of(polynomial_size.0),
            "The output LweDimension of an LweOneHotKeyswitchKey needs to be a multiple of its \
            PolynomialSize. Got output_key_lwe_dimension: {output_key_lwe_dimension:?}, \
            polynomial_size: {polynomial_size:?}."
        );
        let expected_container_len = lwe_one_hot_keyswitch_key_size(
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            output_key_lwe_dimension,
            polynomial_size,
        );
        assert!(
            container.container_len() > 0,
            "Got an empty container to create an LweOneHotKeyswitchKey"
        );
        assert!(
            container.container_len() == expected_container_len,
            "The provided container length is not valid. \
            Expected length: {expected_container_len}, got: {}, for \
            decomp_base_log: {decomp_base_log:?}, decomp_level_count: {decomp_level_count:?}, \
            input_key_lwe_dimension: {input_key_lwe_dimension:?}, \
            output_key_lwe_dimension: {output_key_lwe_dimension:?}, \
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
            ciphertext_modulus,
        }
    }

    /// Return the [`DecompositionBaseLog`] of the [`LweOneHotKeyswitchKey`].
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn decomposition_base_log(&self) -> DecompositionBaseLog {
        self.decomp_base_log
    }

    /// Return the [`DecompositionLevelCount`] of the [`LweOneHotKeyswitchKey`].
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn decomposition_level_count(&self) -> DecompositionLevelCount {
        self.decomp_level_count
    }

    /// Return the input [`LweDimension`] of the [`LweOneHotKeyswitchKey`].
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn input_key_lwe_dimension(&self) -> LweDimension {
        self.input_key_lwe_dimension
    }

    /// Return the output [`LweDimension`] of the [`LweOneHotKeyswitchKey`].
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn output_key_lwe_dimension(&self) -> LweDimension {
        self.output_key_lwe_dimension
    }

    /// Return the [`PolynomialSize`] of the GLWE ciphertexts of the [`LweOneHotKeyswitchKey`].
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn polynomial_size(&self) -> PolynomialSize {
        self.polynomial_size
    }

    /// Return the [`GlweSize`] of the GLWE ciphertexts of the [`LweOneHotKeyswitchKey`].
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn glwe_size(&self) -> GlweSize {
        lwe_one_hot_keyswitch_key_glwe_size(self.output_key_lwe_dimension, self.polynomial_size)
    }

    /// Return the number of GLWE ciphertexts of the [`LweOneHotKeyswitchKey`].
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn glwe_ciphertext_count(&self) -> GlweCiphertextCount {
        lwe_one_hot_keyswitch_key_glwe_ciphertext_count(
            self.decomp_base_log,
            self.decomp_level_count,
            self.input_key_lwe_dimension,
            self.polynomial_size,
        )
    }

    /// Return the number of multiples the [`LweOneHotKeyswitchKey`] holds for each input key
    /// element and each level.
    pub fn multiple_count(&self) -> usize {
        lwe_one_hot_keyswitch_key_multiple_count(self.decomp_base_log)
    }

    /// Return the index of the GLWE ciphertext holding the multiple `multiple` of input key element
    /// `input_key_element_index` at level `level`, and the coefficient of its plaintext that holds
    /// it.
    pub(crate) fn multiple_position(
        &self,
        input_key_element_index: usize,
        level: DecompositionLevel,
        multiple: usize,
    ) -> (usize, MonomialDegree) {
        debug_assert!(input_key_element_index < self.input_key_lwe_dimension.0);
        debug_assert!((1..=self.decomp_level_count.0).contains(&level.0));
        debug_assert!((1..=self.multiple_count()).contains(&multiple));

        let position = (input_key_element_index * self.decomp_level_count.0 + level.0 - 1)
            * self.multiple_count()
            + multiple
            - 1;
        (
            position / self.polynomial_size.0,
            MonomialDegree(position % self.polynomial_size.0),
        )
    }

    pub fn ciphertext_modulus(&self) -> CiphertextModulus<C::Element> {
        self.ciphertext_modulus
    }

    /// Return the configuration forking an encryption generator in one child for each GLWE
    /// ciphertext of the [`LweOneHotKeyswitchKey`].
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

    /// Return a view of the [`LweOneHotKeyswitchKey`]. This is useful if an algorithm takes a view
    /// by value.
    pub fn as_view(&self) -> LweOneHotKeyswitchKeyView<'_, Scalar> {
        LweOneHotKeyswitchKey::from_container(
            self.as_ref(),
            self.decomp_base_log,
            self.decomp_level_count,
            self.input_key_lwe_dimension,
            self.output_key_lwe_dimension,
            self.polynomial_size,
            self.ciphertext_modulus,
        )
    }

    /// Return a view of the GLWE ciphertexts of the [`LweOneHotKeyswitchKey`].
    pub fn as_glwe_ciphertext_list(&self) -> GlweCiphertextListView<'_, Scalar> {
        GlweCiphertextListView::from_container(
            self.as_ref(),
            self.glwe_size(),
            self.polynomial_size,
            self.ciphertext_modulus,
        )
    }

    /// Consume the entity and return its underlying container.
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn into_container(self) -> C {
        self.data
    }
}

impl<Scalar: UnsignedInteger, C: ContainerMut<Element = Scalar>> LweOneHotKeyswitchKey<C> {
    /// Mutable variant of [`LweOneHotKeyswitchKey::as_view`].
    pub fn as_mut_view(&mut self) -> LweOneHotKeyswitchKeyMutView<'_, Scalar> {
        let decomp_base_log = self.decomp_base_log;
        let decomp_level_count = self.decomp_level_count;
        let input_key_lwe_dimension = self.input_key_lwe_dimension;
        let output_key_lwe_dimension = self.output_key_lwe_dimension;
        let polynomial_size = self.polynomial_size;
        let ciphertext_modulus = self.ciphertext_modulus;
        LweOneHotKeyswitchKey::from_container(
            self.as_mut(),
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            output_key_lwe_dimension,
            polynomial_size,
            ciphertext_modulus,
        )
    }

    /// Mutable variant of [`LweOneHotKeyswitchKey::as_glwe_ciphertext_list`].
    pub fn as_mut_glwe_ciphertext_list(&mut self) -> GlweCiphertextListMutView<'_, Scalar> {
        let glwe_size = self.glwe_size();
        let polynomial_size = self.polynomial_size;
        let ciphertext_modulus = self.ciphertext_modulus;
        GlweCiphertextListMutView::from_container(
            self.as_mut(),
            glwe_size,
            polynomial_size,
            ciphertext_modulus,
        )
    }
}

/// An [`LweOneHotKeyswitchKey`] owning the memory for its own storage.
pub type LweOneHotKeyswitchKeyOwned<Scalar> = LweOneHotKeyswitchKey<Vec<Scalar>>;
/// An [`LweOneHotKeyswitchKey`] immutably borrowing memory for its own storage.
pub type LweOneHotKeyswitchKeyView<'data, Scalar> = LweOneHotKeyswitchKey<&'data [Scalar]>;
/// An [`LweOneHotKeyswitchKey`] mutably borrowing memory for its own storage.
pub type LweOneHotKeyswitchKeyMutView<'data, Scalar> = LweOneHotKeyswitchKey<&'data mut [Scalar]>;

impl<Scalar: UnsignedInteger> LweOneHotKeyswitchKeyOwned<Scalar> {
    /// Allocate memory and create a new owned [`LweOneHotKeyswitchKey`].
    ///
    /// # Note
    ///
    /// This function allocates a vector of the appropriate size and wraps it in the appropriate
    /// type. If you want to generate an [`LweOneHotKeyswitchKey`] you need to call
    /// [`crate::core_crypto::algorithms::generate_lwe_one_hot_keyswitch_key`] using this key as
    /// output.
    ///
    /// See [`LweOneHotKeyswitchKey::from_container`] for usage.
    pub fn new(
        fill_with: Scalar,
        decomp_base_log: DecompositionBaseLog,
        decomp_level_count: DecompositionLevelCount,
        input_key_lwe_dimension: LweDimension,
        output_key_lwe_dimension: LweDimension,
        polynomial_size: PolynomialSize,
        ciphertext_modulus: CiphertextModulus<Scalar>,
    ) -> Self {
        assert!(
            decomp_base_log.0 > 0,
            "Got a DecompositionBaseLog of 0 to create an LweOneHotKeyswitchKey"
        );
        assert!(
            polynomial_size.0 > 0,
            "Got a PolynomialSize of 0 to create an LweOneHotKeyswitchKey"
        );
        Self::from_container(
            vec![
                fill_with;
                lwe_one_hot_keyswitch_key_size(
                    decomp_base_log,
                    decomp_level_count,
                    input_key_lwe_dimension,
                    output_key_lwe_dimension,
                    polynomial_size,
                )
            ],
            decomp_base_log,
            decomp_level_count,
            input_key_lwe_dimension,
            output_key_lwe_dimension,
            polynomial_size,
            ciphertext_modulus,
        )
    }
}

pub struct LweOneHotKeyswitchKeyConformanceParams<Scalar: UnsignedInteger> {
    pub decomp_base_log: DecompositionBaseLog,
    pub decomp_level_count: DecompositionLevelCount,
    pub input_lwe_dimension: LweDimension,
    pub output_lwe_dimension: LweDimension,
    pub polynomial_size: PolynomialSize,
    pub ciphertext_modulus: CiphertextModulus<Scalar>,
}

impl<Scalar: UnsignedInteger, C: Container<Element = Scalar>> ParameterSetConformant
    for LweOneHotKeyswitchKey<C>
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

        let expected_container_len = lwe_one_hot_keyswitch_key_size(
            *expected_decomp_base_log,
            *expected_decomp_level_count,
            *expected_input_lwe_dimension,
            *expected_output_lwe_dimension,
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
