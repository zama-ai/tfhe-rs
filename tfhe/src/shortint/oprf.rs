use tfhe_versionable::Versionize;

use crate::named::Named;

use super::backward_compatibility::oprf::*;
use super::client_key::atomic_pattern::{AtomicPatternClientKey, EncryptionAtomicPattern};
use super::parameters::OprfParameters;
use super::server_key::LookupTableSize;
use super::Ciphertext;
use crate::conformance::ParameterSetConformant;
use crate::core_crypto::commons::math::random::{RandomGenerator, Uniform};
use crate::core_crypto::fft_impl::fft64::crypto::bootstrap::LweBootstrapKeyConformanceParams;
use crate::core_crypto::prelude::*;
use crate::shortint::atomic_pattern::{AtomicPattern, AtomicPatternServerKey};
use crate::shortint::ciphertext::{Degree, ReRandomizationContext, ReRandomizationSeed};
use crate::shortint::engine::ShortintEngine;
use crate::shortint::key_switching_key::KeySwitchingKeyMaterialView;
use crate::shortint::parameters::{KeySwitch32PBSParameters, NoiseLevel};
use crate::shortint::public_key::CompactPublicKey;
use crate::shortint::server_key::{
    apply_multi_bit_blind_rotate, apply_standard_blind_rotate, generate_lookup_table_no_encode,
    LookupTableOwned, PBSConformanceParams, PbsTypeConformanceParams, ShortintBootstrappingKey,
};
use crate::shortint::{AtomicPatternParameters, ClientKey, PBSParameters, ServerKey};
use aligned_vec::ABox;
use core::num::NonZeroU64;
use itertools::Itertools;
use rayon::prelude::*;
use sha3::digest::Digest;
use tfhe_csprng::seeders::{Seed, SeedKind, XofSeed};
use tfhe_fft::c64;

/// Types that can be converted into a byte seed for the OPRF functions.
///
/// This trait abstracts over the two common ways to specify a seed for the
/// `generate_oblivious_pseudo_random*` family of functions across the
/// `shortint`, `integer` and high-level APIs:
///
/// - a [`Seed`] (a wrapper around `u128`), and
/// - any byte-like reference such as `&[u8]`, `&[u8; N]`, `&Vec<u8>`
///
/// A seed also selects the [`OprfVersion`] used to derive the PRF output. All the seed types above
/// use the latest version, which may change in a future release. Wrap the seed in a
/// [`VersionedOprfSeed`] to pin the version.
///
/// A seed also selects the [`OprfKeyChoice`] used by the high-level API. All the seed types above
/// use [`OprfKeyChoice::Auto`].
pub trait OprfSeed {
    type Bytes: AsRef<[u8]>;

    fn into_bytes(self) -> Self::Bytes;

    /// The [`OprfVersion`] used to derive the PRF output from this seed.
    fn version(&self) -> OprfVersion {
        OprfVersion::LATEST
    }

    /// The [`OprfKeyChoice`] used by the high-level API to derive the PRF output from this seed.
    fn key_choice(&self) -> OprfKeyChoice {
        OprfKeyChoice::Auto
    }

    /// Converts the seed into bytes while keeping its [`OprfVersion`].
    ///
    /// Prefer this over [`Self::into_bytes`] when the bytes are used to derive a PRF output, as
    /// the bytes alone would use the latest version.
    fn into_versioned_bytes(self) -> VersionedOprfSeed<Self::Bytes>
    where
        Self: Sized,
    {
        let version = self.version();
        let key_choice = self.key_choice();
        VersionedOprfSeed {
            seed: self.into_bytes(),
            version,
            key_choice,
        }
    }

    /// Same as [`Self::into_versioned_bytes`], with the bytes in an owned [`Vec`].
    fn into_versioned_vec(self) -> VersionedOprfSeed<Vec<u8>>
    where
        Self: Sized,
    {
        let version = self.version();
        let key_choice = self.key_choice();
        VersionedOprfSeed {
            seed: self.into_vec(),
            version,
            key_choice,
        }
    }

    fn into_vec(self) -> Vec<u8>
    where
        Self: Sized,
    {
        self.into_bytes().as_ref().to_vec()
    }
}

impl OprfSeed for Seed {
    type Bytes = [u8; 16];

    fn into_bytes(self) -> [u8; 16] {
        self.0.to_le_bytes()
    }
}

impl<'a> OprfSeed for &'a [u8] {
    type Bytes = &'a [u8];

    fn into_bytes(self) -> &'a [u8] {
        self
    }
}

impl<'a> OprfSeed for &'a Vec<u8> {
    type Bytes = &'a [u8];

    fn into_bytes(self) -> &'a [u8] {
        self.as_slice()
    }
}

impl OprfSeed for Vec<u8> {
    type Bytes = Self;

    fn into_bytes(self) -> Self {
        self
    }

    fn into_vec(self) -> Vec<u8>
    where
        Self: Sized,
    {
        self
    }
}

/// Selects how the PRF output is derived from the seed and the key.
///
/// For a given key and seed, each version always produces the same plaintexts, whatever the
/// tfhe-rs release. A new variant is added each time a release changes the PRF output; it is
/// named after that release and remains in use by later releases until the next change.
///
/// Seeds that are not wrapped in a [`VersionedOprfSeed`] use the latest version, so their output
/// changes when a new version is introduced. Applications that need the same output across
/// tfhe-rs upgrades should always pin a version with [`VersionedOprfSeed`].
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OprfVersion {
    /// Output of tfhe-rs 1.6.x.
    ///
    /// Only supports generating a single chunk of random bits per call.
    #[deprecated(
        since = "1.9.0",
        note = "only kept to reproduce tfhe-rs 1.6 outputs during migration, use V1_9"
    )]
    V1_6,
    /// Output of tfhe-rs 1.9.0 and later.
    V1_9,
}

impl OprfVersion {
    pub(crate) const LATEST: Self = Self::V1_9;
}

/// Selects the key used by the high-level API to derive the PRF output.
///
/// The PRF output depends on the key: the same seed gives different plaintexts with the dedicated
/// OPRF key and with the compute key. The shortint and integer APIs take the OPRF key as a
/// parameter and ignore this choice.
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum OprfKeyChoice {
    /// The dedicated OPRF key of the server key if it has one, otherwise the compute key.
    #[default]
    Auto,
    /// The bootstrapping key of the compute key, even if the server key has a dedicated OPRF
    /// key.
    ///
    /// This reproduces the output of a server key generated without a dedicated OPRF key, e.g.
    /// after a dedicated OPRF key has been added to an existing key set.
    ComputeKey,
}

/// An [`OprfSeed`] that pins the [`OprfVersion`] and the [`OprfKeyChoice`] used to derive the PRF
/// output.
///
/// # Example
///
/// ```rust
/// use tfhe::shortint::{OprfVersion, VersionedOprfSeed};
/// use tfhe_csprng::seeders::Seed;
///
/// // DANGER: Using a deterministic seed is insecure and only done here to show API usage.
/// // The proper way of generating a seed depends on your application.
/// let seed = VersionedOprfSeed::new(Seed(0), OprfVersion::V1_9);
/// ```
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VersionedOprfSeed<S> {
    pub seed: S,
    pub version: OprfVersion,
    pub key_choice: OprfKeyChoice,
}

impl<S: OprfSeed> VersionedOprfSeed<S> {
    /// Creates a seed using [`OprfKeyChoice::Auto`].
    pub fn new(seed: S, version: OprfVersion) -> Self {
        Self {
            seed,
            version,
            key_choice: OprfKeyChoice::Auto,
        }
    }

    pub fn with_key_choice(self, key_choice: OprfKeyChoice) -> Self {
        Self { key_choice, ..self }
    }
}

impl<S: OprfSeed> OprfSeed for VersionedOprfSeed<S> {
    type Bytes = S::Bytes;

    fn into_bytes(self) -> Self::Bytes {
        self.seed.into_bytes()
    }

    fn into_vec(self) -> Vec<u8> {
        self.seed.into_vec()
    }

    fn version(&self) -> OprfVersion {
        self.version
    }

    fn key_choice(&self) -> OprfKeyChoice {
        self.key_choice
    }
}

#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, Versionize)]
#[versionize(AtomicPatternOprfPrivateKeyVersions)]
pub enum AtomicPatternOprfPrivateKey {
    Standard(LweSecretKeyOwned<u64>),
    KeySwitch32(LweSecretKeyOwned<u32>),
}

/// Dedicated private key for OPRF functions
#[derive(Clone, Debug, serde::Serialize, serde::Deserialize, Versionize)]
#[versionize(OprfPrivateKeyVersions)]
pub struct OprfPrivateKey(pub(crate) AtomicPatternOprfPrivateKey);

impl OprfPrivateKey {
    /// Create a new private key, this uses the same parameters as the bootstrap key used for
    /// compute
    pub fn new(target_ck: &ClientKey) -> Self {
        let oprf_params = OprfParameters {
            lwe_dimension: target_ck.atomic_pattern.parameters().lwe_dimension(),
        };

        Self::new_with_params(target_ck, oprf_params)
    }

    pub fn new_with_params(target_ck: &ClientKey, params: OprfParameters) -> Self {
        assert!(
            target_ck
                .parameters()
                .is_compatible_with_oprf_params(params),
            "provided lwe dimension for oprf is not compatible with target client key"
        );

        let OprfParameters { lwe_dimension } = params;

        match &target_ck.atomic_pattern {
            AtomicPatternClientKey::Standard(_) => {
                let lwe_sk = ShortintEngine::with_thread_local_mut(|engine| {
                    allocate_and_generate_new_binary_lwe_secret_key(
                        lwe_dimension,
                        &mut engine.secret_generator,
                    )
                });
                Self(AtomicPatternOprfPrivateKey::Standard(lwe_sk))
            }
            AtomicPatternClientKey::KeySwitch32(_) => {
                let lwe_sk = ShortintEngine::with_thread_local_mut(|engine| {
                    allocate_and_generate_new_binary_lwe_secret_key(
                        lwe_dimension,
                        &mut engine.secret_generator,
                    )
                });
                Self(AtomicPatternOprfPrivateKey::KeySwitch32(lwe_sk))
            }
        }
    }

    pub fn from_raw_parts(sk: AtomicPatternOprfPrivateKey) -> Self {
        Self(sk)
    }

    pub fn into_raw_parts(self) -> AtomicPatternOprfPrivateKey {
        self.0
    }

    pub fn parameters(&self) -> OprfParameters {
        let lwe_dimension = match &self.0 {
            AtomicPatternOprfPrivateKey::Standard(lwe_secret_key) => lwe_secret_key.lwe_dimension(),
            AtomicPatternOprfPrivateKey::KeySwitch32(lwe_secret_key) => {
                lwe_secret_key.lwe_dimension()
            }
        };

        OprfParameters { lwe_dimension }
    }
}

// ============================================================================
// OprfBootstrappingKey: the dedicated Fourier BSK for OPRF (no modulus switch config)
// ============================================================================

/// Bootstrapping Key with elements in the Fourier domain, dedicated to OPRF.
///
/// Different from `ShortintBootstrappingKey` as the PRF does not use modulus switch
/// and so not having to carry the extra Type associated to the modulus switched type of
/// ShortintBootstrappingKey makes things lighter
#[derive(Clone, serde::Serialize, serde::Deserialize, Versionize)]
#[serde(bound(deserialize = "C: IntoContainerOwned"))]
#[versionize(OprfBootstrappingKeyVersions)]
pub enum OprfBootstrappingKey<C: Container<Element = c64>> {
    Classic {
        bsk: FourierLweBootstrapKey<C>,
    },
    MultiBit {
        fourier_bsk: FourierLweMultiBitBootstrapKey<C>,
        thread_count: ThreadCount,
        deterministic_execution: bool,
    },
}

pub type OprfBootstrappingKeyOwned = OprfBootstrappingKey<ABox<[c64]>>;
pub type OprfBootstrappingKeyView<'a> = OprfBootstrappingKey<&'a [c64]>;

impl<C: Container<Element = c64>> OprfBootstrappingKey<C> {
    pub(crate) fn input_lwe_dimension(&self) -> LweDimension {
        match self {
            Self::Classic { bsk } => bsk.input_lwe_dimension(),
            Self::MultiBit { fourier_bsk, .. } => fourier_bsk.input_lwe_dimension(),
        }
    }

    pub(crate) fn polynomial_size(&self) -> PolynomialSize {
        match self {
            Self::Classic { bsk } => bsk.polynomial_size(),
            Self::MultiBit { fourier_bsk, .. } => fourier_bsk.polynomial_size(),
        }
    }

    pub(crate) fn glwe_size(&self) -> GlweSize {
        match self {
            Self::Classic { bsk } => bsk.glwe_size(),
            Self::MultiBit { fourier_bsk, .. } => fourier_bsk.glwe_size(),
        }
    }

    pub(crate) fn output_lwe_dimension(&self) -> LweDimension {
        match self {
            Self::Classic { bsk } => bsk.output_lwe_dimension(),
            Self::MultiBit { fourier_bsk, .. } => fourier_bsk.output_lwe_dimension(),
        }
    }

    fn assert_compatible_with_target_bsk<T: UnsignedInteger>(
        &self,
        target_bsk: &ShortintBootstrappingKey<T>,
    ) {
        // If the oprf has a dedicated lwe dimension, it should be smaller than the one used
        // for the compute bsk to guarantee output noise correctness
        assert!(target_bsk.input_lwe_dimension() >= self.input_lwe_dimension());
        assert_eq!(
            target_bsk.output_lwe_dimension(),
            self.output_lwe_dimension()
        );
        assert_eq!(target_bsk.polynomial_size(), self.polynomial_size());
        assert_eq!(target_bsk.glwe_size(), self.glwe_size());
    }
}

impl OprfBootstrappingKeyOwned {
    pub fn as_view(&self) -> OprfBootstrappingKeyView<'_> {
        match self {
            Self::Classic { bsk } => OprfBootstrappingKeyView::Classic { bsk: bsk.as_view() },
            Self::MultiBit {
                fourier_bsk,
                thread_count,
                deterministic_execution,
            } => OprfBootstrappingKeyView::MultiBit {
                fourier_bsk: fourier_bsk.as_view(),
                thread_count: *thread_count,
                deterministic_execution: *deterministic_execution,
            },
        }
    }
}

impl ParameterSetConformant for OprfBootstrappingKeyOwned {
    type ParameterSet = PBSConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        match (self, &parameter_set.pbs_type) {
            (Self::Classic { bsk }, PbsTypeConformanceParams::Classic { .. }) => {
                let param: LweBootstrapKeyConformanceParams<_> = parameter_set.into();
                bsk.is_conformant(&param)
            }
            (
                Self::MultiBit {
                    fourier_bsk,
                    thread_count: _,
                    deterministic_execution: _,
                },
                PbsTypeConformanceParams::MultiBit { .. },
            ) => MultiBitBootstrapKeyConformanceParams::try_from(parameter_set)
                .is_ok_and(|param| fourier_bsk.is_conformant(&param)),
            _ => false,
        }
    }
}

// ============================================================================
// ExpandedOprfBootstrappingKey: standard domain BSK with expand -> Fourier
// ============================================================================

/// Bootstrapping Key with elements in the standard (i.e not fourier) domain
#[derive(PartialEq, Eq)]
pub enum ExpandedOprfBootstrappingKey {
    Classic {
        bsk: LweBootstrapKeyOwned<u64>,
    },
    MultiBit {
        bsk: LweMultiBitBootstrapKeyOwned<u64>,
        thread_count: ThreadCount,
        deterministic_execution: bool,
    },
}

impl ExpandedOprfBootstrappingKey {
    pub fn to_fourier(&self) -> OprfBootstrappingKeyOwned {
        match self {
            Self::Classic { bsk } => {
                let mut fourier_bsk = FourierLweBootstrapKeyOwned::new(
                    bsk.input_lwe_dimension(),
                    bsk.glwe_size(),
                    bsk.polynomial_size(),
                    bsk.decomposition_base_log(),
                    bsk.decomposition_level_count(),
                );
                par_convert_standard_lwe_bootstrap_key_to_fourier(bsk, &mut fourier_bsk);
                OprfBootstrappingKey::Classic { bsk: fourier_bsk }
            }
            Self::MultiBit {
                bsk,
                thread_count,
                deterministic_execution,
            } => {
                let mut fourier_bsk = FourierLweMultiBitBootstrapKey::new(
                    bsk.input_lwe_dimension(),
                    bsk.glwe_size(),
                    bsk.polynomial_size(),
                    bsk.decomposition_base_log(),
                    bsk.decomposition_level_count(),
                    bsk.grouping_factor(),
                );

                par_convert_standard_lwe_multi_bit_bootstrap_key_to_fourier(bsk, &mut fourier_bsk);

                OprfBootstrappingKey::MultiBit {
                    fourier_bsk,
                    thread_count: *thread_count,
                    deterministic_execution: *deterministic_execution,
                }
            }
        }
    }
}

// ============================================================================
// ExpandedOprfServerKey
// ============================================================================

#[derive(PartialEq, Eq)]
pub struct ExpandedOprfServerKey(pub(crate) ExpandedOprfBootstrappingKey);

impl ExpandedOprfServerKey {
    pub fn from_raw_parts(inner: ExpandedOprfBootstrappingKey) -> Self {
        Self(inner)
    }

    pub fn into_raw_parts(self) -> ExpandedOprfBootstrappingKey {
        self.0
    }

    pub fn to_fourier(&self) -> OprfServerKey {
        GenericOprfServerKey {
            inner: self.0.to_fourier(),
        }
    }
}

// ============================================================================
// CompressedOprfBootstrappingKey: seeded BSK
// ============================================================================

#[derive(Clone, serde::Serialize, serde::Deserialize, Versionize)]
#[versionize(CompressedOprfBootstrappingKeyVersions)]
pub enum CompressedOprfBootstrappingKey {
    Classic {
        seeded_bsk: SeededLweBootstrapKeyOwned<u64>,
    },
    MultiBit {
        seeded_bsk: SeededLweMultiBitBootstrapKeyOwned<u64>,
        deterministic_execution: bool,
    },
}

impl CompressedOprfBootstrappingKey {
    pub fn expand(&self) -> ExpandedOprfBootstrappingKey {
        match self {
            Self::Classic { seeded_bsk } => {
                let core_bsk = seeded_bsk.as_view().par_decompress_into_lwe_bootstrap_key();
                ExpandedOprfBootstrappingKey::Classic { bsk: core_bsk }
            }
            Self::MultiBit {
                seeded_bsk,
                deterministic_execution,
            } => {
                let core_bsk = seeded_bsk
                    .as_view()
                    .par_decompress_into_lwe_multi_bit_bootstrap_key();

                let thread_count = ShortintEngine::get_thread_count_for_multi_bit_pbs(
                    core_bsk.input_lwe_dimension(),
                    core_bsk.glwe_size().to_glwe_dimension(),
                    core_bsk.polynomial_size(),
                    core_bsk.decomposition_base_log(),
                    core_bsk.decomposition_level_count(),
                    core_bsk.grouping_factor(),
                );

                ExpandedOprfBootstrappingKey::MultiBit {
                    bsk: core_bsk,
                    thread_count,
                    deterministic_execution: *deterministic_execution,
                }
            }
        }
    }
}

impl ParameterSetConformant for CompressedOprfBootstrappingKey {
    type ParameterSet = PBSConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        match (self, &parameter_set.pbs_type) {
            (Self::Classic { seeded_bsk }, PbsTypeConformanceParams::Classic { .. }) => {
                let param: LweBootstrapKeyConformanceParams<_> = parameter_set.into();
                seeded_bsk.is_conformant(&param)
            }
            (
                Self::MultiBit {
                    seeded_bsk,
                    deterministic_execution: _,
                },
                PbsTypeConformanceParams::MultiBit { .. },
            ) => MultiBitBootstrapKeyConformanceParams::try_from(parameter_set)
                .is_ok_and(|param| seeded_bsk.is_conformant(&param)),
            _ => false,
        }
    }
}

// ============================================================================
// CompressedOprfServerKey
// ============================================================================

#[derive(Clone, serde::Serialize, serde::Deserialize, Versionize)]
#[versionize(CompressedOprfServerKeyVersions)]
pub struct CompressedOprfServerKey {
    pub(crate) inner: CompressedOprfBootstrappingKey,
}

impl CompressedOprfServerKey {
    pub fn new(sk: &OprfPrivateKey, target_ck: &ClientKey) -> crate::Result<Self> {
        if !target_ck
            .parameters()
            .is_compatible_with_oprf_params(sk.parameters())
        {
            return Err(crate::error!(
                "oprf key lwe dimension is not compatible with target client key"
            ));
        }

        let inner = match (&sk.0, &target_ck.atomic_pattern) {
            (
                AtomicPatternOprfPrivateKey::KeySwitch32(sk),
                AtomicPatternClientKey::KeySwitch32(ck),
            ) => ShortintEngine::with_thread_local_mut(|engine| {
                engine.new_compressed_oprf_bootstrapping_key_ks32(
                    ck.parameters,
                    sk,
                    &ck.glwe_secret_key,
                )
            }),
            (AtomicPatternOprfPrivateKey::Standard(sk), AtomicPatternClientKey::Standard(ck)) => {
                ShortintEngine::with_thread_local_mut(|engine| {
                    engine.new_compressed_oprf_bootstrapping_key_standard(
                        ck.parameters,
                        sk,
                        &ck.glwe_secret_key,
                    )
                })
            }
            _ => {
                return Err(crate::error!(
                    "Mismatched atomic_patterns for oprf key and client key"
                ))
            }
        };

        Ok(Self { inner })
    }

    pub fn from_raw_parts(inner: CompressedOprfBootstrappingKey) -> Self {
        Self { inner }
    }

    pub fn into_raw_parts(self) -> CompressedOprfBootstrappingKey {
        self.inner
    }

    pub fn expand(&self) -> ExpandedOprfServerKey {
        ExpandedOprfServerKey(self.inner.expand())
    }
}

#[derive(Copy, Clone)]
pub struct OprfKeyConformanceParams {
    pub compute_params: AtomicPatternParameters,
    pub oprf_params: OprfParameters,
}

impl OprfKeyConformanceParams {
    pub const fn new(compute_params: AtomicPatternParameters, oprf_params: OprfParameters) -> Self {
        Self {
            compute_params,
            oprf_params,
        }
    }

    /// The parameters for an OPRF key mirroring the compute key
    pub const fn same_as_compute(compute_params: AtomicPatternParameters) -> Self {
        Self::new(
            compute_params,
            OprfParameters::same_as_compute(compute_params),
        )
    }

    fn to_pbs_conformance_params(self) -> PBSConformanceParams {
        let mut params: PBSConformanceParams = match &self.compute_params {
            AtomicPatternParameters::Standard(std_params) => std_params.into(),
            AtomicPatternParameters::KeySwitch32(ks32_params) => ks32_params.into(),
        };

        // Only the input dimension is specific to the OPRF key, the rest comes from the compute
        // key.
        params.in_lwe_dimension = self.oprf_params.lwe_dimension;

        params
    }
}

impl ParameterSetConformant for CompressedOprfServerKey {
    type ParameterSet = OprfKeyConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        self.inner
            .is_conformant(&parameter_set.to_pbs_conformance_params())
    }
}

// ============================================================================
// ShortintEngine helper methods for OPRF key generation
// ============================================================================

impl ShortintEngine {
    fn new_compressed_oprf_bootstrapping_key_ks32<
        InKeycont: Container<Element = u32> + Sync,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params: KeySwitch32PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> CompressedOprfBootstrappingKey {
        let seeded_bsk = self.new_compressed_classic_bootstrapping_key(
            in_key,
            out_key,
            pbs_params.glwe_noise_distribution,
            pbs_params.pbs_base_log,
            pbs_params.pbs_level,
            pbs_params.ciphertext_modulus,
        );
        CompressedOprfBootstrappingKey::Classic { seeded_bsk }
    }

    fn new_oprf_bootstrapping_key_ks32<
        InKeycont: Container<Element = u32> + Sync,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params: KeySwitch32PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> OprfBootstrappingKeyOwned {
        let bsk = self.new_classic_bootstrapping_key(
            in_key,
            out_key,
            pbs_params.glwe_noise_distribution,
            pbs_params.pbs_base_log,
            pbs_params.pbs_level,
            pbs_params.ciphertext_modulus,
        );
        OprfBootstrappingKey::Classic { bsk }
    }

    fn new_oprf_bootstrapping_key_standard<
        InKeycont: Container<Element = u64>,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params: PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> OprfBootstrappingKeyOwned {
        match pbs_params {
            PBSParameters::PBS(pbs_params) => {
                let bsk = self.new_classic_bootstrapping_key(
                    in_key,
                    out_key,
                    pbs_params.glwe_noise_distribution,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.ciphertext_modulus,
                );

                OprfBootstrappingKey::Classic { bsk }
            }
            PBSParameters::MultiBitPBS(pbs_params) => {
                let fourier_bsk = self.new_multibit_bootstrapping_key(
                    in_key,
                    out_key,
                    pbs_params.glwe_noise_distribution,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.grouping_factor,
                    pbs_params.ciphertext_modulus,
                );

                let thread_count = Self::get_thread_count_for_multi_bit_pbs(
                    pbs_params.lwe_dimension,
                    pbs_params.glwe_dimension,
                    pbs_params.polynomial_size,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.grouping_factor,
                );
                OprfBootstrappingKey::MultiBit {
                    fourier_bsk,
                    thread_count,
                    deterministic_execution: pbs_params.deterministic_execution,
                }
            }
        }
    }

    fn new_compressed_oprf_bootstrapping_key_standard<
        InKeycont: Container<Element = u64>,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params: PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> CompressedOprfBootstrappingKey {
        match pbs_params {
            PBSParameters::PBS(pbs_params) => {
                let seeded_bsk = self.new_compressed_classic_bootstrapping_key(
                    in_key,
                    out_key,
                    pbs_params.glwe_noise_distribution,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.ciphertext_modulus,
                );

                CompressedOprfBootstrappingKey::Classic { seeded_bsk }
            }
            PBSParameters::MultiBitPBS(pbs_params) => {
                let seeded_bsk = par_allocate_and_generate_new_seeded_lwe_multi_bit_bootstrap_key(
                    in_key,
                    out_key,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.glwe_noise_distribution,
                    pbs_params.grouping_factor,
                    pbs_params.ciphertext_modulus,
                    &mut self.seeder,
                );

                CompressedOprfBootstrappingKey::MultiBit {
                    seeded_bsk,
                    deterministic_execution: pbs_params.deterministic_execution,
                }
            }
        }
    }
}

// ============================================================================
// GenericOprfServerKey
// ============================================================================

#[derive(Clone, serde::Serialize, serde::Deserialize, Versionize)]
#[serde(bound(deserialize = "C: IntoContainerOwned"))]
#[versionize(GenericOprfServerKeyVersions)]
pub struct GenericOprfServerKey<C: Container<Element = c64>> {
    pub(crate) inner: OprfBootstrappingKey<C>,
}

pub type OprfServerKey = GenericOprfServerKey<ABox<[c64]>>;
pub type OprfServerKeyView<'a> = GenericOprfServerKey<&'a [c64]>;

// Shared methods for both owned and view types.
impl<C: Container<Element = c64> + Sync> GenericOprfServerKey<C> {
    pub fn from_raw_parts(inner: OprfBootstrappingKey<C>) -> Self {
        Self { inner }
    }

    pub fn into_raw_parts(self) -> OprfBootstrappingKey<C> {
        self.inner
    }

    /// Uniformly generates a batch of encrypted random bit-chunks from a single seed in one call.
    ///
    /// For each entry `bc` in `bit_chunks`, returns a `Vec<Ciphertext>`
    /// of `ceil(bc / random_bits_per_block)` blocks, where `random_bits_per_block`
    /// is the message-modulus log2. Within each chunk, every ciphertext encrypts a
    /// value in `[0, 2^random_bits_per_block[` except for the last one, which may
    /// hold fewer random bits if `bc` does not divide evenly.
    ///
    /// # Errors
    ///
    /// * Returns `Err` if the [`OprfVersion`] of `seed` does not support `bit_chunks`.
    ///
    /// # Panics
    ///
    /// * Panics if `self` is not compatible with `target_sks`
    pub fn generate_oblivious_pseudo_random_bits_chunks(
        &self,
        seed: impl OprfSeed,
        bit_chunks: &[u64],
        target_sks: &ServerKey,
    ) -> crate::Result<Vec<Vec<Ciphertext>>> {
        let VersionedOprfSeed {
            seed: seed_bytes,
            version,
            key_choice: _,
        } = seed.into_versioned_bytes();

        self.inner.generate_pseudo_random_bits_chunks(
            seed_bytes.as_ref(),
            version,
            bit_chunks,
            target_sks.message_modulus.0.ilog2() as u64,
            target_sks,
        )
    }

    /// Same as [`Self::generate_oblivious_pseudo_random_bits_chunks`], but applies re-randomization
    /// to the encrypted outputs before returning them. The PRF output is deterministic, the input
    /// `prf_seed` therefore needs to change for each call.
    ///
    /// `compact_public_key` and `key_switching_key_material` are the necessary keys for
    /// re-randomization.
    ///
    /// For each entry `bc` in `bit_chunks`, returns a `Vec<Ciphertext>`
    /// of `ceil(bc / random_bits_per_block)` blocks, where `random_bits_per_block`
    /// is the message-modulus log2. Within each chunk, every ciphertext encrypts a
    /// value in `[0, 2^random_bits_per_block[` except for the last one, which may
    /// hold fewer random bits if `bc` does not divide evenly.
    ///
    /// # Errors
    ///
    /// * Returns `Err` if the supplied `compact_public_key` / `key_switching_key_material` are
    ///   incompatible with the PRF outputs.
    /// * Returns `Err` if the [`OprfVersion`] of `prf_seed` does not support `bit_chunks`.
    ///
    /// # Panics
    ///
    /// * Panics if `self` is not compatible with `target_sks`.
    pub fn generate_oblivious_pseudo_random_bits_chunks_and_re_randomize(
        &self,
        prf_seed: impl OprfSeed,
        bit_chunks: &[u64],
        target_sks: &ServerKey,
        compact_public_key: &CompactPublicKey,
        key_switching_key_material: Option<&KeySwitchingKeyMaterialView>,
        prf_re_randomization_context: &ReRandomizationContext,
    ) -> crate::Result<Vec<Vec<Ciphertext>>> {
        let VersionedOprfSeed {
            seed: prf_seed,
            version,
            key_choice: _,
        } = prf_seed.into_versioned_bytes();

        self.inner
            .generate_pseudo_random_bits_chunks_and_re_randomize(
                prf_seed.as_ref(),
                version,
                bit_chunks,
                target_sks.message_modulus.0.ilog2() as u64,
                target_sks,
                compact_public_key,
                key_switching_key_material,
                prf_re_randomization_context,
            )
    }

    /// Uniformly generates a sequence of encrypted random bits from a single seed in one call.
    ///
    /// Returns `num_blocks` blocks, each ciphertext encrypting a value in `[0, 2[`, i.e. a single
    /// random bit whatever the message modulus of `target_sks`.
    ///
    /// # Panics
    ///
    /// * Panics if `self` is not compatible with `target_sks`
    pub fn generate_random_boolean_sequence(
        &self,
        seed: impl OprfSeed,
        num_blocks: u64,
        target_sks: &ServerKey,
    ) -> Vec<Ciphertext> {
        self.generate_oblivious_pseudo_random_bits_single_chunk(
            seed, num_blocks, 1, // Each ciphertext is a boolean
            target_sks,
        )
    }

    /// Uniformly generates `bit_count` random bits split over blocks holding
    /// `max_random_bits_per_block` random bits each, the last one may hold fewer. A single chunk is
    /// supported by all [`OprfVersion`]s, so this cannot fail.
    ///
    /// # Panics
    ///
    /// * Panics if `self` is not compatible with `target_sks`
    pub(crate) fn generate_oblivious_pseudo_random_bits_single_chunk(
        &self,
        seed: impl OprfSeed,
        bit_count: u64,
        max_random_bits_per_block: u64,
        target_sks: &ServerKey,
    ) -> Vec<Ciphertext> {
        let VersionedOprfSeed {
            seed: seed_bytes,
            version,
            key_choice: _,
        } = seed.into_versioned_bytes();

        self.inner.generate_pseudo_random_bits_single_chunk(
            seed_bytes.as_ref(),
            version,
            bit_count,
            max_random_bits_per_block,
            target_sks,
        )
    }
}

// Owned-only methods.
impl OprfServerKey {
    pub fn new(sk: &OprfPrivateKey, target_ck: &ClientKey) -> crate::Result<Self> {
        if !target_ck
            .parameters()
            .is_compatible_with_oprf_params(sk.parameters())
        {
            return Err(crate::error!(
                "oprf key lwe dimension is not compatible with target client key"
            ));
        }

        let inner = match (&sk.0, &target_ck.atomic_pattern) {
            (
                AtomicPatternOprfPrivateKey::KeySwitch32(sk),
                AtomicPatternClientKey::KeySwitch32(ck),
            ) => ShortintEngine::with_thread_local_mut(|engine| {
                engine.new_oprf_bootstrapping_key_ks32(ck.parameters, sk, &ck.glwe_secret_key)
            }),
            (AtomicPatternOprfPrivateKey::Standard(sk), AtomicPatternClientKey::Standard(ck)) => {
                ShortintEngine::with_thread_local_mut(|engine| {
                    engine.new_oprf_bootstrapping_key_standard(
                        ck.parameters,
                        sk,
                        &ck.glwe_secret_key,
                    )
                })
            }
            _ => {
                return Err(crate::error!(
                    "Mismatched atomic_patterns for oprf key and client key"
                ))
            }
        };

        Ok(Self { inner })
    }

    pub fn as_view(&self) -> OprfServerKeyView<'_> {
        GenericOprfServerKey {
            inner: self.inner.as_view(),
        }
    }
}

impl ParameterSetConformant for OprfServerKey {
    type ParameterSet = OprfKeyConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        self.inner
            .is_conformant(&parameter_set.to_pbs_conformance_params())
    }
}

// ============================================================================
// Named impls
// ============================================================================

impl Named for AtomicPatternOprfPrivateKey {
    const NAME: &'static str = "shortint::AtomicPatternOprfPrivateKey";
}

impl Named for OprfPrivateKey {
    const NAME: &'static str = "shortint::OprfPrivateKey";
}

impl<C: Container<Element = c64>> Named for OprfBootstrappingKey<C> {
    const NAME: &'static str = "shortint::OprfBootstrappingKey";
}

impl<C: Container<Element = c64>> Named for GenericOprfServerKey<C> {
    const NAME: &'static str = "shortint::GenericOprfServerKey";
}

impl Named for CompressedOprfBootstrappingKey {
    const NAME: &'static str = "shortint::CompressedOprfBootstrappingKey";
}

impl Named for CompressedOprfServerKey {
    const NAME: &'static str = "shortint::CompressedOprfServerKey";
}

// ============================================================================
// PrfSeededModulusSwitched / PrfMultiBitSeededModulusSwitched
// ============================================================================

pub(crate) struct PrfSeededModulusSwitched {
    mask: Vec<usize>,
    body: usize,
    log_modulus: CiphertextModulusLog,
}

impl PrfSeededModulusSwitched {
    fn zero(lwe_size: LweSize, log_modulus: CiphertextModulusLog) -> Self {
        Self {
            mask: vec![0usize; lwe_size.to_lwe_dimension().0],
            body: 0,
            log_modulus,
        }
    }

    fn fill_mask_with_random(&mut self, rng: &mut RandomGenerator<DefaultRandomGenerator>) {
        // usize is the mod switched type used during BR, but we don't have a random generation for
        // uniform usize, since the size of usize is system dependent, u32 is an ok choice as long
        // as it can contain the represented modulus.
        // log_modulus <= 32 so that 2^log_modulus fits in u32 (native modulus included).
        assert!(self.log_modulus.0 <= 32);

        for mask_element in &mut self.mask {
            *mask_element = rng.random_from_distribution_custom_mod::<u32, _>(
                Uniform,
                CiphertextModulus::new(1u128 << self.log_modulus.0),
            ) as usize;
        }
    }
}

impl ModulusSwitchedLweCiphertext<usize> for PrfSeededModulusSwitched {
    fn log_modulus(&self) -> CiphertextModulusLog {
        self.log_modulus
    }

    fn lwe_dimension(&self) -> LweDimension {
        LweDimension(self.mask.len())
    }

    fn body(&self) -> usize {
        self.body
    }

    fn mask(&self) -> impl ExactSizeIterator<Item = usize> + '_ {
        self.mask.iter().copied()
    }
}

pub(crate) struct PrfMultiBitSeededModulusSwitched {
    seeded_modulus_switched: PrfSeededModulusSwitched,
    grouping_factor: LweBskGroupingFactor,
}

impl PrfMultiBitSeededModulusSwitched {
    pub(crate) fn from_raw_parts(
        seeded_modulus_switched: PrfSeededModulusSwitched,
        grouping_factor: LweBskGroupingFactor,
    ) -> Self {
        Self {
            seeded_modulus_switched,
            grouping_factor,
        }
    }
}

impl MultiBitModulusSwitchedLweCiphertext for PrfMultiBitSeededModulusSwitched {
    fn lwe_dimension(&self) -> LweDimension {
        LweDimension(self.seeded_modulus_switched.mask.len())
    }

    fn grouping_factor(&self) -> LweBskGroupingFactor {
        self.grouping_factor
    }

    fn switched_modulus_input_lwe_body(&self) -> usize {
        self.seeded_modulus_switched.body
    }

    fn switched_modulus_input_mask_per_group(
        &self,
        index: usize,
    ) -> impl Iterator<Item = usize> + '_ {
        let grouping_factor = self.grouping_factor;

        let lwe_mask_elements = &self.seeded_modulus_switched.mask
            [index * grouping_factor.0..(index + 1) * grouping_factor.0];

        let modulus = 1_usize
            .checked_shl(self.seeded_modulus_switched.log_modulus.0 as u32)
            .unwrap();

        (1..grouping_factor.ggsw_per_multi_bit_element().0).map(move |power_set_index| {
            let mut monomial_degree = 0;
            for (&mask_element, selection_bit) in lwe_mask_elements
                .iter()
                .zip_eq(selection_bit(grouping_factor, power_set_index))
            {
                monomial_degree = monomial_degree
                    .wrapping_add(selection_bit.wrapping_mul(mask_element))
                    % modulus;
            }

            monomial_degree
        })
    }
}

/// RLE encoding of the random bits requested with prepended bits_per_block and
/// max_random_bits_per_block, all values are represented on u64 and converted to le_bytes (free on
/// x86 and platform independent)
///
/// RLE therefore contains the LE bytes representation of:
///
/// bits_per_block (2 + 2 + 1 padding for usual params) ||
/// max_random_bits_per_block (2 for usual params) ||
/// RLE(random_bits, max_random_bits_per_block) ...
///
/// RLE(random_bits, max_random_bits_per_block) contains
///
/// total_number_of_blocks ||
/// (full_block_count || bits_per_full_block_count)? (can be skipped if full_block_count == 0)
/// (partial_block_count || bits_in_partial_block)? partial_block_count is 1 if a block is present
/// can be skipped if there are no partial block
///
/// See `test::prf_rle_encoding_ci_run_filter` for examples of encodings
pub(crate) struct RandomBitsRleLeBytes(Vec<u8>);

impl RandomBitsRleLeBytes {
    pub(crate) fn get(&self) -> &[u8] {
        &self.0
    }
}

// ============================================================================
// XOF-based seeded modulus switch (current implementation, uses OprfSeed)
// ============================================================================

pub const TFHE_PRF_DOMAIN_SEPARATOR: [u8; 8] = *b"TFHE_PRF";
pub const TFHE_PRF_XOF_SEED_DOMAIN_SEPARATOR: [u8; XofSeed::DOMAIN_SEP_LEN] = *b"PRF_INIT";
pub const TFHE_PRF_RERAND_DOMAIN_SEPARATOR: [u8; XofSeed::DOMAIN_SEP_LEN] = *b"PRF_RRND";

/// Returns the RLE of the random bits layout requested by `bit_chunks`, see
/// [`RandomBitsRleLeBytes`] for the encoding.
///
/// This encoding was introduced in tfhe-rs 1.7.0: [`OprfVersion::V1_9`] hashes it to derive the
/// PRF inputs, and all versions use it to derive the re-randomization seed. tfhe-rs 1.6 had no
/// equivalent.
///
/// RLE example of `bit_chunks` == &[15, 14, 1] with a `random_bits_per_block` of 2 (after the
/// `bits_per_block` and `random_bits_per_block` prefix):
///
///   // 15 is 8 blocks, 7 of 2 bits and 1 of 1 bit
///   [8u64, 7, 2, 1, 1,
///   // 14 is 7 blocks, 7 of 2 bits
///   7, 7, 2,
///   // 1 is 1 block, 1 of 1 bit
///   1, 1, 1]
fn random_bits_rle(
    bit_chunks: &[u64],
    random_bits_per_block: u64,
    bits_per_block: u64,
) -> RandomBitsRleLeBytes {
    // 1 u64 to encode the bits_per_block, allows to distinguish similar looking RLE that differ on
    // how many bits can be encrypted in each block
    //
    // 1 u64 to encode the random_bits_per_block, allows to distinguish similar looking RLE that
    // differ in how full each block is, the case mostly appears for incomplete blocks all
    // containing 1s
    //
    // and then
    //
    // Max 5 u64 per bit_chunk:
    // 1 for the total block count
    // 1 for full block count
    // 1 for bits per full block
    // 1 to encode the block count "1" for the last block
    // 1 for the number of bits in the potential last incomplete block
    let mut bit_count_rle = Vec::with_capacity(
        2 * core::mem::size_of::<u64>() + bit_chunks.len() * 5 * core::mem::size_of::<u64>(),
    );

    bit_count_rle.extend(bits_per_block.to_le_bytes());
    bit_count_rle.extend(random_bits_per_block.to_le_bytes());

    for &bit_count in bit_chunks {
        let (num_full_blocks, last_block_bits) = (
            bit_count / random_bits_per_block,
            bit_count % random_bits_per_block,
        );

        let num_blocks = num_full_blocks + u64::from(last_block_bits != 0);
        bit_count_rle.extend(num_blocks.to_le_bytes());

        if num_full_blocks != 0 {
            bit_count_rle.extend(num_full_blocks.to_le_bytes());
            bit_count_rle.extend(random_bits_per_block.to_le_bytes());
        }

        if last_block_bits != 0 {
            bit_count_rle.extend(1u64.to_le_bytes());
            bit_count_rle.extend(last_block_bits.to_le_bytes());
        }
    }

    RandomBitsRleLeBytes(bit_count_rle)
}

/// Returns the number of random bits of each output block, for all the chunks of `bit_chunks`
/// laid out consecutively: each chunk has `ceil(bc / random_bits_per_block)` blocks, the last of
/// which may be partial.
fn prf_block_bits(bit_chunks: &[u64], random_bits_per_block: u64) -> Vec<u64> {
    bit_chunks
        .iter()
        .flat_map(|&bit_count| {
            let num_full_blocks = bit_count / random_bits_per_block;
            let last_block_bits = bit_count % random_bits_per_block;

            core::iter::repeat_n(random_bits_per_block, num_full_blocks as usize)
                .chain((last_block_bits != 0).then_some(last_block_bits))
        })
        .collect()
}

/// Return the seeded inputs for each output block of the PRF, along with the Run Length Encoding
/// (RLE) byte representation of the output random bits layout. The RLE output is e.g. used in
/// [`OprfBootstrappingKey::generate_pseudo_random_bits_chunks_and_re_randomize`] to tie the
/// re-randomization seed to the same context.
///
/// `bit_chunks` is the list of per-chunk random bit counts (e.g. `[15, 15]`); each chunk
/// produces `ceil(bc / random_bits_per_block)` blocks, the last of which may be partial.
/// `random_bits_per_block` is the per-block bit budget (e.g. `2` for a 2-bit message modulus).
///
/// Returns `(seededs, rle)` where:
/// - `seededs` is the flat sequence of `(PrfSeededModulusSwitched, num_bits)` pairs representing
///   the various chunks in the same order as `bit_chunks`, with `num_bits` the random bit count
///   actually carried by a given block.
/// - `rle` is the output of [`random_bits_rle`], whatever the `version`.
///
/// `bits_per_block` indicates how many bits are used in a block to encrypt values. For
/// example with the usual 2_2 parameters, we have 5 bits in a block with the added padding bit.
/// 2 bits of message + 2 bits of carry + 1 padding bit == 5
///
/// `version` selects how the PRF inputs are derived from `seed_bytes`.
///
/// # Errors
///
/// - if `version` does not support the requested `bit_chunks`, see [`OprfVersion`].
///
/// # Panics
///
/// - if `random_bits_per_block == 0`;
pub(crate) fn create_random_from_seed_modulus_switched(
    seed_bytes: &[u8],
    version: OprfVersion,
    lwe_size: LweSize,
    polynomial_size: PolynomialSize,
    bit_chunks: &[u64],
    random_bits_per_block: u64,
    bits_per_block: u64,
) -> crate::Result<(Vec<(PrfSeededModulusSwitched, u64)>, RandomBitsRleLeBytes)> {
    assert_ne!(
        random_bits_per_block, 0,
        "Got random_bits_per_block == 0, this is unsupported"
    );

    assert!(
        bits_per_block >= random_bits_per_block,
        "requesting more random_bits_per_block {random_bits_per_block} \
        than available bits_per_block {bits_per_block}"
    );

    let rle = random_bits_rle(bit_chunks, random_bits_per_block, bits_per_block);
    let block_bits = prf_block_bits(bit_chunks, random_bits_per_block);

    let prf_inputs = match version {
        #[allow(deprecated, reason = "OprfVersion::V1_6 is supported until removal")]
        OprfVersion::V1_6 => {
            let bit_count = match bit_chunks {
                [] => 0,
                [bit_count] => *bit_count,
                _ => {
                    return Err(crate::error!(
                        "OprfVersion::V1_6 only supports a single chunk of random bits, \
                        got {} chunks",
                        bit_chunks.len()
                    ))
                }
            };

            create_random_from_seed_modulus_switched_v1_6(
                seed_bytes,
                lwe_size,
                polynomial_size,
                bit_count,
                random_bits_per_block,
            )
        }
        OprfVersion::V1_9 => create_random_from_seed_modulus_switched_v1_9(
            seed_bytes,
            &rle,
            lwe_size,
            polynomial_size,
            block_bits.len(),
        ),
    };

    Ok((prf_inputs.into_iter().zip_eq(block_bits).collect(), rle))
}

/// PRF input derivation of [`OprfVersion::V1_9`]: `num_blocks` inputs generated by an AES-256 XOF
/// seeded with the hash of `seed_bytes` and of the random bits layout `rle`.
fn create_random_from_seed_modulus_switched_v1_9(
    seed_bytes: &[u8],
    rle: &RandomBitsRleLeBytes,
    lwe_size: LweSize,
    polynomial_size: PolynomialSize,
    num_blocks: usize,
) -> Vec<PrfSeededModulusSwitched> {
    let mut hasher = sha3::Sha3_256::default();
    hasher.update(TFHE_PRF_DOMAIN_SEPARATOR);
    hasher.update(seed_bytes);
    hasher.update(rle.get());

    let xof_seed = hasher.finalize();
    let mut xof = RandomGenerator::<DefaultRandomGenerator>::new(SeedKind::xof_aes256(
        XofSeed::new(xof_seed.to_vec(), TFHE_PRF_XOF_SEED_DOMAIN_SEPARATOR),
    ));

    (0..num_blocks)
        .map(|_| {
            let mut seeded = PrfSeededModulusSwitched::zero(
                lwe_size,
                polynomial_size.to_blind_rotation_input_modulus_log(),
            );
            seeded.fill_mask_with_random(&mut xof);
            seeded
        })
        .collect()
}

/// Same as [`create_random_from_seed_modulus_switched`] for a single chunk of `bit_count` random
/// bits, which all versions support.
pub(crate) fn create_random_from_seed_modulus_switched_single_chunk(
    seed_bytes: &[u8],
    version: OprfVersion,
    lwe_size: LweSize,
    polynomial_size: PolynomialSize,
    bit_count: u64,
    random_bits_per_block: u64,
    bits_per_block: u64,
) -> (Vec<(PrfSeededModulusSwitched, u64)>, RandomBitsRleLeBytes) {
    create_random_from_seed_modulus_switched(
        seed_bytes,
        version,
        lwe_size,
        polynomial_size,
        &[bit_count],
        random_bits_per_block,
        bits_per_block,
    )
    .expect("a single chunk is supported by every OprfVersion")
}

/// PRF input derivation of [`OprfVersion::V1_6`], copied from tfhe-rs 1.6.5
/// (`tfhe/src/shortint/oprf.rs`). It must stay identical to reproduce the 1.6 outputs.
///
/// Takes as input the `bit_count` to be generated (e.g. 21),
/// the `random_bits_per_blocks` (e.g. 2) and output as many
/// [PrfSeededModulusSwitched] as needed (ceil(bit_count/random_bits_per_blocks))
fn create_random_from_seed_modulus_switched_v1_6(
    seed_bytes: &[u8],
    lwe_size: LweSize,
    polynomial_size: PolynomialSize,
    bit_count: u64,
    random_bits_per_block: u64,
) -> Vec<PrfSeededModulusSwitched> {
    if bit_count == 0 || random_bits_per_block == 0 {
        return Vec::new();
    }

    let num_blocks = bit_count.div_ceil(random_bits_per_block);

    let mut last_block_bits = bit_count % random_bits_per_block;
    if last_block_bits == 0 {
        last_block_bits = random_bits_per_block;
    }

    let mut hasher = sha3::Sha3_256::default();
    hasher.update(b"TFHE_PRF");
    hasher.update(seed_bytes);
    if last_block_bits == random_bits_per_block {
        // All blocks contain the same number of random bits
        hasher.update(num_blocks.to_le_bytes());
        hasher.update(random_bits_per_block.to_le_bytes());
    } else {
        let head_count = num_blocks - 1;
        if head_count != 0 {
            hasher.update(head_count.to_le_bytes());
            hasher.update(random_bits_per_block.to_le_bytes());
        }
        hasher.update(1u64.to_le_bytes());
        hasher.update(last_block_bits.to_le_bytes());
    }

    let seed = hasher.finalize();

    // tfhe-rs 1.6 only had the AES-128 XOF
    let mut xof = RandomGenerator::<DefaultRandomGenerator>::new(SeedKind::xof_aes128(
        XofSeed::new(seed.to_vec(), *b"PRF_INIT"),
    ));

    (0..num_blocks)
        .map(|_| {
            let mut mask = vec![0usize; lwe_size.to_lwe_dimension().0];
            for mask_element in &mut mask {
                *mask_element = xof.random_from_distribution_custom_mod::<u32, _>(
                    Uniform,
                    CiphertextModulus::new(2 * polynomial_size.0 as u128),
                ) as usize;
            }
            PrfSeededModulusSwitched {
                mask,
                body: 0,
                log_modulus: polynomial_size.to_blind_rotation_input_modulus_log(),
            }
        })
        .collect()
}

// ============================================================================
// raw_seeded_msed_to_lwe (test_utils + gpu)
// ============================================================================

pub(crate) fn raw_seeded_msed_to_lwe<Scalar: UnsignedInteger + CastFrom<usize>>(
    seeded: &PrfSeededModulusSwitched,
    ciphertext_modulus: CiphertextModulus<Scalar>,
) -> LweCiphertextOwned<Scalar> {
    let log_modulus = seeded.log_modulus();

    let container: Vec<Scalar> = seeded
        .mask()
        .chain(std::iter::once(seeded.body()))
        .map(|i| {
            let i: Scalar = i.cast_into();
            i << (Scalar::BITS - log_modulus.0)
        })
        .collect();

    LweCiphertext::from_container(container, ciphertext_modulus)
}

// ============================================================================
// generate_oprf_lut (free function, used by OprfBootstrappingKey methods)
// ============================================================================

fn generate_oprf_lut(
    random_bits: NonZeroU64,
    full_bits_count: u64,
    polynomial_size: PolynomialSize,
    glwe_size: GlweSize,
    ciphertext_modulus: CiphertextModulus<u64>,
) -> (LookupTableOwned, Plaintext<u64>) {
    let p = 1 << random_bits.get();

    let delta = 1_u64 << (64 - full_bits_count);

    let poly_delta = 2 * polynomial_size.0 as u64 / p;

    let lut_size = LookupTableSize::new(glwe_size, polynomial_size);
    let acc = generate_lookup_table_no_encode(lut_size, ciphertext_modulus, |x| {
        (2 * (x / poly_delta) + 1) * delta / 2
    });

    let lut = LookupTableOwned {
        acc,
        degree: Degree(p - 1),
    };

    let post_pbs_constant = Plaintext(lut.degree.0 * delta / 2);

    (lut, post_pbs_constant)
}

// ============================================================================
// OPRF generation methods on OprfBootstrappingKey
// ============================================================================

impl<C: Container<Element = c64> + Sync> OprfBootstrappingKey<C> {
    /// Returns the `(lwe_size, polynomial_size, block_bit_count)` used to derive the PRF inputs,
    /// with `block_bit_count` the number of bits of a block including the padding bit.
    fn prf_input_params(
        &self,
        max_random_bits_per_block: u64,
        target_sks: &ServerKey,
    ) -> (LweSize, PolynomialSize, u64) {
        let message_bits = target_sks.message_modulus.0.ilog2() as u64;
        let carry_bits = target_sks.carry_modulus.0.ilog2() as u64;
        let block_bit_count = 1 + message_bits + carry_bits;
        assert!(
            max_random_bits_per_block <= block_bit_count,
            "The requested max_random_bits_per_block (={max_random_bits_per_block}) \
            does not fit in a block. A maximum of {block_bit_count} bits can fit in a single block."
        );

        (
            self.input_lwe_dimension().to_lwe_size(),
            self.polynomial_size(),
            block_bit_count,
        )
    }

    /// Generates random bits split over multiple blocks, but without performing the explicit
    /// grouping of chunks in [`Vec`]s. This primitive is used to be able to re-randomize
    /// ciphertexts effectively when they are not yet grouped in chunks.
    ///
    /// For each entry `bc` in `bit_chunks`, produces a chunk of `ceil(bc /
    /// max_random_bits_per_block)` [`Ciphertext`]s, chunks are laid out consecutively in the output
    /// [`Vec`], it's the caller responsibility to collect chunks in dedicated [`Vec`]s as
    /// appropriate.
    ///
    /// Each ciphertext encrypts a value in `[0, 2^max_random_bits_per_block[`
    /// except for the last block of each chunk which may have fewer random bits: `bc=3,
    /// max_random_bits_per_block=2` -> first_block: 2 bits, last block: 1 bit.
    ///
    /// # Errors
    ///
    /// - if `version` does not support the requested `bit_chunks`, see [`OprfVersion`].
    fn generate_pseudo_random_bits_flat(
        &self,
        seed_bytes: &[u8],
        version: OprfVersion,
        bit_chunks: &[u64],
        max_random_bits_per_block: u64,
        target_sks: &ServerKey,
    ) -> crate::Result<(Vec<Ciphertext>, RandomBitsRleLeBytes)> {
        let (in_lwe_size, polynomial_size, block_bit_count) =
            self.prf_input_params(max_random_bits_per_block, target_sks);

        let (seeded_cts, random_bits_rle) = create_random_from_seed_modulus_switched(
            seed_bytes,
            version,
            in_lwe_size,
            polynomial_size,
            bit_chunks,
            max_random_bits_per_block,
            block_bit_count,
        )?;

        Ok((
            self.bootstrap_prf_inputs(seeded_cts, block_bit_count, target_sks),
            random_bits_rle,
        ))
    }

    /// Same as [`Self::generate_pseudo_random_bits_flat`] for a single chunk of `bit_count` random
    /// bits, which all versions support.
    pub(crate) fn generate_pseudo_random_bits_single_chunk(
        &self,
        seed_bytes: &[u8],
        version: OprfVersion,
        bit_count: u64,
        max_random_bits_per_block: u64,
        target_sks: &ServerKey,
    ) -> Vec<Ciphertext> {
        let (in_lwe_size, polynomial_size, block_bit_count) =
            self.prf_input_params(max_random_bits_per_block, target_sks);

        let (seeded_cts, _random_bits_rle) = create_random_from_seed_modulus_switched_single_chunk(
            seed_bytes,
            version,
            in_lwe_size,
            polynomial_size,
            bit_count,
            max_random_bits_per_block,
            block_bit_count,
        );

        self.bootstrap_prf_inputs(seeded_cts, block_bit_count, target_sks)
    }

    /// Turns the `(prf_input, random_bits_in_block)` pairs into encryptions of random values
    /// under the key of `target_sks`.
    fn bootstrap_prf_inputs(
        &self,
        seeded_cts: Vec<(PrfSeededModulusSwitched, u64)>,
        block_bit_count: u64,
        target_sks: &ServerKey,
    ) -> Vec<Ciphertext> {
        let ks_key = match &target_sks.atomic_pattern {
            AtomicPatternServerKey::Standard(std) => {
                self.assert_compatible_with_target_bsk(&std.bootstrapping_key);

                match std.pbs_order {
                    PBSOrder::KeyswitchBootstrap => None,
                    PBSOrder::BootstrapKeyswitch => Some(&std.key_switching_key),
                }
            }
            AtomicPatternServerKey::KeySwitch32(ks32) => {
                self.assert_compatible_with_target_bsk(&ks32.bootstrapping_key);
                None
            }
            AtomicPatternServerKey::Dynamic(_) => {
                panic!("Dynamic atomic pattern does not support oprf")
            }
        };

        let polynomial_size = self.polynomial_size();
        let ciphertext_modulus = target_sks.ciphertext_modulus;
        let max_bits = seeded_cts.iter().map(|(_, b)| *b).max().unwrap_or(0);
        // 1..=max_bits are positive, filter_map avoids unwrapping on an infallible new call
        let luts = (1..=max_bits)
            .filter_map(NonZeroU64::new)
            .map(|bit| {
                generate_oprf_lut(
                    bit,
                    block_bit_count,
                    polynomial_size,
                    self.glwe_size(),
                    ciphertext_modulus,
                )
            })
            .collect::<Vec<_>>();

        seeded_cts
            .into_par_iter()
            .map(|(seeded, num_bits)| {
                let (LookupTableOwned { mut acc, degree }, post_pbs_constant) =
                    luts[num_bits as usize - 1].clone();

                match self {
                    Self::Classic { bsk, .. } => {
                        ShortintEngine::with_thread_local_mut(|engine| {
                            let buffers = engine.get_computation_buffers();

                            apply_standard_blind_rotate(bsk, &seeded, &mut acc, buffers);
                        });
                    }
                    Self::MultiBit {
                        fourier_bsk,
                        thread_count,
                        deterministic_execution,
                    } => {
                        let seeded_multi_bit = PrfMultiBitSeededModulusSwitched::from_raw_parts(
                            seeded,
                            fourier_bsk.grouping_factor(),
                        );

                        apply_multi_bit_blind_rotate(
                            &seeded_multi_bit,
                            &mut acc,
                            fourier_bsk,
                            *thread_count,
                            *deterministic_execution,
                        );
                    }
                }

                let mut pbs_output = LweCiphertext::new(
                    0u64,
                    self.output_lwe_dimension().to_lwe_size(),
                    ciphertext_modulus,
                );
                extract_lwe_sample_from_glwe_ciphertext(&acc, &mut pbs_output, MonomialDegree(0));
                lwe_ciphertext_plaintext_add_assign(&mut pbs_output, post_pbs_constant);

                let final_lwe = if let Some(ks_key) = ks_key {
                    let mut ct_ksed = LweCiphertext::new(
                        0,
                        ks_key.output_key_lwe_dimension().to_lwe_size(),
                        ks_key.ciphertext_modulus(),
                    );

                    keyswitch_lwe_ciphertext(ks_key, &pbs_output, &mut ct_ksed);
                    ct_ksed
                } else {
                    pbs_output
                };

                Ciphertext::new(
                    final_lwe,
                    degree,
                    NoiseLevel::NOMINAL,
                    target_sks.message_modulus,
                    target_sks.carry_modulus,
                    target_sks.atomic_pattern.kind(),
                )
            })
            .collect()
    }

    /// Generates random bits split over multiple blocks, grouped per input chunk.
    ///
    /// For each entry `bc` in `bit_chunks`, produces a `Vec<Ciphertext>` of
    /// `ceil(bc / max_random_bits_per_block)` blocks. Each ciphertext encrypts a value in
    /// `[0, 2^max_random_bits_per_block[` except for the last block of each chunk which may have
    /// fewer random bits: `bc=3, max_random_bits_per_block=2` -> first_block: 2 bits, last
    /// block: 1 bit.
    pub(crate) fn generate_pseudo_random_bits_chunks(
        &self,
        seed_bytes: &[u8],
        version: OprfVersion,
        bit_chunks: &[u64],
        max_random_bits_per_block: u64,
        target_sks: &ServerKey,
    ) -> crate::Result<Vec<Vec<Ciphertext>>> {
        let (flat, _rle_info) = self.generate_pseudo_random_bits_flat(
            seed_bytes,
            version,
            bit_chunks,
            max_random_bits_per_block,
            target_sks,
        )?;

        let mut iter = flat.into_iter();
        Ok(bit_chunks
            .iter()
            .map(|&bc| {
                let n = bc.div_ceil(max_random_bits_per_block) as usize;
                iter.by_ref().take(n).collect()
            })
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub(crate) fn generate_pseudo_random_bits_chunks_and_re_randomize(
        &self,
        prf_seed: &[u8],
        version: OprfVersion,
        bit_chunks: &[u64],
        random_bits_per_block: u64,
        target_sks: &ServerKey,
        compact_public_key: &CompactPublicKey,
        key_switching_key_material: Option<&KeySwitchingKeyMaterialView>,
        prf_re_randomization_context: &ReRandomizationContext,
    ) -> crate::Result<Vec<Vec<Ciphertext>>> {
        let (mut flat_result, random_bits_rle) = self.generate_pseudo_random_bits_flat(
            prf_seed,
            version,
            bit_chunks,
            random_bits_per_block,
            target_sks,
        )?;

        let rerand_seed = ReRandomizationSeed::new_prf_rerand_seed(
            prf_re_randomization_context,
            prf_seed,
            &random_bits_rle,
        );

        compact_public_key.re_randomize_ciphertexts(
            &mut flat_result,
            key_switching_key_material,
            target_sks,
            rerand_seed,
        )?;

        let mut iter = flat_result.into_iter();
        Ok(bit_chunks
            .iter()
            .map(|&bc| {
                let n = bc.div_ceil(random_bits_per_block) as usize;
                iter.by_ref().take(n).collect()
            })
            .collect())
    }
}

// Made public to help KMS check their results and avoid code duplication
pub mod test_utils {
    use super::*;
    use crate::core_crypto::prelude::{decrypt_lwe_ciphertext, CastInto, LweSecretKeyView};
    use crate::shortint::AtomicPatternParameters;

    /// Returns the `(plain_prf_input, random_bits_in_block)` pairs feeding the pbs of the prf for
    /// the provided seed, one per output block, matching the layout requested by `bit_chunks`.
    ///
    /// # Errors
    ///
    /// * Returns `Err` if the [`OprfVersion`] of `seed` does not support `bit_chunks`.
    pub fn gen_prf_inputs(
        oprf_ck: &OprfPrivateKey,
        seed: impl OprfSeed,
        params: AtomicPatternParameters,
        bit_chunks: &[u64],
    ) -> crate::Result<Vec<(u64, u64)>> {
        match &oprf_ck.0 {
            AtomicPatternOprfPrivateKey::Standard(sk) => {
                gen_prf_inputs_impl(&sk.as_view(), seed, params, bit_chunks)
            }
            AtomicPatternOprfPrivateKey::KeySwitch32(sk) => {
                gen_prf_inputs_impl(&sk.as_view(), seed, params, bit_chunks)
            }
        }
    }

    fn gen_prf_inputs_impl<Scalar>(
        sk: &LweSecretKeyView<Scalar>,
        seed: impl OprfSeed,
        params: AtomicPatternParameters,
        bit_chunks: &[u64],
    ) -> crate::Result<Vec<(u64, u64)>>
    where
        Scalar: UnsignedInteger + CastFrom<usize> + CastInto<u64> + CastInto<usize>,
    {
        let lwe_size = params.lwe_dimension().to_lwe_size();
        let input_p = 2 * params.polynomial_size().0 as u64;
        let log_input_p = input_p.ilog2() as usize;

        let ciphertext_modulus = CiphertextModulus::new_native();
        let message_bits: u64 = params.message_modulus().0.ilog2().into();
        let carry_bits: u64 = params.carry_modulus().0.ilog2().into();
        let bits_per_block = message_bits + carry_bits + 1;

        let VersionedOprfSeed {
            seed: seed_bytes,
            version,
            key_choice: _,
        } = seed.into_versioned_bytes();

        let (seeded_chunks, _rle_info) = create_random_from_seed_modulus_switched(
            seed_bytes.as_ref(),
            version,
            lwe_size,
            params.polynomial_size(),
            bit_chunks,
            message_bits,
            bits_per_block,
        )?;

        Ok(seeded_chunks
            .iter()
            .map(|(seeded, block_bits)| {
                assert!(seeded.mask.iter().all(|v| *v < input_p as usize));

                let ct = raw_seeded_msed_to_lwe(seeded, ciphertext_modulus);

                let plain_input = CastInto::<u64>::cast_into(
                    decrypt_lwe_ciphertext(sk, &ct)
                        .0
                        .wrapping_add(Scalar::ONE << (Scalar::BITS - log_input_p - 1))
                        >> (Scalar::BITS - log_input_p),
                );
                (plain_input, *block_bits)
            })
            .collect())
    }

    /// Returns the cleartexts that [`generate_oblivious_pseudo_random_bits_chunks`] is expected to
    /// encrypt for the provided seed, one per output block, matching the layout requested by
    /// `bit_chunks`. Blocks can be compared one by one with the output of
    /// `ClientKey::decrypt_message_and_carry`.
    ///
    /// It can be used to check that a given [`OprfServerKey`] was correctly generated.
    ///
    /// # Errors
    ///
    /// * Returns `Err` if the [`OprfVersion`] of `seed` does not support `bit_chunks`.
    ///
    /// [`generate_oblivious_pseudo_random_bits_chunks`]:
    /// GenericOprfServerKey::generate_oblivious_pseudo_random_bits_chunks
    pub fn expected_prf_output_cleartexts(
        oprf_ck: &OprfPrivateKey,
        seed: impl OprfSeed,
        params: AtomicPatternParameters,
        bit_chunks: &[u64],
    ) -> crate::Result<Vec<u64>> {
        // includes padding bit
        let output_modulus = 2 * params.message_modulus().0 * params.carry_modulus().0;
        let polynomial_size = params.polynomial_size().0 as u64;

        Ok(gen_prf_inputs(oprf_ck, seed, params, bit_chunks)?
            .into_iter()
            .map(|(plain_input, block_bits)| {
                cleartext_prf(plain_input, block_bits, output_modulus, polynomial_size)
            })
            .collect())
    }

    /// Takes as input a cleartext (for tests you should decrypt the PRF input to get the cleartext
    /// that would be fed into the encrypted PRF) and returns the expected PRF result for it.
    ///
    /// input_cleartext: cleartext decrypted from the PRF input
    /// random_bits_count: how many random bits should the PRF output, for example even if you have
    /// a total cleartext space of 4 bits, you may want to keep the top two bits (carry bits) equal
    /// to 0 to keep the carry free.
    /// output_modulus: the output cleartext space, continuing the above example, it must contain
    /// the padding bit, so for 4 bits of cleartext this is actually 2^(1 + 4)==32
    pub fn cleartext_prf(
        input_cleartext: u64,
        random_bits_count: u64,
        output_modulus: u64,
        prf_polynomial_size: u64,
    ) -> u64 {
        let input_modulus = 2 * prf_polynomial_size;
        let random_value_modulus = 1 << random_bits_count;
        let poly_delta = 2 * prf_polynomial_size / random_value_modulus;

        let half_negacyclic_part = |x| 2 * (x / poly_delta) + 1;
        let negacyclic_part = |x| {
            assert!(x < input_modulus);
            if x < input_modulus / 2 {
                half_negacyclic_part(x)
            } else {
                2 * output_modulus - half_negacyclic_part(x - (input_modulus / 2))
            }
        };

        let a: u64 =
            (negacyclic_part(input_cleartext) + random_value_modulus - 1) % (2 * output_modulus);
        assert!(a.is_multiple_of(2));
        a / 2
    }
}

// ============================================================================
// Tests
// ============================================================================

#[cfg(test)]
pub(crate) mod test {
    use super::test_utils::expected_prf_output_cleartexts;
    use super::*;
    use crate::core_crypto::commons::math::random::Seed;
    use crate::core_crypto::prelude::new_seeder;
    use crate::shortint::ciphertext::{ReRandomizationHashAlgo, ReRandomizationSeedHasher};
    use crate::shortint::oprf::create_random_from_seed_modulus_switched;
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128,
    };
    use crate::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS;
    use crate::shortint::server_key::tests::parameterized_test::create_parameterized_test;
    use crate::shortint::{gen_keys, AtomicPatternParameters, ClientKey, ServerKey};
    use rand::SeedableRng;
    use statrs::distribution::ContinuousCDF;
    use std::collections::HashMap;

    /// All the [`OprfVersion`]s, for tests that must cover each of them.
    #[allow(deprecated, reason = "OprfVersion::V1_6 is tested until removal")]
    pub(crate) fn all_oprf_versions() -> Vec<OprfVersion> {
        // Exhaustive on purpose: a new variant fails to compile here until it is added below
        let _ = |version: OprfVersion| match version {
            OprfVersion::V1_6 | OprfVersion::V1_9 => (),
        };

        vec![OprfVersion::V1_6, OprfVersion::V1_9]
    }

    fn square(a: f64) -> f64 {
        a * a
    }

    struct PlainPrfResult {
        seed: Seed,
        output: u64,
        expected_output: u64,
    }

    create_parameterized_test!(oprf_compare_plain {
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    });

    fn oprf_compare_plain<P>(params: P)
    where
        P: Into<AtomicPatternParameters>,
    {
        let params: AtomicPatternParameters = params.into();

        let (ck, sk) = gen_keys(params);
        let oprf_ck = OprfPrivateKey::new(&ck);
        let oprf_sk = OprfServerKey::new(&oprf_ck, &ck).unwrap();

        let results: Vec<_> = (0..1000)
            .into_par_iter()
            .map(|seed| oprf_compare_plain_from_seed(Seed(seed), &ck, &oprf_ck, &oprf_sk, &sk))
            .collect();

        let mut all_ok = true;
        for res in results {
            if let Err(PlainPrfResult {
                seed,
                output,
                expected_output,
            }) = res
            {
                all_ok = false;

                println!(
                    "Error with seed {seed:?}, got output={output}, expected={expected_output}"
                );
            }
        }

        assert!(all_ok, "Test failed, see above log");
    }

    fn oprf_compare_plain_from_seed(
        seed: Seed,
        ck: &ClientKey,
        oprf_ck: &OprfPrivateKey,
        oprf_sk: &OprfServerKey,
        sk: &ServerKey,
    ) -> Result<(), PlainPrfResult> {
        let params = ck.parameters();

        let random_bits_count = params.message_modulus().0.ilog2().into();

        let img = oprf_sk
            .generate_oblivious_pseudo_random_bits_chunks(seed, &[random_bits_count], sk)
            .unwrap()
            .into_iter()
            .next()
            .unwrap()
            .into_iter()
            .next()
            .unwrap();

        let expected_output =
            expected_prf_output_cleartexts(oprf_ck, seed, params, &[random_bits_count]).unwrap()[0];

        let output = ck.decrypt_message_and_carry(&img);

        let output_random_value_modulus = 1 << random_bits_count;

        let output_range_ok = output < output_random_value_modulus;
        let output_is_expected_value = output == expected_output;

        let result_is_ok = output_range_ok && output_is_expected_value;

        if result_is_ok {
            Ok(())
        } else {
            Err(PlainPrfResult {
                seed,
                output,
                expected_output,
            })
        }
    }

    create_parameterized_test!(oprf_test_uniformity {
        TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    });

    fn oprf_test_uniformity<P>(params: P)
    where
        P: Into<AtomicPatternParameters>,
    {
        let sample_count: usize = 100_000;

        let p_value_limit: f64 = 0.000_01;

        let params: AtomicPatternParameters = params.into();

        let (ck, sk) = gen_keys(params);
        let oprf_ck = OprfPrivateKey::new(&ck);
        let oprf_sk = OprfServerKey::new(&oprf_ck, &ck).unwrap();

        let test_uniformity = |distinct_values: u64, f: &(dyn Fn(usize) -> u64 + Sync)| {
            test_uniformity(sample_count, p_value_limit, distinct_values, f)
        };

        for random_bits_count in [2, 4] {
            test_uniformity(1 << random_bits_count, &|seed| {
                let img = oprf_sk
                    .inner
                    .generate_pseudo_random_bits_chunks(
                        &Seed(seed as u128).into_bytes(),
                        OprfVersion::V1_9,
                        &[random_bits_count],
                        random_bits_count,
                        &sk,
                    )
                    .unwrap();

                assert_eq!(img.len(), 1);
                assert_eq!(img[0].len(), 1);

                ck.decrypt_message_and_carry(&img[0][0])
            });
        }
    }

    pub(crate) fn test_uniformity<F>(
        sample_count: usize,
        p_value_limit: f64,
        distinct_values: u64,
        f: F,
    ) where
        F: Sync + Fn(usize) -> u64,
    {
        let p_value = uniformity_p_value(f, sample_count, distinct_values);

        assert!(
            p_value_limit < p_value,
            "p_value (={p_value}) expected to be bigger than {p_value_limit}"
        );
    }

    pub(crate) fn uniformity_p_value<F>(f: F, sample_count: usize, distinct_values: u64) -> f64
    where
        F: Sync + Fn(usize) -> u64,
    {
        let values: Vec<_> = (0..sample_count).into_par_iter().map(&f).collect();

        let mut values_count = HashMap::new();

        for i in values.iter().copied() {
            assert!(
                i < distinct_values,
                "i (={i}) is supposed to be smaller than distinct_values (={distinct_values})",
            );

            *values_count.entry(i).or_insert(0) += 1;
        }

        let single_expected_count = sample_count as f64 / distinct_values as f64;

        // https://en.wikipedia.org/wiki/Pearson's_chi-squared_test
        let distance: f64 = (0..distinct_values)
            .map(|value| *values_count.get(&value).unwrap_or(&0))
            .map(|count| square(count as f64 - single_expected_count) / single_expected_count)
            .sum();

        statrs::distribution::ChiSquared::new((distinct_values - 1) as f64)
            .unwrap()
            .sf(distance)
    }

    fn bits_in_block(
        block_index: usize,
        num_blocks: usize,
        random_bits_count: u64,
        random_bits_per_block: u64,
    ) -> u64 {
        if block_index == num_blocks - 1 {
            let last = random_bits_count % random_bits_per_block;
            if last == 0 {
                random_bits_per_block
            } else {
                last
            }
        } else {
            random_bits_per_block
        }
    }

    create_parameterized_test!(oprf_test_blocks_range_bits {
        PARAM_MESSAGE_2_CARRY_2_KS_PBS,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    });

    fn oprf_test_blocks_range_bits<P>(params: P)
    where
        P: Into<AtomicPatternParameters>,
    {
        let mut seeder = new_seeder();
        let rng_seed: [u8; 32] = std::array::from_fn(|_| seeder.seed().0 as u8);
        println!("oprf_test_blocks_range_bits rng_seed: {rng_seed:?}");

        let params: AtomicPatternParameters = params.into();

        let (ck, sk) = gen_keys(params);
        let oprf_ck = OprfPrivateKey::new(&ck);
        let oprf_sk = OprfServerKey::new(&oprf_ck, &ck).unwrap();

        let random_bits_per_block = sk.message_modulus.0.ilog2() as u64;

        for random_bits_count in [
            1,
            random_bits_per_block,
            random_bits_per_block + 1,
            2 * random_bits_per_block,
            (2 * random_bits_per_block) + 1,
        ] {
            let expected_num_blocks = random_bits_count.div_ceil(random_bits_per_block) as usize;

            let mut rng = rand::rngs::StdRng::from_seed(rng_seed);

            for _ in 0..50 {
                let seed_val: u128 = rand::Rng::gen(&mut rng);
                let blocks = oprf_sk
                    .generate_oblivious_pseudo_random_bits_chunks(
                        Seed(seed_val),
                        &[random_bits_count],
                        &sk,
                    )
                    .unwrap();

                assert_eq!(blocks.len(), 1);
                let blocks = blocks.into_iter().next().unwrap();
                assert_eq!(blocks.len(), expected_num_blocks);

                for (i, block) in blocks.iter().enumerate() {
                    let decrypted = ck.decrypt_message_and_carry(block);
                    let block_bits = bits_in_block(
                        i,
                        expected_num_blocks,
                        random_bits_count,
                        random_bits_per_block,
                    );
                    assert!(
                        decrypted < (1 << block_bits),
                        "block {i}: decrypted value {decrypted} >= {}",
                        1u64 << block_bits,
                    );
                }
            }
        }
    }

    #[test]
    #[allow(deprecated, reason = "OprfVersion::V1_6 is tested until removal")]
    fn prf_v1_6_derivation_ci_run_filter() {
        let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS;
        let lwe_size = params.lwe_dimension.to_lwe_size();
        let polynomial_size = params.polynomial_size;
        let message_bits: u64 = params.message_modulus.0.ilog2().into();
        let bits_per_block: u64 = (params.message_modulus.0 * params.carry_modulus.0 * 2)
            .ilog2()
            .into();
        let seed = Seed(0).into_bytes();

        let derive = |version, bit_chunks: &[u64], random_bits_per_block| {
            create_random_from_seed_modulus_switched(
                &seed,
                version,
                lwe_size,
                polynomial_size,
                bit_chunks,
                random_bits_per_block,
                bits_per_block,
            )
        };

        for bit_count in [0, 1, 2, 5, 16] {
            let (v1_6, v1_6_rle) = derive(OprfVersion::V1_6, &[bit_count], message_bits).unwrap();
            let (v1_9, v1_9_rle) = derive(OprfVersion::V1_9, &[bit_count], message_bits).unwrap();

            // Same layout and re-randomization context, different PRF inputs
            assert_eq!(v1_6_rle.0, v1_9_rle.0);
            assert_eq!(
                v1_6.iter().map(|(_, bits)| *bits).collect::<Vec<_>>(),
                v1_9.iter().map(|(_, bits)| *bits).collect::<Vec<_>>(),
            );
            if bit_count != 0 {
                assert_ne!(v1_6[0].0.mask, v1_9[0].0.mask);
            }

            let legacy = create_random_from_seed_modulus_switched_v1_6(
                &seed,
                lwe_size,
                polynomial_size,
                bit_count,
                message_bits,
            );
            assert_eq!(legacy.len(), v1_6.len());
            for (legacy, (seeded, _)) in legacy.iter().zip(&v1_6) {
                assert_eq!(legacy.mask, seeded.mask);
            }
        }

        // tfhe-rs 1.6 generated booleans with 1 random bit per block, while 1.7+ requests 1 bit
        // with message_bits random bits per block: both must produce the same 1.6 PRF input
        let (bool_v1_6, _) = derive(OprfVersion::V1_6, &[1], message_bits).unwrap();
        let legacy_bool =
            create_random_from_seed_modulus_switched_v1_6(&seed, lwe_size, polynomial_size, 1, 1);
        assert_eq!(bool_v1_6.len(), 1);
        assert_eq!(bool_v1_6[0].0.mask, legacy_bool[0].mask);

        assert!(derive(OprfVersion::V1_6, &[2, 2], message_bits).is_err());
        assert!(derive(OprfVersion::V1_9, &[2, 2], message_bits).is_ok());
    }

    #[test]
    fn prf_rle_encoding_ci_run_filter() {
        let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS;
        let lwe_size = params.lwe_dimension.to_lwe_size();
        let polynomial_size = params.polynomial_size;
        let bits_per_block: u64 = (params.message_modulus.0 * params.carry_modulus.0 * 2)
            .ilog2()
            .into();

        let (a, rle_a) = create_random_from_seed_modulus_switched(
            &Seed(0).into_bytes(),
            OprfVersion::V1_9,
            lwe_size,
            polynomial_size,
            &[1],
            2,
            bits_per_block,
        )
        .unwrap();
        let (b, rle_b) = create_random_from_seed_modulus_switched(
            &Seed(0).into_bytes(),
            OprfVersion::V1_9,
            lwe_size,
            polynomial_size,
            &[1],
            4,
            bits_per_block,
        )
        .unwrap();
        let (c, rle_c) = create_random_from_seed_modulus_switched(
            &Seed(0).into_bytes(),
            OprfVersion::V1_9,
            lwe_size,
            polynomial_size,
            &[1],
            2,
            bits_per_block - 1,
        )
        .unwrap();
        // Different bits (2 vs. 4) should produce different RLE even when all blocks encoding are
        // the same
        assert_ne!(rle_a.0, rle_b.0);
        assert_ne!(rle_a.0, rle_c.0);
        // Check the generated bytes are indeed different too
        assert_ne!(&a[0].0.mask, &b[0].0.mask);
        // Check the generated bytes are indeed different too
        assert_ne!(&a[0].0.mask, &c[0].0.mask);

        for (index, (input, random_bits_per_block, expected_rle)) in [
            (vec![1, 1], 2, vec![5u64, 2u64, 1, 1, 1, 1, 1, 1]),
            (vec![1, 1], 4, vec![5, 4, 1, 1, 1, 1, 1, 1]),
            (vec![15, 15], 2, vec![5, 2, 8, 7, 2, 1, 1, 8, 7, 2, 1, 1]),
            (
                vec![14, 1, 14, 1],
                2,
                vec![5, 2, 7, 7, 2, 1, 1, 1, 7, 7, 2, 1, 1, 1],
            ),
            (
                vec![15, 0, 15],
                2,
                vec![5, 2, 8, 7, 2, 1, 1, 0, 8, 7, 2, 1, 1],
            ),
        ]
        .into_iter()
        .enumerate()
        {
            let rle = random_bits_rle(&input, random_bits_per_block, bits_per_block);

            let expected_rle: Vec<_> = expected_rle
                .into_iter()
                .flat_map(|x| x.to_le_bytes())
                .collect();
            assert_eq!(rle.get(), &expected_rle, "Error at input #{index}");
        }
    }

    create_parameterized_test!(prf_versions {
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    });

    /// Checks that, for each [`OprfVersion`], the plain and re-randomized PRF outputs match the
    /// cleartext prediction for that version.
    fn prf_versions<P>(params: P)
    where
        P: Into<AtomicPatternParameters>,
    {
        use crate::shortint::CompactPrivateKey;
        use rand::prelude::*;

        let params: AtomicPatternParameters = params.into();
        let (cks, sks) = gen_keys(params);

        let privk: CompactPrivateKey<&[u64]> = (&cks).try_into().unwrap();
        let pubk = CompactPublicKey::new(&privk);
        let oprf_cks = OprfPrivateKey::new(&cks);
        let oprf_sks = OprfServerKey::new(&oprf_cks, &cks).unwrap();

        let seed_hasher = ReRandomizationSeedHasher::new(
            ReRandomizationHashAlgo::Shake256,
            TFHE_PRF_RERAND_DOMAIN_SEPARATOR,
        );
        let prf_rerand_context = ReRandomizationContext::new_with_hasher(
            crate::shortint::public_key::compact::TFHE_PKE_DOMAIN_SEPARATOR,
            seed_hasher,
        );

        let prf_seed: [u8; 256 / 8] = core::array::from_fn(|_| rand::thread_rng().gen());
        println!("prf_seed={prf_seed:?}");
        let bit_chunks = [64];

        let decrypt = |chunks: Vec<Vec<Ciphertext>>| -> Vec<u64> {
            chunks
                .iter()
                .flatten()
                .map(|ct| cks.decrypt_message_and_carry(ct))
                .collect()
        };

        for version in all_oprf_versions() {
            let seed = VersionedOprfSeed::new(prf_seed.as_slice(), version);
            let expected =
                expected_prf_output_cleartexts(&oprf_cks, seed, params, &bit_chunks).unwrap();

            let plain = oprf_sks
                .generate_oblivious_pseudo_random_bits_chunks(seed, &bit_chunks, &sks)
                .unwrap();
            assert_eq!(decrypt(plain), expected, "{version:?}: plain PRF");

            let re_randomized = oprf_sks
                .generate_oblivious_pseudo_random_bits_chunks_and_re_randomize(
                    seed,
                    &bit_chunks,
                    &sks,
                    &pubk,
                    None,
                    &prf_rerand_context,
                )
                .unwrap();
            assert_eq!(
                decrypt(re_randomized),
                expected,
                "{version:?}: re-randomized PRF"
            );
        }

        #[allow(deprecated, reason = "OprfVersion::V1_6 is tested until removal")]
        let v1_6_seed = VersionedOprfSeed::new(prf_seed.as_slice(), OprfVersion::V1_6);
        assert!(oprf_sks
            .generate_oblivious_pseudo_random_bits_chunks(v1_6_seed, &[2, 2], &sks)
            .is_err());
        assert!(oprf_sks
            .generate_oblivious_pseudo_random_bits_chunks_and_re_randomize(
                v1_6_seed,
                &[2, 2],
                &sks,
                &pubk,
                None,
                &prf_rerand_context,
            )
            .is_err());
    }

    create_parameterized_test!(prf_with_re_randomization {
        TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    });

    fn prf_with_re_randomization<P>(params: P)
    where
        P: Into<AtomicPatternParameters>,
    {
        use crate::shortint::CompactPrivateKey;
        use rand::prelude::*;

        let mut rng = rand::thread_rng();

        let params: AtomicPatternParameters = params.into();

        let message_bits: u64 = params.message_modulus().0.ilog2().into();

        let (cks, sks) = gen_keys(params);

        // No KS rerand
        let privk: CompactPrivateKey<&[u64]> = (&cks).try_into().unwrap();
        let pubk = CompactPublicKey::new(&privk);
        // PRF key
        let oprf_cks = OprfPrivateKey::new(&cks);
        let oprf_sks = OprfServerKey::new(&oprf_cks, &cks).unwrap();

        let prf_seed: [u8; 256 / 8] = core::array::from_fn(|_| rng.gen());
        let bit_chunks: Vec<u64> = (0..10).map(|_| rng.gen_range(0..=64)).collect();

        println!("prf_seed={prf_seed:?}");
        println!("bit_chunks={bit_chunks:?}");

        let prf_not_rerand_chunks = oprf_sks
            .generate_oblivious_pseudo_random_bits_chunks(prf_seed.as_ref(), &bit_chunks, &sks)
            .unwrap();

        // The re-randomized outputs are checked against these ones further down
        let decrypted: Vec<_> = prf_not_rerand_chunks
            .iter()
            .flatten()
            .map(|ct| cks.decrypt_message_and_carry(ct))
            .collect();

        assert_eq!(
            decrypted,
            expected_prf_output_cleartexts(&oprf_cks, prf_seed.as_ref(), params, &bit_chunks)
                .unwrap(),
            "PRF output differs from the expected cleartext PRF"
        );

        for rerand_hash_algo in [
            ReRandomizationHashAlgo::Blake3,
            ReRandomizationHashAlgo::Shake256,
        ] {
            let seed_hasher =
                ReRandomizationSeedHasher::new(rerand_hash_algo, TFHE_PRF_RERAND_DOMAIN_SEPARATOR);
            let prf_rerand_context = ReRandomizationContext::new_with_hasher(
                crate::shortint::public_key::compact::TFHE_PKE_DOMAIN_SEPARATOR,
                seed_hasher,
            );

            let prf_rerand_chunks = oprf_sks
                .generate_oblivious_pseudo_random_bits_chunks_and_re_randomize(
                    prf_seed.as_ref(),
                    &bit_chunks,
                    &sks,
                    &pubk,
                    None,
                    &prf_rerand_context,
                )
                .unwrap();

            assert_eq!(prf_not_rerand_chunks.len(), bit_chunks.len());
            assert_eq!(prf_rerand_chunks.len(), bit_chunks.len());

            for (requested_rand_bits, (prf, prf_rerand)) in bit_chunks
                .iter()
                .zip(prf_not_rerand_chunks.iter().zip(prf_rerand_chunks.iter()))
            {
                let expected_len: usize = requested_rand_bits
                    .div_ceil(message_bits)
                    .try_into()
                    .unwrap();
                assert_eq!(prf.len(), expected_len);
                assert_eq!(prf_rerand.len(), expected_len);

                for (block_idx, (prf_ct, prf_rerand_ct)) in
                    prf.iter().zip(prf_rerand.iter()).enumerate()
                {
                    let is_last_block = block_idx == expected_len - 1;
                    let expected_max_value = if is_last_block {
                        let last_block_is_full = requested_rand_bits.is_multiple_of(message_bits);
                        if last_block_is_full {
                            1 << message_bits
                        } else {
                            let remaining_bits = requested_rand_bits % message_bits;
                            1 << remaining_bits
                        }
                    } else {
                        1 << message_bits
                    };

                    let Ciphertext {
                        ct: prf_lwe,
                        degree: prf_degree,
                        message_modulus: prf_message_modulus,
                        carry_modulus: prf_carry_modulus,
                        atomic_pattern: prf_atomic_pattern,
                        .. // NoiseLevel private on purpose to avoid manual modifications
                    } = prf_ct;
                    let prf_noise_level = prf_ct.noise_level();

                    let Ciphertext {
                        ct: prf_rerand_lwe,
                        degree: prf_rerand_degree,
                        message_modulus: prf_rerand_message_modulus,
                        carry_modulus: prf_rerand_carry_modulus,
                        atomic_pattern: prf_rerand_atomic_pattern,
                        .. // NoiseLevel private on purpose to avoid manual modifications
                    } = prf_rerand_ct;
                    let prf_rerand_noise_level = prf_rerand_ct.noise_level();

                    assert_ne!(prf_lwe.as_ref(), prf_rerand_lwe.as_ref());
                    assert_eq!(prf_lwe.lwe_size(), prf_rerand_lwe.lwe_size());
                    assert_eq!(
                        prf_lwe.ciphertext_modulus(),
                        prf_rerand_lwe.ciphertext_modulus()
                    );
                    assert_eq!(prf_degree, prf_rerand_degree);
                    // Check expected max degree
                    assert_eq!(prf_degree.0, expected_max_value - 1);
                    assert_eq!(prf_message_modulus, prf_rerand_message_modulus);
                    assert_eq!(prf_carry_modulus, prf_rerand_carry_modulus);
                    assert_eq!(prf_atomic_pattern, prf_rerand_atomic_pattern);
                    assert_eq!(prf_noise_level, prf_rerand_noise_level);

                    assert_eq!(prf_noise_level, NoiseLevel::NOMINAL);

                    let prf_dec = cks.decrypt_message_and_carry(prf_ct);
                    assert!(prf_dec < expected_max_value, "invalid PRF output range");

                    let prf_rerand_dec = cks.decrypt_message_and_carry(prf_rerand_ct);
                    assert_eq!(
                        prf_dec, prf_rerand_dec,
                        "rerand PRF differs from non-rerand PRF"
                    );
                }
            }
        }
    }
}
