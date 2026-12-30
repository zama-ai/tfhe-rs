use super::ClientKey;
use crate::backward_compatibility::keys::{CompressedServerKeyVersions, ServerKeyVersions};
use crate::conformance::ParameterSetConformant;
#[cfg(feature = "gpu")]
use crate::core_crypto::gpu::CudaStreams;
#[cfg(feature = "gpu")]
use crate::high_level_api::keys::inner::CudaReRandomizationKey;
#[cfg(feature = "gpu")]
use crate::high_level_api::keys::inner::IntegerCudaServerKey;
use crate::high_level_api::keys::{
    CompressedReRandomizationKey, IntegerCompressedServerKey, IntegerServerKey, ReRandomizationKey,
};
use crate::high_level_api::re_randomization::ReRandomizationMode;
use crate::integer::ciphertext::{
    CompressedNoiseSquashingCompressionKey, NoiseSquashingCompressionKey,
    ReRandomizationKey as IntegerReRandomizationKey,
};
use crate::integer::compression_keys::{
    CompressedCompressionKey, CompressedDecompressionKey, CompressionKey, DecompressionKey,
};
#[cfg(feature = "gpu")]
use crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey as IntegerCudaReRandomizationKey;
use crate::integer::noise_squashing::{CompressedNoiseSquashingKey, NoiseSquashingKey};
use crate::integer::oprf::{CompressedOprfServerKey, OprfServerKey, OprfServerKeyView};
use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
use crate::integer::public_key::compact::CompactPublicKey;
use crate::named::Named;
use crate::prelude::Tagged;
use crate::shortint::MessageModulus;
use crate::transciphering::{CompressedTranscipheringServerKey, TranscipheringServerKey};
#[cfg(feature = "gpu")]
use crate::GpuIndex;
use crate::{Device, Tag};
#[cfg(feature = "hpu")]
pub(in crate::high_level_api) use hpu::HpuTaggedDevice;
use std::sync::Arc;
#[cfg(feature = "hpu")]
use tfhe_hpu_backend::prelude::HpuDevice;
use tfhe_versionable::Versionize;

/// Key of the server
///
/// This key contains the different keys needed to be able to do computations for
/// each data type.
///
/// For a server to be able to do some FHE computations, the client needs to send this key
/// beforehand.
///
/// Keys are stored in an Arc, so that cloning them is cheap
/// (compared to an actual clone hundreds of MB / GB), and cheap cloning is needed for
/// multithreading with less overhead)
#[derive(Clone, Versionize)]
#[versionize(ServerKeyVersions)]
pub struct ServerKey {
    pub(crate) key: Arc<IntegerServerKey>,
    pub(crate) tag: Tag,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReRandomizationSupport {
    /// The given [`ServerKey`] does not support re-randomization
    NoSupport,
    /// The given [`ServerKey`] supports re-randomization requiring the caller to provide a
    /// suitable [`CompactPublicKey`], it is considered to be deprecated.
    LegacyDedicatedCPKWithKeySwitch,
    /// The given [`ServerKey`] supports a more efficient re-randomization requiring no keyswitch.
    /// It already contains a suitable [`CompactPublicKey`] and the caller need not provide one.
    DerivedCPKWithoutKeySwitch,
}

impl ServerKey {
    pub fn new(keys: &ClientKey) -> Self {
        Self {
            key: Arc::new(IntegerServerKey::new(&keys.key)),
            tag: keys.tag.clone(),
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn into_raw_parts(
        self,
    ) -> (
        crate::integer::ServerKey,
        Option<crate::integer::key_switching_key::KeySwitchingKeyMaterial>,
        Option<CompressionKey>,
        Option<DecompressionKey>,
        Option<NoiseSquashingKey>,
        Option<NoiseSquashingCompressionKey>,
        Option<ReRandomizationKey>,
        Option<OprfServerKey>,
        Option<TranscipheringServerKey>,
        Tag,
    ) {
        let IntegerServerKey {
            key,
            cpk_key_switching_key_material,
            compression_key,
            decompression_key,
            noise_squashing_key,
            noise_squashing_compression_key,
            cpk_re_randomization_key,
            oprf_key,
            transciphering_key,
        } = Arc::unwrap_or_clone(self.key);

        (
            key,
            cpk_key_switching_key_material,
            compression_key,
            decompression_key,
            noise_squashing_key,
            noise_squashing_compression_key,
            cpk_re_randomization_key,
            oprf_key,
            transciphering_key,
            self.tag,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_parts(
        key: crate::integer::ServerKey,
        cpk_key_switching_key_material: Option<
            crate::integer::key_switching_key::KeySwitchingKeyMaterial,
        >,
        compression_key: Option<CompressionKey>,
        decompression_key: Option<DecompressionKey>,
        noise_squashing_key: Option<NoiseSquashingKey>,
        noise_squashing_compression_key: Option<NoiseSquashingCompressionKey>,
        cpk_re_randomization_key: Option<ReRandomizationKey>,
        oprf_key: Option<OprfServerKey>,
        transciphering_key: Option<TranscipheringServerKey>,
        tag: Tag,
    ) -> Self {
        Self {
            key: Arc::new(IntegerServerKey {
                key,
                cpk_key_switching_key_material,
                compression_key,
                decompression_key,
                noise_squashing_key,
                noise_squashing_compression_key,
                cpk_re_randomization_key,
                oprf_key,
                transciphering_key,
            }),
            tag,
        }
    }

    /// Returns this server key with one copy of its compute keys (keyswitching and bootstrapping)
    /// per node of `topology`, each in the memory of its node.
    ///
    /// The operations on the returned key read the copy of the node of the CPU their thread
    /// runs on. Run them on a pool from
    /// [`NumaTopology::pinned_thread_pool_builder`](crate::shortint::numa::NumaTopology::pinned_thread_pool_builder),
    /// after setting the returned key on every thread of the pool, as the server key of the
    /// high-level API is set per thread. The other keys of this server key (compression, noise
    /// squashing, dedicated OPRF key, ...) are cloned, not replicated. See
    /// [`crate::shortint::ServerKey::replicate_on_numa_nodes`] for the placement of the copies,
    /// the errors and the operations it does not support: in particular the returned key cannot be
    /// serialized, and the operations that read the compute keys outside of a lookup table do not
    /// support it, such as the oblivious pseudo-random generation (even with a dedicated OPRF key,
    /// as it reads the atomic pattern of the compute key). Keep this key for them.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::prelude::*;
    /// use tfhe::shortint::numa::NumaTopology;
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder, FheUint8};
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    ///
    /// let topology = NumaTopology::detect().unwrap();
    /// let numa_server_key = server_key.replicate_on_numa_nodes(&topology).unwrap();
    /// let pool = topology.pinned_thread_pool_builder().build().unwrap();
    /// // The server key is set per thread: set it on every thread of the pool
    /// pool.broadcast(|_| set_server_key(numa_server_key.clone()));
    ///
    /// let a = FheUint8::encrypt(100u8, &client_key);
    /// let b = FheUint8::encrypt(55u8, &client_key);
    /// let c = pool.install(|| &a + &b);
    /// let decrypted: u8 = c.decrypt(&client_key);
    /// assert_eq!(decrypted, 155);
    /// ```
    #[cfg(feature = "numa")]
    pub fn replicate_on_numa_nodes(
        &self,
        topology: &crate::shortint::numa::NumaTopology,
    ) -> crate::Result<Self> {
        let IntegerServerKey {
            key,
            cpk_key_switching_key_material,
            compression_key,
            decompression_key,
            noise_squashing_key,
            noise_squashing_compression_key,
            cpk_re_randomization_key,
            oprf_key,
            transciphering_key,
        } = &*self.key;
        Ok(Self {
            key: Arc::new(IntegerServerKey {
                key: key.replicate_on_numa_nodes(topology)?,
                cpk_key_switching_key_material: cpk_key_switching_key_material.clone(),
                compression_key: compression_key.clone(),
                decompression_key: decompression_key.clone(),
                noise_squashing_key: noise_squashing_key.clone(),
                noise_squashing_compression_key: noise_squashing_compression_key.clone(),
                cpk_re_randomization_key: cpk_re_randomization_key.clone(),
                oprf_key: oprf_key.clone(),
                transciphering_key: transciphering_key.clone(),
            }),
            tag: self.tag.clone(),
        })
    }

    pub(in crate::high_level_api) fn pbs_key(&self) -> &crate::integer::ServerKey {
        self.key.pbs_key()
    }

    /// Returns the transciphering key, which the ciphers draw their key material from.
    ///
    /// Unlike [`Self::oprf_key`] this does not fall back to another key: transciphering key
    /// material must not derive from the compute key nor from the general purpose OPRF key.
    pub(in crate::high_level_api) fn transciphering_key(
        &self,
    ) -> crate::Result<&TranscipheringServerKey> {
        self.key.transciphering_key.as_ref().ok_or_else(|| {
            crate::error!(
                "no transciphering key in this server key, \
                the config it was built from needs `enable_transciphering`"
            )
        })
    }

    /// Returns an OPRF key reference for pseudo-random generation.
    ///
    /// If a dedicated OPRF key was generated, it is used.
    /// Otherwise, falls back to the compute server key's bootstrapping key.
    pub(in crate::high_level_api) fn oprf_key(&self) -> OprfServerKeyView<'_> {
        self.key.oprf_key.as_ref().map_or_else(
            || self.pbs_key().as_oprf_key_view(),
            |dedicated| dedicated.as_view(),
        )
    }

    #[cfg(feature = "strings")]
    pub(in crate::high_level_api) fn string_key(&self) -> crate::strings::ServerKeyRef<'_> {
        crate::strings::ServerKeyRef::new(self.key.pbs_key())
    }

    pub(in crate::high_level_api) fn cpk_casting_key(
        &self,
    ) -> Option<crate::integer::key_switching_key::KeySwitchingKeyView<'_>> {
        self.key.cpk_casting_key()
    }

    pub(in crate::high_level_api) fn legacy_re_randomization_cpk_casting_key(
        &self,
    ) -> crate::Result<crate::integer::key_switching_key::KeySwitchingKeyMaterialView<'_>> {
        self.key.legacy_re_randomization_cpk_casting_key()
    }

    pub(in crate::high_level_api) fn cpk_for_re_randomization_without_keyswitch(
        &self,
    ) -> crate::Result<&CompactPublicKey> {
        let re_randomization_key = self
            .key
            .cpk_re_randomization_key
            .as_ref()
            .ok_or(crate::high_level_api::errors::UninitializedReRandKey)?;

        match re_randomization_key {
            ReRandomizationKey::LegacyDedicatedCPK { .. } => Err(crate::error!(
                "Found legacy ReRandomizationKey while requesting \
                a ReRandomizationKey without keyswitch."
            )),
            ReRandomizationKey::DerivedCPKWithoutKeySwitch { cpk } => Ok(cpk),
        }
    }

    // Note that if new rerand methods appear this function is expected to be completely changed if
    // needed
    pub(in crate::high_level_api) fn integer_re_randomization_key_from_mode<'a>(
        &'a self,
        re_randomization_mode: ReRandomizationMode<'a>,
    ) -> crate::Result<IntegerReRandomizationKey<'a>> {
        match (self.re_randomization_support(), re_randomization_mode) {
            (ReRandomizationSupport::NoSupport, _) => Err(crate::error!(
                "Tried to re-randomize with a ServerKey \
                that does not support re-randomization."
            )),
            (
                ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch,
                ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
            ) => Ok(IntegerReRandomizationKey::LegacyDedicatedCPK {
                cpk: &cpk.key.key,
                ksk: self.legacy_re_randomization_cpk_casting_key()?,
            }),
            (
                ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch,
                ReRandomizationMode::UseAvailableMode,
            ) => Err(crate::error!(
                "Tried to re-randomize with a ServerKey \
                that requires a CompactPublicKey without providing one."
            )),
            (
                ReRandomizationSupport::DerivedCPKWithoutKeySwitch,
                ReRandomizationMode::UseLegacyCPKIfNeeded { .. }
                | ReRandomizationMode::UseAvailableMode,
            ) => Ok(IntegerReRandomizationKey::DerivedCPKWithoutKeySwitch {
                cpk: self.cpk_for_re_randomization_without_keyswitch()?,
            }),
        }
    }

    pub fn supports_ciphertext_re_randomization(&self) -> bool {
        self.re_randomization_support() != ReRandomizationSupport::NoSupport
    }

    pub fn re_randomization_support(&self) -> ReRandomizationSupport {
        self.key
            .cpk_re_randomization_key
            .as_ref()
            .map_or(ReRandomizationSupport::NoSupport, |k| match k {
                ReRandomizationKey::LegacyDedicatedCPK { .. } => {
                    // Legacy case: there is support only if the casting key is present
                    if self.legacy_re_randomization_cpk_casting_key().is_ok() {
                        ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch
                    } else {
                        ReRandomizationSupport::NoSupport
                    }
                }
                ReRandomizationKey::DerivedCPKWithoutKeySwitch { .. } => {
                    ReRandomizationSupport::DerivedCPKWithoutKeySwitch
                }
            })
    }

    pub fn current_server_key_re_randomization_support() -> crate::Result<ReRandomizationSupport> {
        use crate::high_level_api::errors::UninitializedServerKey;
        use crate::high_level_api::global_state;

        global_state::try_with_internal_keys(|key| {
            key.map_or_else(
                || Err(UninitializedServerKey.into()),
                |key| match key {
                    InternalServerKey::Cpu(key) => Ok(key.re_randomization_support()),
                    #[cfg(feature = "gpu")]
                    InternalServerKey::Cuda(cuda_key) => Ok(cuda_key.re_randomization_support()),
                    #[cfg(feature = "hpu")]
                    InternalServerKey::Hpu(_device) => Ok(ReRandomizationSupport::NoSupport),
                },
            )
        })
    }

    pub fn noise_squashing_key(
        &self,
    ) -> Option<&crate::integer::noise_squashing::NoiseSquashingKey> {
        self.key.noise_squashing_key.as_ref()
    }

    pub fn supports_noise_squashing(&self) -> bool {
        self.noise_squashing_key().is_some()
    }

    pub fn supports_noise_squashing_compression(&self) -> bool {
        self.key.noise_squashing_compression_key.is_some()
    }

    pub fn supports_compression(&self) -> bool {
        self.key.compression_key.is_some()
    }

    pub fn supports_oprf(&self) -> bool {
        true
    }

    /// Returns whether a dedicated key-switching key material for the
    /// [`CompactPublicKey`] is present.
    pub fn has_cpk_key_switching_key_material(&self) -> bool {
        self.key.cpk_key_switching_key_material.is_some()
    }

    /// Returns whether a [`CompressionKey`] is present.
    pub fn has_compression_key(&self) -> bool {
        self.key.compression_key.is_some()
    }

    /// Returns whether a [`DecompressionKey`] is present.
    pub fn has_decompression_key(&self) -> bool {
        self.key.decompression_key.is_some()
    }

    /// Returns whether a [`NoiseSquashingKey`] is present.
    pub fn has_noise_squashing_key(&self) -> bool {
        self.key.noise_squashing_key.is_some()
    }

    /// Returns whether a [`NoiseSquashingCompressionKey`] is present.
    pub fn has_noise_squashing_compression_key(&self) -> bool {
        self.key.noise_squashing_compression_key.is_some()
    }

    /// Returns whether a [`ReRandomizationKey`] is present.
    pub fn has_re_randomization_key(&self) -> bool {
        self.key.cpk_re_randomization_key.is_some()
    }

    /// Returns whether a dedicated [`OprfServerKey`] is present.
    pub fn has_oprf_key(&self) -> bool {
        self.key.oprf_key.is_some()
    }

    /// Returns whether a [`TranscipheringServerKey`] is present.
    pub fn has_transciphering_key(&self) -> bool {
        self.key.transciphering_key.is_some()
    }

    pub(in crate::high_level_api) fn message_modulus(&self) -> MessageModulus {
        self.key.message_modulus()
    }

    pub(in crate::high_level_api) fn integer_compact_ciphertext_list_expansion_mode(
        &self,
    ) -> IntegerCompactCiphertextListExpansionMode<'_> {
        self.cpk_casting_key().map_or_else(
            || {
                IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(
                    self.pbs_key(),
                )
            },
            IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary,
        )
    }
}

impl Tagged for ServerKey {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

impl Named for ServerKey {
    const NAME: &'static str = "high_level_api::ServerKey";
}

impl AsRef<crate::integer::ServerKey> for ServerKey {
    fn as_ref(&self) -> &crate::integer::ServerKey {
        &self.key.key
    }
}

// By default, serde does not derives Serialize/Deserialize for `Rc` and `Arc` types
// as they can result in multiple copies, since serializing has to serialize the actual data
// not the pointer.
//
// serde has a `rc` feature to allow deriving on Arc and Rc types
// but activating it in our lib would mean also activate it for all the dependency stack,
// so tfhe-rs users would have this feature enabled on our behalf and we don't want that
// so we implement the serialization / deserialization ourselves.
//
// In the case of our ServerKey, this is fine, we expect programs to only
// serialize and deserialize the same server key only once.
// The inner `Arc` are used to make copying a server key more performant before a `set_server_key`
// in multi-threading scenarios.
#[derive(serde::Serialize)]
// We directly versionize the `ServerKey` without having to use this intermediate type.
#[cfg_attr(dylint_lib = "tfhe_lints", allow(serialize_without_versionize))]
struct SerializableServerKey<'a> {
    pub(crate) integer_key: &'a IntegerServerKey,
    pub(crate) tag: &'a Tag,
}

impl serde::Serialize for ServerKey {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        SerializableServerKey {
            integer_key: &self.key,
            tag: &self.tag,
        }
        .serialize(serializer)
    }
}

#[derive(serde::Deserialize)]
struct DeserializableServerKey {
    pub(crate) integer_key: IntegerServerKey,
    pub(crate) tag: Tag,
}

impl<'de> serde::Deserialize<'de> for ServerKey {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        DeserializableServerKey::deserialize(deserializer).map(|deserialized| Self {
            key: Arc::new(deserialized.integer_key),
            tag: deserialized.tag,
        })
    }
}

/// Compressed ServerKey
///
/// A CompressedServerKey takes much less disk space / memory space than a
/// ServerKey.
///
/// It has to be decompressed into a ServerKey in order to be usable.
///
/// Once decompressed, it is not possible to recompress the key.
#[derive(Clone, serde::Serialize, serde::Deserialize, Versionize)]
#[versionize(CompressedServerKeyVersions)]
pub struct CompressedServerKey {
    pub(crate) integer_key: IntegerCompressedServerKey,
    pub(crate) tag: Tag,
}

impl CompressedServerKey {
    pub fn new(keys: &ClientKey) -> Self {
        Self {
            integer_key: IntegerCompressedServerKey::new(&keys.key),
            tag: keys.tag.clone(),
        }
    }

    #[allow(clippy::type_complexity)]
    pub fn into_raw_parts(
        self,
    ) -> (
        crate::integer::CompressedServerKey,
        Option<crate::integer::key_switching_key::CompressedKeySwitchingKeyMaterial>,
        Option<CompressedCompressionKey>,
        Option<CompressedDecompressionKey>,
        Option<CompressedNoiseSquashingKey>,
        Option<CompressedNoiseSquashingCompressionKey>,
        Option<CompressedReRandomizationKey>,
        Option<CompressedOprfServerKey>,
        Option<CompressedTranscipheringServerKey>,
        Tag,
    ) {
        let (a, b, c, d, e, f, g, h, i) = self.integer_key.into_raw_parts();
        (a, b, c, d, e, f, g, h, i, self.tag)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn from_raw_parts(
        integer_key: crate::integer::CompressedServerKey,
        cpk_key_switching_key_material: Option<
            crate::integer::key_switching_key::CompressedKeySwitchingKeyMaterial,
        >,
        compression_key: Option<CompressedCompressionKey>,
        decompression_key: Option<CompressedDecompressionKey>,
        noise_squashing_key: Option<CompressedNoiseSquashingKey>,
        noise_squashing_compression_key: Option<CompressedNoiseSquashingCompressionKey>,
        cpk_re_randomization_key: Option<CompressedReRandomizationKey>,
        oprf_key: Option<CompressedOprfServerKey>,
        transciphering_key: Option<CompressedTranscipheringServerKey>,
        tag: Tag,
    ) -> Self {
        Self {
            integer_key: IntegerCompressedServerKey::from_raw_parts(
                integer_key,
                cpk_key_switching_key_material,
                compression_key,
                decompression_key,
                noise_squashing_key,
                noise_squashing_compression_key,
                cpk_re_randomization_key,
                oprf_key,
                transciphering_key,
            ),
            tag,
        }
    }

    /// Returns whether a dedicated key-switching key material for the
    /// [`CompactPublicKey`] is present.
    pub fn has_cpk_key_switching_key_material(&self) -> bool {
        self.integer_key.cpk_key_switching_key_material.is_some()
    }

    /// Returns whether a [`CompressedCompressionKey`] is present.
    pub fn has_compression_key(&self) -> bool {
        self.integer_key.compression_key.is_some()
    }

    /// Returns whether a [`CompressedDecompressionKey`] is present.
    pub fn has_decompression_key(&self) -> bool {
        self.integer_key.decompression_key.is_some()
    }

    /// Returns whether a [`CompressedNoiseSquashingKey`] is present.
    pub fn has_noise_squashing_key(&self) -> bool {
        self.integer_key.noise_squashing_key.is_some()
    }

    /// Returns whether a [`CompressedNoiseSquashingCompressionKey`] is present.
    pub fn has_noise_squashing_compression_key(&self) -> bool {
        self.integer_key.noise_squashing_compression_key.is_some()
    }

    /// Returns whether a [`CompressedReRandomizationKey`] is present.
    pub fn has_re_randomization_key(&self) -> bool {
        self.integer_key.cpk_re_randomization_key.is_some()
    }

    /// Returns whether a dedicated [`CompressedOprfServerKey`] is present.
    pub fn has_oprf_key(&self) -> bool {
        self.integer_key.oprf_key.is_some()
    }

    /// Returns whether a [`CompressedTranscipheringServerKey`] is present.
    pub fn has_transciphering_key(&self) -> bool {
        self.integer_key.transciphering_key.is_some()
    }

    pub fn decompress(&self) -> ServerKey {
        ServerKey {
            key: Arc::new(self.integer_key.decompress()),
            tag: self.tag.clone(),
        }
    }

    /// Decompresses the key to the default GPU
    ///
    /// # Panics
    ///
    /// Panics if the GPU does not support the configuration of the key, for example if its PBS
    /// order is not keyswitch then PBS.
    #[cfg(feature = "gpu")]
    pub fn decompress_to_gpu(&self) -> CudaServerKey {
        self.decompress_to_specific_gpu(crate::CudaGpuChoice::default())
    }

    /// Decompresses the key to the GPUs of `gpu_choice`
    ///
    /// # Panics
    ///
    /// Panics if the GPU does not support the configuration of the key, for example if its PBS
    /// order is not keyswitch then PBS.
    #[cfg(feature = "gpu")]
    pub fn decompress_to_specific_gpu(
        &self,
        gpu_choice: impl Into<crate::CudaGpuChoice>,
    ) -> CudaServerKey {
        let streams = gpu_choice.into().build_streams();
        let key = self
            .integer_key
            .expand()
            .convert_to_gpu(&streams)
            .expect("Unsupported configuration");
        CudaServerKey {
            key: Arc::new(key),
            tag: self.tag.clone(),
            streams,
        }
    }
}

impl Tagged for CompressedServerKey {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

impl Named for CompressedServerKey {
    const NAME: &'static str = "high_level_api::CompressedServerKey";
}

#[cfg(feature = "gpu")]
#[derive(Clone)]
pub struct CudaServerKey {
    pub(crate) key: Arc<IntegerCudaServerKey>,
    pub(crate) tag: Tag,
    pub(crate) streams: CudaStreams,
}

#[cfg(feature = "gpu")]
impl CudaServerKey {
    pub(crate) fn message_modulus(&self) -> crate::shortint::MessageModulus {
        self.key.key.message_modulus
    }

    pub(crate) fn pbs_key(&self) -> &crate::integer::gpu::CudaServerKey {
        &self.key.key
    }

    /// Calls `f` with the key that expands compact lists: the casting key if the key has one,
    /// otherwise the computing key, as the CPU does in
    /// [ServerKey::integer_compact_ciphertext_list_expansion_mode]
    pub(in crate::high_level_api) fn with_compact_list_expansion_key<R>(
        &self,
        f: impl FnOnce(&CudaCompactCiphertextListExpansionKey<'_>) -> R,
    ) -> R {
        match self.key.cpk_key_switching_key_material.as_ref() {
            Some(key_switching_key_material) => {
                let casting_key = CudaKeySwitchingKey {
                    key_switching_key_material,
                    dest_server_key: &self.key.key,
                };
                f(&CudaCompactCiphertextListExpansionKey::CastAndUnpack(
                    &casting_key,
                ))
            }
            None => f(&CudaCompactCiphertextListExpansionKey::UnpackAndSanitize(
                &self.key.key,
            )),
        }
    }

    /// GPU counterpart of the CPU transciphering_key, without fallback on another key either
    pub(in crate::high_level_api) fn transciphering_key(
        &self,
    ) -> crate::Result<&crate::integer::gpu::transciphering::CudaTranscipheringServerKey> {
        self.key.transciphering_key.as_ref().ok_or_else(|| {
            crate::error!(
                "no transciphering key in this server key, \
                the config it was built from needs `enable_transciphering`"
            )
        })
    }

    pub(crate) fn oprf_key(&self) -> crate::integer::gpu::CudaOprfServerKeyView<'_> {
        self.key.oprf_key.as_ref().map_or_else(
            || {
                crate::integer::gpu::GenericCudaOprfServerKey::from_borrowed_bsk(
                    &self.key.key.bootstrapping_key,
                )
            },
            |dedicated| dedicated.as_view(),
        )
    }

    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        match &self.key.key.key_switching_key {
            CudaDynamicKeyswitchingKey::KeySwitch32(ksk_32) => ksk_32.d_vec.gpu_indexes.as_slice(),
            CudaDynamicKeyswitchingKey::Standard(std_key) => std_key.d_vec.gpu_indexes.as_slice(),
        }
    }
    pub(in crate::high_level_api) fn legacy_re_randomization_cpk_casting_key(
        &self,
    ) -> crate::Result<&CudaKeySwitchingKeyMaterial> {
        self.key.legacy_re_randomization_cpk_casting_key()
    }
    pub(in crate::high_level_api) fn cpk_for_re_randomization_without_keyswitch(
        &self,
    ) -> crate::Result<&crate::integer::CompactPublicKey> {
        self.key.cpk_for_re_randomization_without_keyswitch()
    }
    pub fn re_randomization_support(&self) -> ReRandomizationSupport {
        self.key
            .cpk_re_randomization_key
            .as_ref()
            .map_or(ReRandomizationSupport::NoSupport, |k| match k {
                CudaReRandomizationKey::LegacyDedicatedCPK { .. } => {
                    if self.legacy_re_randomization_cpk_casting_key().is_ok() {
                        ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch
                    } else {
                        ReRandomizationSupport::NoSupport
                    }
                }
                CudaReRandomizationKey::DerivedCPKWithoutKeySwitch { .. } => {
                    ReRandomizationSupport::DerivedCPKWithoutKeySwitch
                }
            })
    }

    // See CPU implementation for the new logic of no KeySwitch when being added to the GPU backend
    // Note that if new rerand methods appear this function is expected to be completely changed if
    // needed
    pub(in crate::high_level_api) fn integer_re_randomization_key_from_mode<'a>(
        &'a self,
        re_randomization_mode: ReRandomizationMode<'a>,
    ) -> crate::Result<IntegerCudaReRandomizationKey<'a>> {
        match (self.re_randomization_support(), re_randomization_mode) {
            (ReRandomizationSupport::NoSupport, _) => Err(crate::error!(
                "Tried to re-randomize with a ServerKey \
                that does not support re-randomization."
            )),
            (
                ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch,
                ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
            ) => Ok(IntegerCudaReRandomizationKey::LegacyDedicatedCPK {
                cpk: &cpk.key.key,
                ksk: self.legacy_re_randomization_cpk_casting_key()?,
            }),
            (
                ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch,
                ReRandomizationMode::UseAvailableMode,
            ) => Err(crate::error!(
                "Tried to re-randomize with a ServerKey \
                that requires a CompactPublicKey without providing one."
            )),
            (
                ReRandomizationSupport::DerivedCPKWithoutKeySwitch,
                ReRandomizationMode::UseLegacyCPKIfNeeded { .. }
                | ReRandomizationMode::UseAvailableMode,
            ) => Ok(IntegerCudaReRandomizationKey::DerivedCPKWithoutKeySwitch {
                cpk: self.cpk_for_re_randomization_without_keyswitch()?,
            }),
        }
    }
}

#[cfg(feature = "gpu")]
impl Tagged for CudaServerKey {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

pub enum InternalServerKey {
    Cpu(ServerKey),
    #[cfg(feature = "gpu")]
    Cuda(CudaServerKey),
    #[cfg(feature = "hpu")]
    Hpu(HpuTaggedDevice),
}

pub enum InternalServerKeyRef<'a> {
    Cpu(&'a ServerKey),
    #[cfg(feature = "gpu")]
    Cuda(&'a CudaServerKey),
    #[cfg(feature = "hpu")]
    Hpu(&'a HpuTaggedDevice),
}

impl<'a> From<&'a InternalServerKey> for InternalServerKeyRef<'a> {
    fn from(value: &'a InternalServerKey) -> Self {
        match value {
            InternalServerKey::Cpu(sk) => InternalServerKeyRef::Cpu(sk),
            #[cfg(feature = "gpu")]
            InternalServerKey::Cuda(sk) => InternalServerKeyRef::Cuda(sk),
            #[cfg(feature = "hpu")]
            InternalServerKey::Hpu(sk) => InternalServerKeyRef::Hpu(sk),
        }
    }
}

impl<'a> From<&'a ServerKey> for InternalServerKeyRef<'a> {
    fn from(key: &'a ServerKey) -> Self {
        Self::Cpu(key)
    }
}

#[cfg(feature = "gpu")]
impl<'a> From<&'a CudaServerKey> for InternalServerKeyRef<'a> {
    fn from(key: &'a CudaServerKey) -> Self {
        Self::Cuda(key)
    }
}

impl InternalServerKey {
    /// The tag ciphertexts produced with this key are stamped with
    pub(crate) fn tag(&self) -> &Tag {
        match self {
            Self::Cpu(key) => &key.tag,
            #[cfg(feature = "gpu")]
            Self::Cuda(key) => &key.tag,
            #[cfg(feature = "hpu")]
            Self::Hpu(device) => &device.tag,
        }
    }

    pub(crate) fn device(&self) -> Device {
        match self {
            Self::Cpu(_) => Device::Cpu,
            #[cfg(feature = "gpu")]
            Self::Cuda(_) => Device::CudaGpu,
            #[cfg(feature = "hpu")]
            Self::Hpu(_) => Device::Hpu,
        }
    }
}

impl std::fmt::Debug for InternalServerKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Cpu(_) => f.debug_tuple("Cpu").finish(),
            #[cfg(feature = "gpu")]
            Self::Cuda(_) => f.debug_tuple("Cuda").finish(),
            #[cfg(feature = "hpu")]
            Self::Hpu(_) => f.debug_tuple("Hpu").finish(),
        }
    }
}

impl From<ServerKey> for InternalServerKey {
    fn from(value: ServerKey) -> Self {
        Self::Cpu(value)
    }
}
#[cfg(feature = "gpu")]
impl From<CudaServerKey> for InternalServerKey {
    fn from(value: CudaServerKey) -> Self {
        Self::Cuda(value)
    }
}

#[cfg(feature = "hpu")]
mod hpu {
    use super::*;

    pub struct HpuTaggedDevice {
        // The device holds the keys (there can only be one set of keys)
        // So we attach the tag to it instead of the key
        pub(in crate::high_level_api) device: Box<HpuDevice>,
        pub(in crate::high_level_api) tag: Tag,
    }

    impl From<(HpuDevice, CompressedServerKey)> for InternalServerKey {
        fn from((device, csks): (HpuDevice, CompressedServerKey)) -> Self {
            let CompressedServerKey { integer_key, tag } = csks;
            crate::integer::hpu::init_device(&device, integer_key.key).expect("Invalid key");
            Self::Hpu(HpuTaggedDevice {
                device: Box::new(device),
                tag,
            })
        }
    }
}

use crate::high_level_api::keys::inner::IntegerServerKeyConformanceParams;

#[cfg(feature = "gpu")]
use crate::integer::gpu::ciphertext::compact_list::CudaCompactCiphertextListExpansionKey;
#[cfg(feature = "gpu")]
use crate::integer::gpu::key_switching_key::{CudaKeySwitchingKey, CudaKeySwitchingKeyMaterial};
#[cfg(feature = "gpu")]
use crate::integer::gpu::server_key::CudaDynamicKeyswitchingKey;

impl ParameterSetConformant for ServerKey {
    type ParameterSet = IntegerServerKeyConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self { key, tag: _ } = self;

        key.is_conformant(parameter_set)
    }
}

impl ParameterSetConformant for CompressedServerKey {
    type ParameterSet = IntegerServerKeyConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self {
            integer_key,
            tag: _,
        } = self;

        integer_key.is_conformant(parameter_set)
    }
}

#[cfg(test)]
mod test {
    use crate::high_level_api::keys::inner::IntegerServerKeyConformanceParams;
    use crate::prelude::ParameterSetConformant;
    use crate::shortint::parameters::test_params::TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
    use crate::shortint::parameters::{
        OprfParameters, TranscipheringParameters,
        COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };
    use crate::shortint::prelude::LweDimension;
    use crate::shortint::ClassicPBSParameters;
    use crate::{ClientKey, CompressedServerKey, ConfigBuilder, ServerKey};

    #[test]
    fn conformance_hl_key() {
        {
            let config = ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .build();

            let ck = ClientKey::generate(config);
            let sk = ServerKey::new(&ck);

            let conformance_params = config.into();

            assert!(sk.is_conformant(&conformance_params));
        }
        {
            let config = ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .enable_compression(COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .build();

            let ck = ClientKey::generate(config);
            let sk = ServerKey::new(&ck);

            let conformance_params = config.into();

            assert!(sk.is_conformant(&conformance_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let cpk_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let casting_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let config = ConfigBuilder::with_custom_parameters(params)
                .use_dedicated_compact_public_key_parameters((cpk_params, casting_params))
                .build();

            let ck = ClientKey::generate(config);
            let sk = ServerKey::new(&ck);

            let conformance_params = config.into();

            assert!(sk.is_conformant(&conformance_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let noise_squashing_params =
                NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let config = ConfigBuilder::with_custom_parameters(params)
                .enable_noise_squashing(noise_squashing_params)
                .build();

            let ck = ClientKey::generate(config);
            let sk = ServerKey::new(&ck);

            let conformance_params = config.into();

            assert!(sk.is_conformant(&conformance_params));
        }
        // Full blockchain configuration
        {
            let meta_params = TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;

            let ck = ClientKey::generate(meta_params);
            let sk = ServerKey::new(&ck);

            let conformance_params = meta_params.into();

            assert!(sk.is_conformant(&conformance_params));
        }
    }

    #[test]
    fn broken_conformance_hl_key() {
        {
            let config = ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .build();

            let ck = ClientKey::generate(config);
            let sk = ServerKey::new(&ck);

            for modifier in [
                |sk_param: &mut ClassicPBSParameters| {
                    sk_param.lwe_dimension.0 += 1;
                },
                |sk_param: &mut ClassicPBSParameters| {
                    sk_param.polynomial_size.0 += 1;
                },
            ] {
                let mut sk_param = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

                modifier(&mut sk_param);

                let mut conformance_params = IntegerServerKeyConformanceParams::from(config);
                conformance_params.sk_param = sk_param.into();

                assert!(!sk.is_conformant(&conformance_params));
            }
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let mut cpk_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let casting_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let config = ConfigBuilder::with_custom_parameters(params)
                .use_dedicated_compact_public_key_parameters((cpk_params, casting_params))
                .build();

            let ck = ClientKey::generate(config);
            let sk = ServerKey::new(&ck);

            cpk_params.encryption_lwe_dimension.0 += 1;

            let mut conformance_params = IntegerServerKeyConformanceParams::from(config);
            conformance_params.cpk_param = Some((cpk_params, casting_params));

            assert!(!sk.is_conformant(&conformance_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
            let with_transciphering = ConfigBuilder::with_custom_parameters(params)
                .enable_transciphering(TranscipheringParameters::SameAsCompute)
                .build();
            let without_transciphering = ConfigBuilder::with_custom_parameters(params).build();

            let with_params = IntegerServerKeyConformanceParams::from(with_transciphering);
            let without_params = IntegerServerKeyConformanceParams::from(without_transciphering);

            let ck = ClientKey::generate(with_transciphering);
            let sk = ServerKey::new(&ck);

            // Key has transciphering, parameters do not.
            assert!(!sk.is_conformant(&without_params));
            assert!(sk.is_conformant(&with_params));

            // Parameters ask for transciphering, key does not have it.
            let sk_without = ServerKey::new(&ClientKey::generate(without_transciphering));
            assert!(!sk_without.is_conformant(&with_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
            let dedicated = OprfParameters {
                lwe_dimension: LweDimension(600),
            };

            let config = ConfigBuilder::with_custom_parameters(params)
                .enable_transciphering(TranscipheringParameters::DedicatedOprf(dedicated))
                .build();
            let same_as_compute_config = ConfigBuilder::with_custom_parameters(params)
                .enable_transciphering(TranscipheringParameters::SameAsCompute)
                .build();

            let ck = ClientKey::generate(config);
            let sk = ServerKey::new(&ck);
            let compressed_sk = CompressedServerKey::new(&ck);

            let dedicated_oprf_params = IntegerServerKeyConformanceParams::from(config);
            let same_as_compute_params =
                IntegerServerKeyConformanceParams::from(same_as_compute_config);

            assert!(sk.is_conformant(&dedicated_oprf_params));
            assert!(compressed_sk.is_conformant(&dedicated_oprf_params));

            assert!(!sk.is_conformant(&same_as_compute_params));
            assert!(!compressed_sk.is_conformant(&same_as_compute_params));
        }
    }

    #[test]
    fn conformance_compressed_hl_key() {
        {
            let config = ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .build();

            let ck = ClientKey::generate(config);
            let sk = CompressedServerKey::new(&ck);

            let conformance_params = config.into();

            assert!(sk.is_conformant(&conformance_params));
        }
        {
            let config = crate::ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .enable_compression(COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .build();

            let ck = ClientKey::generate(config);
            let sk = CompressedServerKey::new(&ck);

            let conformance_params = config.into();
            assert!(sk.is_conformant(&conformance_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let cpk_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let casting_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let config = ConfigBuilder::with_custom_parameters(params)
                .use_dedicated_compact_public_key_parameters((cpk_params, casting_params))
                .build();

            let ck = ClientKey::generate(config);
            let sk = CompressedServerKey::new(&ck);

            let conformance_params = config.into();

            assert!(sk.is_conformant(&conformance_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let noise_squashing_params =
                NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let config = ConfigBuilder::with_custom_parameters(params)
                .enable_noise_squashing(noise_squashing_params)
                .build();

            let ck = ClientKey::generate(config);
            let sk = CompressedServerKey::new(&ck);

            let conformance_params = config.into();

            assert!(sk.is_conformant(&conformance_params));
        }
        // Full blockchain configuration
        {
            let meta_params = TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;

            let ck = ClientKey::generate(meta_params);
            let sk = CompressedServerKey::new(&ck);

            let conformance_params = meta_params.into();

            assert!(sk.is_conformant(&conformance_params));
        }
    }

    #[test]
    fn broken_conformance_compressed_hl_key() {
        {
            let config = ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .build();

            let ck = ClientKey::generate(config);
            let sk = CompressedServerKey::new(&ck);

            for modifier in [
                |sk_param: &mut ClassicPBSParameters| {
                    sk_param.lwe_dimension.0 += 1;
                },
                |sk_param: &mut ClassicPBSParameters| {
                    sk_param.polynomial_size.0 += 1;
                },
            ] {
                let mut sk_param = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

                modifier(&mut sk_param);

                let mut conformance_params = IntegerServerKeyConformanceParams::from(config);
                conformance_params.sk_param = sk_param.into();

                assert!(!sk.is_conformant(&conformance_params));
            }
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let mut cpk_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let casting_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let config = ConfigBuilder::with_custom_parameters(params)
                .use_dedicated_compact_public_key_parameters((cpk_params, casting_params))
                .build();

            let ck = ClientKey::generate(config);
            let sk = CompressedServerKey::new(&ck);

            cpk_params.encryption_lwe_dimension.0 += 1;

            let mut conformance_params = IntegerServerKeyConformanceParams::from(config);
            conformance_params.cpk_param = Some((cpk_params, casting_params));

            assert!(!sk.is_conformant(&conformance_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
            let without_dedicated_oprf = ConfigBuilder::with_custom_parameters(params)
                .use_dedicated_oprf_key(false)
                .build();
            let with_dedicated_oprf = ConfigBuilder::with_custom_parameters(params).build();

            let without_params = IntegerServerKeyConformanceParams::from(without_dedicated_oprf);
            let with_params = IntegerServerKeyConformanceParams::from(with_dedicated_oprf);

            let ck = ClientKey::generate(without_dedicated_oprf);
            let sk = CompressedServerKey::new(&ck);

            assert!(!sk.is_conformant(&with_params));
            assert!(sk.is_conformant(&without_params));
        }
        {
            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
            let with_transciphering = ConfigBuilder::with_custom_parameters(params)
                .enable_transciphering(TranscipheringParameters::SameAsCompute)
                .build();
            let without_transciphering = ConfigBuilder::with_custom_parameters(params).build();

            let with_params = IntegerServerKeyConformanceParams::from(with_transciphering);
            let without_params = IntegerServerKeyConformanceParams::from(without_transciphering);

            let ck = ClientKey::generate(with_transciphering);
            let sk = CompressedServerKey::new(&ck);

            assert!(!sk.is_conformant(&without_params));
            assert!(sk.is_conformant(&with_params));

            let sk_without = CompressedServerKey::new(&ClientKey::generate(without_transciphering));
            assert!(!sk_without.is_conformant(&with_params));
        }
    }
}
