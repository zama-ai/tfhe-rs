#[cfg(feature = "gpu")]
use super::gpu_transcipher;
use super::{cpu_transcipher, StreamCiphertext, TranscipherSession};
use crate::conformance::ParameterSetConformant;
#[cfg(feature = "gpu")]
use crate::core_crypto::gpu::vec::GpuIndex;
#[cfg(feature = "gpu")]
use crate::core_crypto::gpu::CudaStreams;
use crate::high_level_api::backward_compatibility::transciphering::{
    CompressedOneTimePadFheSecretMaskVersions,
    CompressedSquashedNoiseOneTimePadFheSecretMaskVersions, OneTimePadFheSecretMaskVersions,
};
use crate::high_level_api::compressed_ciphertext_list::HlExpandable;
use crate::high_level_api::details::MaybeCloned;
use crate::high_level_api::errors::{
    UninitializedNoiseSquashing, UninitializedServerKey, UninitializedTranscipheringKey,
};
#[cfg(feature = "gpu")]
use crate::high_level_api::global_state::{
    cuda_clone, with_cuda_internal_keys, with_thread_local_cuda_streams_for_gpu_indexes,
};
use crate::high_level_api::global_state::{device_of_internal_keys, try_with_internal_keys};
#[cfg(feature = "gpu")]
use crate::high_level_api::keys::CudaServerKey;
use crate::high_level_api::keys::InternalServerKey;
#[cfg(feature = "gpu")]
use crate::high_level_api::traits::SquashNoiseSizeOnGpu;
use crate::high_level_api::traits::{SquashNoise, Tagged};
use crate::high_level_api::{
    CompressedCiphertextListConformanceParams,
    CompressedSquashedNoiseCiphertextListConformanceParams, SquashedNoiseCiphertextState,
};
#[cfg(feature = "gpu")]
use crate::integer::gpu::ciphertext::CudaRadixShape;
#[cfg(feature = "gpu")]
use crate::integer::gpu::transciphering::ciphers::one_time_pad::{
    get_one_time_pad_transcipher_size_on_gpu, CudaOneTimePadFheSecretMask, CudaOneTimePadState,
    CudaSquashedNoiseOneTimePadFheSecretMask,
};
#[cfg(feature = "gpu")]
use crate::integer::gpu::transciphering::CudaTranscipherSession;
use crate::named::Named;
use crate::prelude::{FheDecrypt, FheTryEncrypt};
use crate::shortint::oprf::OprfSeed;
use crate::shortint::parameters::CiphertextConformanceParams;
use crate::shortint::AtomicPatternParameters;
use crate::transciphering::{
    packed_squashed_layout,
    CompressedOneTimePadFheSecretMask as TranscipheringCompressedOneTimePadFheSecretMask,
    CompressedOneTimePadFheSecretMaskConformanceParams as TranscipheringCompressedOneTimePadFheSecretMaskConformanceParams,
    CompressedSquashedNoiseOneTimePadFheSecretMask as TranscipheringCompressedSquashedNoiseOneTimePadFheSecretMask,
    CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams as TranscipheringCompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams,
    FheKeyStream, FheKeyStreamError, KeyStreamLayout,
    OneTimePadFheSecretMask as TranscipheringOneTimePadFheSecretMask, OneTimePadFheState,
    OneTimePadPlainSecretMask,
    SquashedNoiseOneTimePadFheSecretMask as TranscipheringSquashedNoiseOneTimePadFheSecretMask,
    StreamCipherKind, Transcipherer,
};
use crate::{ClientKey, Device, ServerKey, Tag};
use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;

/// Device-polymorphic FHE-encrypted Pad
#[derive(Serialize, Deserialize, Versionize)]
#[versionize(OneTimePadFheSecretMaskVersions)]
pub struct OneTimePadFheSecretMask {
    inner: InnerOneTimePadFheSecretMask,
    tag: Tag,
}

#[derive(Serialize, Deserialize, Versionize)]
#[serde(
    from = "TranscipheringOneTimePadFheSecretMask",
    into = "TranscipheringOneTimePadFheSecretMask"
)]
#[versionize(convert = "TranscipheringOneTimePadFheSecretMask")]
enum InnerOneTimePadFheSecretMask {
    Cpu(TranscipheringOneTimePadFheSecretMask),
    #[cfg(feature = "gpu")]
    Cuda(CudaOneTimePadFheSecretMask),
}

impl Clone for InnerOneTimePadFheSecretMask {
    fn clone(&self) -> Self {
        match self {
            Self::Cpu(k) => Self::Cpu(k.clone()),
            #[cfg(feature = "gpu")]
            Self::Cuda(k) => Self::Cuda(cuda_clone(k)),
        }
    }
}

impl InnerOneTimePadFheSecretMask {
    fn current_device(&self) -> Device {
        match self {
            Self::Cpu(_) => Device::Cpu,
            #[cfg(feature = "gpu")]
            Self::Cuda(_) => Device::CudaGpu,
        }
    }

    #[allow(
        clippy::needless_pass_by_ref_mut,
        clippy::unnecessary_wraps,
        reason = "It depends on activated features"
    )]
    fn move_to_device(&mut self, target_device: Device) -> crate::Result<()> {
        let current_device = self.current_device();

        if current_device == target_device {
            #[cfg(feature = "gpu")]
            // We may not be on the correct Cuda device
            if let Self::Cuda(mask) = self {
                with_cuda_internal_keys(|keys| {
                    let streams = &keys.streams;
                    if !streams.is_on_first_gpu(mask.gpu_indexes()) {
                        *mask = mask.duplicate(streams);
                    }
                })
            }
            return Ok(());
        }

        // The common device is the CPU, the other devices transfer from and to it
        let cpu_mask = self.on_cpu();

        // Each arm builds the new self, so a transfer cannot be forgotten
        *self = match target_device {
            // self is not on the CPU here, so cpu_mask is a fresh copy that has to replace it
            Device::Cpu => Self::Cpu(cpu_mask.into_owned()),
            #[cfg(feature = "gpu")]
            Device::CudaGpu => with_cuda_internal_keys(|keys| {
                Self::Cuda(CudaOneTimePadFheSecretMask::from_cpu(
                    &cpu_mask,
                    keys.pbs_key(),
                    &keys.streams,
                ))
            }),
            #[cfg(feature = "hpu")]
            Device::Hpu => {
                return Err(crate::error!(
                    "OneTimePadFheSecretMask is not supported on HPU"
                ))
            }
        };

        Ok(())
    }

    /// Returns a ref to the inner cpu mask if self is on the CPU, otherwise, returns a copy that
    /// is on the CPU
    fn on_cpu(&self) -> MaybeCloned<'_, TranscipheringOneTimePadFheSecretMask> {
        match self {
            Self::Cpu(mask) => MaybeCloned::Borrowed(mask),
            // No server key at hand when decrypting or serializing, so the streams are those of
            // the GPUs holding the mask
            #[cfg(feature = "gpu")]
            Self::Cuda(mask) => {
                with_thread_local_cuda_streams_for_gpu_indexes(mask.gpu_indexes(), |streams| {
                    MaybeCloned::Cloned(mask.to_cpu(streams))
                })
            }
        }
    }

    /// Returns a ref to the inner mask if self is on the GPU of the server key, otherwise, returns
    /// a copy that is on it
    #[cfg(feature = "gpu")]
    fn on_gpu(&self, cuda_key: &CudaServerKey) -> MaybeCloned<'_, CudaOneTimePadFheSecretMask> {
        let streams = &cuda_key.streams;
        match self {
            Self::Cuda(mask) if streams.is_on_first_gpu(mask.gpu_indexes()) => {
                MaybeCloned::Borrowed(mask)
            }
            Self::Cuda(mask) => MaybeCloned::Cloned(mask.duplicate(streams)),
            Self::Cpu(mask) => MaybeCloned::Cloned(CudaOneTimePadFheSecretMask::from_cpu(
                mask,
                cuda_key.pbs_key(),
                streams,
            )),
        }
    }

    /// Returns the shape `self` has on the GPU, and whether [`Self::on_gpu`] borrows `self`,
    /// without allocating anything on the GPU
    #[cfg(feature = "gpu")]
    fn gpu_shape(&self, streams: &CudaStreams) -> (CudaRadixShape, bool) {
        match self {
            Self::Cuda(mask) => (mask.shape(), streams.is_on_first_gpu(mask.gpu_indexes())),
            Self::Cpu(mask) => (CudaRadixShape::of_cpu_blocks(mask.ciphertexts()), false),
        }
    }
}

/// Brings the mask back to the CPU, for serialization and for a session with a server key on
/// CPU
impl From<InnerOneTimePadFheSecretMask> for TranscipheringOneTimePadFheSecretMask {
    fn from(value: InnerOneTimePadFheSecretMask) -> Self {
        match value {
            InnerOneTimePadFheSecretMask::Cpu(k) => k,
            #[cfg(feature = "gpu")]
            InnerOneTimePadFheSecretMask::Cuda(mask) => {
                with_thread_local_cuda_streams_for_gpu_indexes(mask.gpu_indexes(), |streams| {
                    mask.to_cpu(streams)
                })
            }
        }
    }
}

impl From<TranscipheringOneTimePadFheSecretMask> for InnerOneTimePadFheSecretMask {
    fn from(value: TranscipheringOneTimePadFheSecretMask) -> Self {
        Self::Cpu(value)
    }
}

impl OneTimePadFheSecretMask {
    pub fn current_device(&self) -> Device {
        self.inner.current_device()
    }

    /// Moves (in-place) the mask to the device of the current thread-local server key
    ///
    /// Does nothing if the mask is already on this device or if no server key is set.
    /// Deserialized masks are always on the CPU.
    pub fn move_to_current_device(&mut self) -> crate::Result<()> {
        if let Some(device) = device_of_internal_keys() {
            self.inner.move_to_device(device)?;
        }
        Ok(())
    }

    #[cfg(feature = "gpu")]
    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        match &self.inner {
            InnerOneTimePadFheSecretMask::Cpu(_) => &[],
            InnerOneTimePadFheSecretMask::Cuda(mask) => mask.gpu_indexes(),
        }
    }

    fn new_cpu(mask: TranscipheringOneTimePadFheSecretMask, tag: Tag) -> Self {
        Self {
            inner: InnerOneTimePadFheSecretMask::Cpu(mask),
            tag,
        }
    }

    pub fn from_raw_parts(mask: TranscipheringOneTimePadFheSecretMask, tag: Tag) -> Self {
        Self::new_cpu(mask, tag)
    }

    pub fn into_raw_parts(self) -> (TranscipheringOneTimePadFheSecretMask, Tag) {
        (self.inner.into(), self.tag)
    }

    /// Generate a fresh FHE-encrypted pad of `n_bits` bits server-side using
    /// OPRF machinery.
    ///
    /// The pad uses the message space of the parameters (2 bits per ciphertext with the default
    /// parameters), so `n_bits` must be a multiple of this number of bits. Its noise is squashed by
    /// pairs of ciphertexts, so a pad that is meant to be squashed should hold a multiple of twice
    /// this number of bits.
    ///
    /// Pads are generated in counter mode, so the pad generated for a seed is a prefix of all
    /// the pads generated with the same seed and more bits. See
    /// [`TranscipheringOneTimePadFheSecretMask::new_random`] for details.
    ///
    /// The same seed should never be used to encrypt different data, since the generated masks
    /// would share their bits.
    pub fn new_random(seed: impl OprfSeed, n_bits: u64) -> crate::Result<Self> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let transciphering_key = cpu_key
                    .transciphering_key()
                    .ok_or(UninitializedTranscipheringKey)?;
                let shortint_sks = &cpu_key.key.key.key;
                Ok(Self::new_cpu(
                    TranscipheringOneTimePadFheSecretMask::new_random(
                        seed,
                        transciphering_key,
                        shortint_sks,
                        n_bits,
                    )
                    .map_err(|e| format!("{e}"))?,
                    cpu_key.tag.clone(),
                ))
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let mask = CudaOneTimePadFheSecretMask::new_random(
                    seed,
                    cuda_key
                        .transciphering_key()
                        .ok_or(UninitializedTranscipheringKey)?,
                    cuda_key.pbs_key(),
                    n_bits,
                    &cuda_key.streams,
                )
                .map_err(|e| format!("{e}"))?;
                Ok(Self {
                    inner: InnerOneTimePadFheSecretMask::Cuda(mask),
                    tag: cuda_key.tag.clone(),
                })
            }
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::error!(
                "OneTimePadFheSecretMask::new_random is not supported on HPU",
            )),
            None => Err(UninitializedServerKey.into()),
        })
    }

    /// Returns the GPU memory (in bytes) that [`Self::new_random`] allocates for a pad of
    /// `n_bits` bits, the pad included, or 0 when the current server key is not a GPU key.
    ///
    /// # Errors
    ///
    /// If no server key is set, if the current server key has no transciphering key, or if
    /// [`Self::new_random`] would reject `n_bits` with this key.
    #[cfg(feature = "gpu")]
    pub fn get_new_random_size_on_gpu(n_bits: u64) -> crate::Result<u64> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cuda(cuda_key)) => {
                CudaOneTimePadFheSecretMask::get_new_random_size_on_gpu(
                    cuda_key
                        .transciphering_key()
                        .ok_or(UninitializedTranscipheringKey)?,
                    cuda_key.pbs_key(),
                    n_bits,
                    &cuda_key.streams,
                )
                .map_err(|e| crate::error!("{e}"))
            }
            Some(_) => Ok(0),
            None => Err(UninitializedServerKey.into()),
        })
    }

    /// Transcipher `input` with the pad bits at its encryption counter, using the current server
    /// key.
    ///
    /// Unlike a [`TranscipherSession`], this does not consume the pad: the inputs encrypted with
    /// different parts of the same pad can be transciphered from it, in any order, each with its
    /// own bits of the pad.
    ///
    /// Transciphering the same input several times uses the same pad bits, which is not an issue.
    /// But the pad bits must never be used to encrypt different data, this is the responsibility
    /// of the encryption side.
    ///
    /// Of a pad held by another device than the current server key, a GPU server key copies
    /// only the ciphertexts that encrypt `input`. A CPU server key copies the whole pad at each
    /// call, [`Self::move_to_current_device`] avoids these copies.
    pub fn transcipher<T>(&self, input: &StreamCiphertext) -> crate::Result<T>
    where
        T: HlExpandable + Tagged,
    {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let mut state = BorrowedOneTimePadFheState {
                    secret_mask: &self.inner.on_cpu(),
                    current_counter: input.encryption_counter(),
                };
                cpu_transcipher(&mut state, input.integer(), cpu_key)
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let counter = input.encryption_counter();
                match &self.inner {
                    InnerOneTimePadFheSecretMask::Cuda(mask) => gpu_transcipher(
                        &mut CudaOneTimePadState::new_at(mask, counter),
                        input.integer(),
                        cuda_key,
                    ),
                    InnerOneTimePadFheSecretMask::Cpu(mask) => gpu_transcipher(
                        &mut CudaOneTimePadState::new_at(mask, counter),
                        input.integer(),
                        cuda_key,
                    ),
                }
            }
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::error!(
                "OneTimePadFheSecretMask::transcipher is not supported on HPU",
            )),
            None => Err(UninitializedServerKey.into()),
        })
    }

    /// Returns the GPU memory (in bytes) that [`Self::transcipher`] allocates for `input`, or 0
    /// when the current server key is not a GPU key.
    ///
    /// It covers the copy of the pad ciphertexts that encrypt `input` and the transciphering
    /// itself, whatever device holds the pad.
    ///
    /// # Errors
    ///
    /// If no server key is set, or if the current server key cannot transcipher `input`.
    #[cfg(feature = "gpu")]
    pub fn get_transcipher_size_on_gpu(&self, input: &StreamCiphertext) -> crate::Result<u64> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let sks = cuda_key.pbs_key();
                let streams = &cuda_key.streams;
                let layout = match &self.inner {
                    InnerOneTimePadFheSecretMask::Cuda(mask) => mask.layout(),
                    InnerOneTimePadFheSecretMask::Cpu(mask) => mask.layout(),
                };
                let output_layout = input
                    .integer()
                    .output_layout(cuda_key.message_modulus())
                    .map_err(|e| crate::error!("{e}"))?;
                get_one_time_pad_transcipher_size_on_gpu(
                    sks,
                    layout,
                    input.integer().inner(),
                    &output_layout,
                    streams,
                )
                .map_err(|e| crate::error!("{e}"))
            }
            Some(_) => Ok(0),
            None => Err(UninitializedServerKey.into()),
        })
    }

    /// Compress the pad using the compression key of the current server key, so that it can be
    /// stored and decompressed later to be used for transciphering.
    ///
    /// Only pads using the message space of the parameters can be compressed, which is the case
    /// of the pads generated with [`Self::new_random`]. A pad held by another device than the
    /// current server key is copied to it.
    pub fn compress(&self) -> crate::Result<CompressedOneTimePadFheSecretMask> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let compression_key = cpu_key
                    .key
                    .compression_key
                    .as_ref()
                    .ok_or_else(|| crate::error!("Compression key not set in server key"))?;

                Ok(CompressedOneTimePadFheSecretMask {
                    inner: self.inner.on_cpu().compress(&compression_key.key)?,
                    tag: cpu_key.tag.clone(),
                })
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let compression_key = cuda_key
                    .key
                    .compression_key
                    .as_ref()
                    .ok_or_else(|| crate::error!("Compression key not set in server key"))?;

                Ok(CompressedOneTimePadFheSecretMask {
                    inner: self
                        .inner
                        .on_gpu(cuda_key)
                        .compress(compression_key, &cuda_key.streams)?,
                    tag: cuda_key.tag.clone(),
                })
            }
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::error!(
                "OneTimePadFheSecretMask::compress is not supported on HPU",
            )),
            None => Err(UninitializedServerKey.into()),
        })
    }

    /// Returns the GPU memory (in bytes) that [`Self::compress`] allocates, or 0 when the current
    /// server key is not a GPU key.
    ///
    /// It covers the copy of a pad held by another device than the current server key, and the
    /// compression itself.
    ///
    /// # Errors
    ///
    /// If no server key is set, or if the current server key has no compression key.
    #[cfg(feature = "gpu")]
    pub fn get_compress_size_on_gpu(&self) -> crate::Result<u64> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let compression_key = cuda_key
                    .key
                    .compression_key
                    .as_ref()
                    .ok_or_else(|| crate::error!("Compression key not set in server key"))?;
                let streams = &cuda_key.streams;

                let compression = match &self.inner {
                    InnerOneTimePadFheSecretMask::Cuda(mask) => {
                        mask.get_compress_size_on_gpu(compression_key, streams)
                    }
                    InnerOneTimePadFheSecretMask::Cpu(mask) => {
                        CudaOneTimePadFheSecretMask::get_compress_from_cpu_size_on_gpu(
                            mask,
                            compression_key,
                            streams,
                        )
                    }
                };
                let (shape, on_gpu) = self.inner.gpu_shape(streams);
                let copy = if on_gpu { 0 } else { shape.size_on_gpu };
                Ok(copy + compression)
            }
            Some(_) => Ok(0),
            None => Err(UninitializedServerKey.into()),
        })
    }
}

/// Same as [`OneTimePadFheState`], but borrows the mask, so that several inputs can read the same
/// mask from different positions.
struct BorrowedOneTimePadFheState<'a> {
    secret_mask: &'a TranscipheringOneTimePadFheSecretMask,
    /// Current keystream bit position.
    current_counter: u64,
}

impl Transcipherer for BorrowedOneTimePadFheState<'_> {
    fn kind(&self) -> StreamCipherKind {
        StreamCipherKind::OneTimePad
    }

    fn next_keystream_bits(
        &mut self,
        _sks: &crate::shortint::ServerKey,
        n_bits: usize,
    ) -> Result<FheKeyStream, FheKeyStreamError> {
        let keystream = self
            .secret_mask
            .keystream_at(self.current_counter, n_bits)?;

        self.current_counter = self
            .current_counter
            .checked_add(u64::try_from(n_bits).unwrap())
            .unwrap();

        Ok(keystream)
    }

    fn seek(&mut self, _sks: &crate::shortint::ServerKey, target_counter: u64) {
        // setting a counter that is greater than the pad size will return an error at keystream
        // generation time
        self.current_counter = target_counter;
    }

    fn current_counter(&self) -> u64 {
        self.current_counter
    }
}

impl Tagged for OneTimePadFheSecretMask {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

impl FheTryEncrypt<OneTimePadPlainSecretMask, ClientKey> for OneTimePadFheSecretMask {
    type Error = crate::Error;

    fn try_encrypt(plain: OneTimePadPlainSecretMask, key: &ClientKey) -> Result<Self, Self::Error> {
        let cpu_mask = plain
            .encrypt(&key.key.key.key)
            .map_err(|e| format!("{e}"))?;
        let tag = key.tag.clone();
        try_with_internal_keys(|keys| match keys {
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => Ok(Self {
                inner: InnerOneTimePadFheSecretMask::Cuda(CudaOneTimePadFheSecretMask::from_cpu(
                    &cpu_mask,
                    cuda_key.pbs_key(),
                    &cuda_key.streams,
                )),
                tag,
            }),
            _ => Ok(Self::new_cpu(cpu_mask, tag)),
        })
    }
}

impl FheDecrypt<OneTimePadPlainSecretMask> for OneTimePadFheSecretMask {
    fn decrypt(&self, cks: &ClientKey) -> OneTimePadPlainSecretMask {
        self.inner.on_cpu().decrypt(&cks.key.key.key)
    }
}

impl TranscipherSession {
    /// Build a one-time-pad transcipher session bound to the current
    /// thread-local server key.
    ///
    /// A mask held by another device than the current server key is moved to it. This is the
    /// case of a deserialized mask when the server key is on GPU. There is no IV: the pad
    /// itself is the keystream, consumed from bit 0 onwards.
    pub fn one_time_pad(mut mask: OneTimePadFheSecretMask) -> crate::Result<Self> {
        mask.move_to_current_device()?;
        try_with_internal_keys(|keys| match (mask.inner, keys) {
            (InnerOneTimePadFheSecretMask::Cpu(mask), Some(InternalServerKey::Cpu(_))) => {
                let state = OneTimePadFheState::new(mask);
                Ok(Self::new_cpu(
                    crate::transciphering::TranscipherSession::OneTimePad(state),
                ))
            }
            #[cfg(feature = "gpu")]
            (InnerOneTimePadFheSecretMask::Cuda(mask), Some(InternalServerKey::Cuda(_))) => {
                let state = CudaOneTimePadState::new(mask);
                Ok(Self::new_gpu(CudaTranscipherSession::OneTimePad(state)))
            }
            #[cfg(feature = "hpu")]
            (_, Some(InternalServerKey::Hpu(_))) => Err(crate::error!(
                "TranscipherSession::one_time_pad is not supported on HPU",
            )),
            (_, None) => Err(UninitializedServerKey.into()),
            #[cfg(feature = "gpu")]
            _ => unreachable!("the mask was moved to the device of the server key"),
        })
    }
}

#[derive(Copy, Clone)]
pub struct OneTimePadFheSecretMaskConformanceParams(pub(crate) CiphertextConformanceParams);

impl<P> From<P> for OneTimePadFheSecretMaskConformanceParams
where
    P: Into<AtomicPatternParameters>,
{
    fn from(params: P) -> Self {
        Self(params.into().to_shortint_conformance_param())
    }
}

impl From<&ServerKey> for OneTimePadFheSecretMaskConformanceParams {
    fn from(sk: &ServerKey) -> Self {
        Self(sk.key.pbs_key().key.conformance_params())
    }
}

impl ParameterSetConformant for OneTimePadFheSecretMask {
    type ParameterSet = OneTimePadFheSecretMaskConformanceParams;

    fn is_conformant(&self, params: &Self::ParameterSet) -> bool {
        let Self { inner, tag: _ } = self;

        inner.on_cpu().is_conformant(&params.0)
    }
}

impl Named for OneTimePadFheSecretMask {
    const NAME: &'static str = "high_level_api::OneTimePadFheSecretMask";
}

/// FHE-encrypted pad compressed with the compression key, so that it can be stored.
///
/// It is obtained with [`OneTimePadFheSecretMask::compress`], and can be turned back into a pad
/// usable for transciphering with [`Self::decompress`].
#[derive(Clone, Serialize, Deserialize, Versionize)]
#[versionize(CompressedOneTimePadFheSecretMaskVersions)]
pub struct CompressedOneTimePadFheSecretMask {
    inner: TranscipheringCompressedOneTimePadFheSecretMask,
    tag: Tag,
}

impl CompressedOneTimePadFheSecretMask {
    pub fn from_raw_parts(mask: TranscipheringCompressedOneTimePadFheSecretMask, tag: Tag) -> Self {
        Self { inner: mask, tag }
    }

    pub fn into_raw_parts(self) -> (TranscipheringCompressedOneTimePadFheSecretMask, Tag) {
        (self.inner, self.tag)
    }

    /// Decompress the pad using the decompression key of the current server key.
    pub fn decompress(&self) -> crate::Result<OneTimePadFheSecretMask> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let decompression_key = cpu_key
                    .key
                    .decompression_key
                    .as_ref()
                    .ok_or_else(|| crate::error!("Decompression key not set in server key"))?;

                Ok(OneTimePadFheSecretMask::new_cpu(
                    self.inner.decompress(&decompression_key.key)?,
                    self.tag.clone(),
                ))
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let decompression_key = cuda_key
                    .key
                    .decompression_key
                    .as_ref()
                    .ok_or_else(|| crate::error!("Decompression key not set in server key"))?;

                Ok(OneTimePadFheSecretMask {
                    inner: InnerOneTimePadFheSecretMask::Cuda(
                        CudaOneTimePadFheSecretMask::decompress(
                            &self.inner,
                            decompression_key,
                            &cuda_key.streams,
                        )?,
                    ),
                    tag: self.tag.clone(),
                })
            }
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::error!(
                "CompressedOneTimePadFheSecretMask::decompress is not supported on HPU",
            )),
            None => Err(UninitializedServerKey.into()),
        })
    }

    /// Returns the GPU memory (in bytes) that [`Self::decompress`] allocates, or 0 when the
    /// current server key is not a GPU key.
    ///
    /// It covers the copy of the compressed pad to the GPU and its decompression.
    ///
    /// # Errors
    ///
    /// If no server key is set, or if the current server key has no decompression key.
    #[cfg(feature = "gpu")]
    pub fn get_decompress_size_on_gpu(&self) -> crate::Result<u64> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let decompression_key = cuda_key
                    .key
                    .decompression_key
                    .as_ref()
                    .ok_or_else(|| crate::error!("Decompression key not set in server key"))?;

                Ok(CudaOneTimePadFheSecretMask::get_decompress_size_on_gpu(
                    &self.inner,
                    decompression_key,
                    &cuda_key.streams,
                ))
            }
            Some(_) => Ok(0),
            None => Err(UninitializedServerKey.into()),
        })
    }
}

impl Tagged for CompressedOneTimePadFheSecretMask {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

#[derive(Clone)]
pub struct CompressedOneTimePadFheSecretMaskConformanceParams(
    pub(crate) TranscipheringCompressedOneTimePadFheSecretMaskConformanceParams,
);

impl CompressedOneTimePadFheSecretMaskConformanceParams {
    pub fn new(
        list_params: CompressedCiphertextListConformanceParams,
        layout: KeyStreamLayout,
    ) -> Self {
        Self(
            TranscipheringCompressedOneTimePadFheSecretMaskConformanceParams {
                list_params: list_params.params,
                layout,
            },
        )
    }
}

/// Conformance params for a pad generated with the message space of the server key parameters,
/// which is the layout used by [`OneTimePadFheSecretMask::new_random`].
impl TryFrom<&ServerKey> for CompressedOneTimePadFheSecretMaskConformanceParams {
    type Error = crate::Error;

    fn try_from(sks: &ServerKey) -> Result<Self, Self::Error> {
        let list_params = CompressedCiphertextListConformanceParams::try_from(sks)?;
        let layout = KeyStreamLayout::message_space(list_params.params.message_modulus)
            .ok_or_else(|| {
                crate::error!(
                    "The server key parameters are not compatible with otp mask generation",
                )
            })?;

        Ok(Self::new(list_params, layout))
    }
}

impl ParameterSetConformant for CompressedOneTimePadFheSecretMask {
    type ParameterSet = CompressedOneTimePadFheSecretMaskConformanceParams;

    fn is_conformant(&self, params: &Self::ParameterSet) -> bool {
        let Self { inner, tag: _ } = self;

        inner.is_conformant(&params.0)
    }
}

impl Named for CompressedOneTimePadFheSecretMask {
    const NAME: &'static str = "high_level_api::CompressedOneTimePadFheSecretMask";
}

/// FHE-encrypted pad whose noise has been squashed, so that it can be decrypted with the noise
/// squashing key.
///
/// It is obtained with [`SquashNoise::squash_noise`] on a [`OneTimePadFheSecretMask`]. The
/// ciphertexts of a pad generated with the default layout are packed by pairs before being
/// squashed, so such a pad must hold an even number of ciphertexts (a multiple of 4 bits with the
/// default parameters).
/// Use [`Self::compress`] to get a [`CompressedSquashedNoiseOneTimePadFheSecretMask`] that
/// can be serialized.
pub struct SquashedNoiseOneTimePadFheSecretMask {
    inner: InnerSquashedNoiseOneTimePadFheSecretMask,
    state: SquashedNoiseCiphertextState,
    tag: Tag,
}

/// Squashed on the device of the server key, it stays there until it is compressed or decrypted
enum InnerSquashedNoiseOneTimePadFheSecretMask {
    Cpu(TranscipheringSquashedNoiseOneTimePadFheSecretMask),
    #[cfg(feature = "gpu")]
    Cuda(CudaSquashedNoiseOneTimePadFheSecretMask),
}

impl InnerSquashedNoiseOneTimePadFheSecretMask {
    fn on_cpu(&self) -> MaybeCloned<'_, TranscipheringSquashedNoiseOneTimePadFheSecretMask> {
        match self {
            Self::Cpu(mask) => MaybeCloned::Borrowed(mask),
            // No server key at hand when decrypting, so the streams are those of the GPUs
            // holding the mask
            #[cfg(feature = "gpu")]
            Self::Cuda(mask) => {
                with_thread_local_cuda_streams_for_gpu_indexes(mask.gpu_indexes(), |streams| {
                    MaybeCloned::Cloned(mask.to_cpu(streams))
                })
            }
        }
    }

    /// Returns a ref to the inner mask if self is on the GPU of the server key, otherwise, returns
    /// a copy that is on it
    #[cfg(feature = "gpu")]
    fn on_gpu(
        &self,
        cuda_key: &CudaServerKey,
    ) -> MaybeCloned<'_, CudaSquashedNoiseOneTimePadFheSecretMask> {
        let streams = &cuda_key.streams;
        match self {
            Self::Cuda(mask) if streams.is_on_first_gpu(mask.gpu_indexes()) => {
                MaybeCloned::Borrowed(mask)
            }
            Self::Cuda(mask) => MaybeCloned::Cloned(mask.duplicate(streams)),
            Self::Cpu(mask) => MaybeCloned::Cloned(
                CudaSquashedNoiseOneTimePadFheSecretMask::from_cpu(mask, streams),
            ),
        }
    }

    /// Returns the size in bytes the blocks of `self` take on the GPU, and whether
    /// [`Self::on_gpu`] borrows `self`, without allocating anything on the GPU
    #[cfg(feature = "gpu")]
    fn gpu_size(&self, streams: &CudaStreams) -> (u64, bool) {
        match self {
            Self::Cuda(mask) => (
                mask.get_size_on_gpu(),
                streams.is_on_first_gpu(mask.gpu_indexes()),
            ),
            Self::Cpu(mask) => (
                CudaSquashedNoiseOneTimePadFheSecretMask::get_from_cpu_size_on_gpu(mask),
                false,
            ),
        }
    }
}

impl From<InnerSquashedNoiseOneTimePadFheSecretMask>
    for TranscipheringSquashedNoiseOneTimePadFheSecretMask
{
    fn from(value: InnerSquashedNoiseOneTimePadFheSecretMask) -> Self {
        match value {
            InnerSquashedNoiseOneTimePadFheSecretMask::Cpu(mask) => mask,
            #[cfg(feature = "gpu")]
            InnerSquashedNoiseOneTimePadFheSecretMask::Cuda(mask) => {
                with_thread_local_cuda_streams_for_gpu_indexes(mask.gpu_indexes(), |streams| {
                    mask.to_cpu(streams)
                })
            }
        }
    }
}

impl SquashedNoiseOneTimePadFheSecretMask {
    pub fn into_raw_parts(self) -> (TranscipheringSquashedNoiseOneTimePadFheSecretMask, Tag) {
        (self.inner.into(), self.tag)
    }

    /// Compress the squashed mask using the noise squashing compression key of the current
    /// server key. A mask held by another device than this key is copied to it.
    ///
    /// Returns an error if the mask comes from a decompression.
    pub fn compress(&self) -> crate::Result<CompressedSquashedNoiseOneTimePadFheSecretMask> {
        if !matches!(self.state, SquashedNoiseCiphertextState::Normal) {
            return Err(crate::error!(
                "A decompressed SquashedNoiseOneTimePadFheSecretMask cannot be compressed again",
            ));
        }

        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let compression_key = cpu_key
                    .key
                    .noise_squashing_compression_key
                    .as_ref()
                    .ok_or_else(|| {
                        crate::error!(
                            "Compression key for squashed noise data not set in server key",
                        )
                    })?;

                Ok(CompressedSquashedNoiseOneTimePadFheSecretMask {
                    inner: self.inner.on_cpu().compress(&compression_key.key),
                    tag: cpu_key.tag.clone(),
                })
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let compression_key = cuda_key
                    .key
                    .noise_squashing_compression_key
                    .as_ref()
                    .ok_or_else(|| {
                        crate::error!(
                            "Compression key for squashed noise data not set in server key",
                        )
                    })?;

                Ok(CompressedSquashedNoiseOneTimePadFheSecretMask {
                    inner: self
                        .inner
                        .on_gpu(cuda_key)
                        .compress(compression_key, &cuda_key.streams)?,
                    tag: cuda_key.tag.clone(),
                })
            }
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::error!(
                "SquashedNoiseOneTimePadFheSecretMask::compress is not supported on HPU",
            )),
            None => Err(UninitializedServerKey.into()),
        })
    }

    /// Returns the GPU memory (in bytes) that [`Self::compress`] allocates, or 0 when the current
    /// server key is not a GPU key.
    ///
    /// It covers the copy of a mask held by another device than the current server key, and the
    /// compression itself.
    ///
    /// # Errors
    ///
    /// If the mask comes from a decompression, if no server key is set, or if the current server
    /// key has no noise squashing compression key.
    #[cfg(feature = "gpu")]
    pub fn get_compress_size_on_gpu(&self) -> crate::Result<u64> {
        if !matches!(self.state, SquashedNoiseCiphertextState::Normal) {
            return Err(crate::error!(
                "A decompressed SquashedNoiseOneTimePadFheSecretMask cannot be compressed again",
            ));
        }

        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let compression_key = cuda_key
                    .key
                    .noise_squashing_compression_key
                    .as_ref()
                    .ok_or_else(|| {
                        crate::error!(
                            "Compression key for squashed noise data not set in server key",
                        )
                    })?;
                let streams = &cuda_key.streams;

                let compression = match &self.inner {
                    InnerSquashedNoiseOneTimePadFheSecretMask::Cuda(mask) => {
                        mask.get_compress_size_on_gpu(compression_key, streams)
                    }
                    InnerSquashedNoiseOneTimePadFheSecretMask::Cpu(mask) => {
                        CudaSquashedNoiseOneTimePadFheSecretMask::get_compress_from_cpu_size_on_gpu(
                            mask,
                            compression_key,
                            streams,
                        )
                    }
                };
                let (size_on_gpu, on_gpu) = self.inner.gpu_size(streams);
                let copy = if on_gpu { 0 } else { size_on_gpu };
                Ok(copy + compression)
            }
            Some(_) => Ok(0),
            None => Err(UninitializedServerKey.into()),
        })
    }
}

impl SquashNoise for OneTimePadFheSecretMask {
    type Output = SquashedNoiseOneTimePadFheSecretMask;

    /// A mask held by another device than the current server key is copied to it
    fn squash_noise(&self) -> crate::Result<Self::Output> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let noise_squashing_key = cpu_key
                    .key
                    .noise_squashing_key
                    .as_ref()
                    .ok_or(UninitializedNoiseSquashing)?;

                Ok(SquashedNoiseOneTimePadFheSecretMask {
                    inner: InnerSquashedNoiseOneTimePadFheSecretMask::Cpu(
                        self.inner
                            .on_cpu()
                            .squash_noise(&noise_squashing_key.key, &cpu_key.key.key.key)?,
                    ),
                    state: SquashedNoiseCiphertextState::Normal,
                    tag: cpu_key.tag.clone(),
                })
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let noise_squashing_key = cuda_key
                    .key
                    .noise_squashing_key
                    .as_ref()
                    .ok_or(UninitializedNoiseSquashing)?;

                Ok(SquashedNoiseOneTimePadFheSecretMask {
                    inner: InnerSquashedNoiseOneTimePadFheSecretMask::Cuda(
                        self.inner.on_gpu(cuda_key).squash_noise(
                            noise_squashing_key,
                            cuda_key.pbs_key(),
                            &cuda_key.streams,
                        )?,
                    ),
                    state: SquashedNoiseCiphertextState::Normal,
                    tag: cuda_key.tag.clone(),
                })
            }
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::error!(
                "OneTimePadFheSecretMask::squash_noise is not supported on HPU",
            )),
            None => Err(UninitializedServerKey.into()),
        })
    }
}

/// It covers the copy of a pad held by another device than the current server key, and the noise
/// squashing itself.
#[cfg(feature = "gpu")]
impl SquashNoiseSizeOnGpu for OneTimePadFheSecretMask {
    fn get_squash_noise_size_on_gpu(&self) -> crate::Result<u64> {
        try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let noise_squashing_key = cuda_key
                    .key
                    .noise_squashing_key
                    .as_ref()
                    .ok_or(UninitializedNoiseSquashing)?;
                let (sks, streams) = (cuda_key.pbs_key(), &cuda_key.streams);

                let squashing = match &self.inner {
                    InnerOneTimePadFheSecretMask::Cuda(mask) => {
                        mask.get_squash_noise_size_on_gpu(noise_squashing_key, sks, streams)
                    }
                    InnerOneTimePadFheSecretMask::Cpu(mask) => {
                        CudaOneTimePadFheSecretMask::get_squash_noise_from_cpu_size_on_gpu(
                            mask,
                            noise_squashing_key,
                            sks,
                            streams,
                        )
                    }
                };
                let (shape, on_gpu) = self.inner.gpu_shape(streams);
                let copy = if on_gpu { 0 } else { shape.size_on_gpu };
                Ok(copy + squashing)
            }
            Some(_) => Ok(0),
            None => Err(UninitializedServerKey.into()),
        })
    }
}

impl FheDecrypt<OneTimePadPlainSecretMask> for SquashedNoiseOneTimePadFheSecretMask {
    fn decrypt(&self, key: &ClientKey) -> OneTimePadPlainSecretMask {
        let decryption_key = key.private_noise_squashing_decryption_key(self.state);
        self.inner
            .on_cpu()
            .decrypt_with_key_view(&decryption_key.key)
    }
}

impl Tagged for SquashedNoiseOneTimePadFheSecretMask {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

#[derive(Serialize, Deserialize, Versionize)]
#[versionize(CompressedSquashedNoiseOneTimePadFheSecretMaskVersions)]
pub struct CompressedSquashedNoiseOneTimePadFheSecretMask {
    inner: TranscipheringCompressedSquashedNoiseOneTimePadFheSecretMask,
    tag: Tag,
}

impl CompressedSquashedNoiseOneTimePadFheSecretMask {
    /// Extracts the squashed mask from the compressed one. This does not require any key.
    pub fn decompress(&self) -> crate::Result<SquashedNoiseOneTimePadFheSecretMask> {
        Ok(SquashedNoiseOneTimePadFheSecretMask {
            inner: InnerSquashedNoiseOneTimePadFheSecretMask::Cpu(self.inner.decompress()?),
            state: SquashedNoiseCiphertextState::PostDecompression,
            tag: self.tag.clone(),
        })
    }
}

impl FheDecrypt<OneTimePadPlainSecretMask> for CompressedSquashedNoiseOneTimePadFheSecretMask {
    fn decrypt(&self, key: &ClientKey) -> OneTimePadPlainSecretMask {
        self.decompress()
            .expect("Invalid CompressedSquashedNoiseOneTimePadFheSecretMask")
            .decrypt(key)
    }
}

impl Tagged for CompressedSquashedNoiseOneTimePadFheSecretMask {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams(
    pub(crate) TranscipheringCompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams,
);

impl CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams {
    pub fn new(
        list_params: CompressedSquashedNoiseCiphertextListConformanceParams,
        layout: KeyStreamLayout,
    ) -> Self {
        Self(
            TranscipheringCompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams {
                list_params: list_params.params,
                layout,
            },
        )
    }
}

/// Conformance params for the squashed noise version of a mask generated with the message space
/// of the server key parameters, which is the layout used by
/// [`OneTimePadFheSecretMask::new_random`].
impl TryFrom<&ServerKey> for CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams {
    type Error = crate::Error;

    fn try_from(sks: &ServerKey) -> Result<Self, Self::Error> {
        let list_params = CompressedSquashedNoiseCiphertextListConformanceParams::try_from(sks)?;
        let pbs_key = &sks.key.pbs_key().key;
        let mask_layout =
            KeyStreamLayout::message_space(pbs_key.message_modulus).ok_or_else(|| {
                crate::error!(
                    "The server key parameters are not compatible with otp mask generation",
                )
            })?;
        let layout = packed_squashed_layout(
            &mask_layout,
            pbs_key.message_modulus,
            pbs_key.carry_modulus,
            pbs_key.max_noise_level,
        )
        .unwrap_or(mask_layout);

        Ok(Self::new(list_params, layout))
    }
}

impl ParameterSetConformant for CompressedSquashedNoiseOneTimePadFheSecretMask {
    type ParameterSet = CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams;

    fn is_conformant(&self, params: &Self::ParameterSet) -> bool {
        let Self { inner, tag: _ } = self;

        inner.is_conformant(&params.0)
    }
}

impl Named for CompressedSquashedNoiseOneTimePadFheSecretMask {
    const NAME: &'static str = "high_level_api::CompressedSquashedNoiseOneTimePadFheSecretMask";
}
