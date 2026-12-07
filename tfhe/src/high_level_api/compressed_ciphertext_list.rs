#[cfg(feature = "gpu")]
use crate::high_level_api::global_state::cuda_clone;
use std::num::NonZero;
use tfhe_safe_serialize::ParameterSetConformant;
use tfhe_versionable::Versionize;

use super::details::MaybeCloned;
#[cfg(feature = "gpu")]
use super::global_state::with_thread_local_cuda_streams_for_gpu_indexes;
use super::keys::InternalServerKey;
#[cfg(feature = "gpu")]
use super::GpuIndex;
use crate::backward_compatibility::compressed_ciphertext_list::CompressedCiphertextListVersions;
#[cfg(feature = "gpu")]
use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::GlweCiphertextConformanceParams;
use crate::high_level_api::booleans::InnerBoolean;
use crate::high_level_api::errors::UninitializedServerKey;
#[cfg(feature = "gpu")]
use crate::high_level_api::global_state;
use crate::high_level_api::global_state::device_of_internal_keys;
#[cfg(feature = "gpu")]
use crate::high_level_api::global_state::with_cuda_internal_keys;
use crate::high_level_api::integers::{FheIntId, FheUintId};
use crate::high_level_api::re_randomization::ReRandomizationMetadata;
use crate::integer::ciphertext::{DataKind, Expandable};
use crate::integer::compression_keys::DecompressionKey;
#[cfg(feature = "gpu")]
use crate::integer::gpu::ciphertext::compressed_ciphertext_list::{
    CudaCompressedCiphertextList, CudaExpandable,
};
#[cfg(feature = "gpu")]
use crate::integer::gpu::ciphertext::CudaRadixCiphertext;
#[cfg(feature = "gpu")]
use crate::integer::gpu::list_compression::server_keys::CudaDecompressionKey;
#[cfg(feature = "gpu")]
use crate::integer::parameters::LweDimension;
use crate::named::Named;
use crate::prelude::{CiphertextList, Tagged};
use crate::shortint::parameters::{
    CompressedCiphertextListConformanceParams as ShortintCompressedCiphertextListConformanceParams,
    CompressionParameters,
};
use crate::shortint::{AtomicPatternParameters, Ciphertext};
#[cfg(feature = "gpu")]
use crate::shortint::{CarryModulus, MessageModulus};
use crate::{Device, FheBool, FheInt, FheUint, ServerKey, Tag};
use serde::{Deserialize, Serialize};

impl<Id: FheUintId> HlCompressible for FheUint<Id> {
    fn compress_into(self, messages: &mut Vec<(ToBeCompressed, DataKind)>) {
        match self.ciphertext {
            crate::high_level_api::integers::unsigned::RadixCiphertext::Cpu(cpu_radix) => {
                let blocks = cpu_radix.blocks;
                if let Some(n) = NonZero::new(blocks.len()) {
                    let kind = DataKind::Unsigned(n);
                    messages.push((ToBeCompressed::Cpu(blocks), kind));
                }
            }
            #[cfg(feature = "gpu")]
            crate::high_level_api::integers::unsigned::RadixCiphertext::Cuda(gpu_radix) => {
                let blocks = gpu_radix.ciphertext;
                if let Some(n) = NonZero::new(blocks.info.blocks.len()) {
                    let kind = DataKind::Unsigned(n);
                    messages.push((ToBeCompressed::Cuda(blocks), kind));
                }
            }
            #[cfg(feature = "hpu")]
            crate::high_level_api::integers::unsigned::RadixCiphertext::Hpu(_) => {
                panic!("HPU does not support compression");
            }
        }
    }

    fn get_re_randomization_metadata(&self) -> ReRandomizationMetadata {
        self.re_randomization_metadata.clone()
    }
}
impl<Id: FheIntId> HlCompressible for FheInt<Id> {
    fn compress_into(self, messages: &mut Vec<(ToBeCompressed, DataKind)>) {
        match self.ciphertext {
            crate::high_level_api::integers::signed::SignedRadixCiphertext::Cpu(cpu_radix) => {
                let blocks = cpu_radix.blocks;
                if let Some(n) = NonZero::new(blocks.len()) {
                    let kind = DataKind::Signed(n);
                    messages.push((ToBeCompressed::Cpu(blocks), kind));
                }
            }
            #[cfg(feature = "gpu")]
            crate::high_level_api::integers::signed::SignedRadixCiphertext::Cuda(gpu_radix) => {
                let blocks = gpu_radix.ciphertext;
                if let Some(n) = NonZero::new(blocks.info.blocks.len()) {
                    let kind = DataKind::Signed(n);
                    messages.push((ToBeCompressed::Cuda(blocks), kind));
                }
            }
        }
    }

    fn get_re_randomization_metadata(&self) -> ReRandomizationMetadata {
        self.re_randomization_metadata.clone()
    }
}
impl HlCompressible for FheBool {
    fn compress_into(self, messages: &mut Vec<(ToBeCompressed, DataKind)>) {
        match self.ciphertext {
            InnerBoolean::Cpu(cpu_bool) => {
                let kind = DataKind::Boolean;
                messages.push((ToBeCompressed::Cpu(vec![cpu_bool.0]), kind));
            }
            #[cfg(feature = "gpu")]
            InnerBoolean::Cuda(cuda_bool) => {
                let kind = DataKind::Boolean;
                messages.push((ToBeCompressed::Cuda(cuda_bool.0.ciphertext), kind));
            }
            #[cfg(feature = "hpu")]
            InnerBoolean::Hpu(_) => panic!("HPU does not support compression"),
        }
    }

    fn get_re_randomization_metadata(&self) -> ReRandomizationMetadata {
        self.re_randomization_metadata.clone()
    }
}

impl<Id: FheUintId> HlExpandable for FheUint<Id> {
    fn set_re_randomization_metadata(&mut self, meta: ReRandomizationMetadata) {
        self.re_randomization_metadata = meta;
    }
}
impl<Id: FheIntId> HlExpandable for FheInt<Id> {
    fn set_re_randomization_metadata(&mut self, meta: ReRandomizationMetadata) {
        self.re_randomization_metadata = meta;
    }
}
impl HlExpandable for FheBool {
    fn set_re_randomization_metadata(&mut self, meta: ReRandomizationMetadata) {
        self.re_randomization_metadata = meta;
    }
}

#[cfg(not(feature = "gpu"))]
pub trait HlExpandable: Expandable {
    /// Sets the metadata of the ciphertext from the ones in the compressed list
    // Defined as an empty default method for backward compatibility
    fn set_re_randomization_metadata(&mut self, _meta: ReRandomizationMetadata) {}
}
#[cfg(feature = "gpu")]
pub trait HlExpandable: Expandable + CudaExpandable {
    fn set_re_randomization_metadata(&mut self, _meta: ReRandomizationMetadata) {}
}

pub trait HlCompressible {
    /// Adds a ciphertext to be compressed.
    ///
    /// This should push at most one single element at the end of the `messages` vec
    fn compress_into(self, messages: &mut Vec<(ToBeCompressed, DataKind)>);
    fn get_re_randomization_metadata(&self) -> ReRandomizationMetadata {
        ReRandomizationMetadata::default()
    }
}

pub enum ToBeCompressed {
    Cpu(Vec<Ciphertext>),
    #[cfg(feature = "gpu")]
    Cuda(CudaRadixCiphertext),
}

pub struct CompressedCiphertextListBuilder {
    inner: Vec<(ToBeCompressed, DataKind)>,
    rerandomization_metadata: Vec<ReRandomizationMetadata>,
}

impl CompressedCiphertextListBuilder {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            inner: vec![],
            rerandomization_metadata: vec![],
        }
    }

    pub fn push<T>(&mut self, value: T) -> &mut Self
    where
        T: HlCompressible,
    {
        let size_before = self.inner.len();
        let meta = value.get_re_randomization_metadata();
        value.compress_into(&mut self.inner);

        let size_after = self.inner.len();

        // `compress_into` should only push a single element at the end of the builder
        assert!(size_before <= size_after);
        assert!(size_after - size_before <= 1);
        if size_after - size_before == 1 {
            self.rerandomization_metadata.push(meta)
        }
        self
    }

    pub fn extend<T>(&mut self, values: impl Iterator<Item = T>) -> &mut Self
    where
        T: HlCompressible,
    {
        for value in values {
            self.push(value);
        }
        self
    }

    pub fn build(&self) -> crate::Result<CompressedCiphertextList> {
        if self.inner.len() != self.rerandomization_metadata.len() {
            return Err(crate::Error::new("Invalid CompressedCiphertextListBuilder, ct and metadata lists should have the same length".to_owned()));
        }

        crate::high_level_api::global_state::try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let mut flat_cpu_blocks = vec![];
                for (element, _) in &self.inner {
                    match element {
                        ToBeCompressed::Cpu(cpu_blocks) => {
                            flat_cpu_blocks.extend_from_slice(cpu_blocks.as_slice());
                        }
                        #[cfg(feature = "gpu")]
                        ToBeCompressed::Cuda(cuda_radix) => {
                            with_thread_local_cuda_streams_for_gpu_indexes(
                                cuda_radix.d_blocks.0.d_vec.gpu_indexes.as_slice(),
                                |streams| {
                                    flat_cpu_blocks.append(&mut cuda_radix.to_cpu_blocks(streams));
                                },
                            );
                        }
                    }
                }
                cpu_key
                    .key
                    .compression_key
                    .as_ref()
                    .ok_or_else(|| {
                        crate::Error::new("Compression key not set in server key".to_owned())
                    })
                    .map(|compression_key| {
                        let compressed_list = compression_key
                            .key
                            .compress_ciphertexts_into_list(&flat_cpu_blocks);
                        let info = self.inner.iter().map(|(_, kind)| *kind).collect();

                        CompressedCiphertextList {
                            inner: InnerCompressedCiphertextList::Cpu(
                                crate::integer::ciphertext::CompressedCiphertextList {
                                    packed_list: compressed_list,
                                    info,
                                },
                            ),
                            tag: cpu_key.tag.clone(),
                            re_randomization_metadata: self.rerandomization_metadata.clone(),
                        }
                    })
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => {
                let mut cuda_radixes = vec![];
                for (element, _) in &self.inner {
                    match element {
                        ToBeCompressed::Cpu(cpu_blocks) => {
                            let streams = &cuda_key.streams;
                            cuda_radixes
                                .push(CudaRadixCiphertext::from_cpu_blocks(cpu_blocks, streams));
                        }
                        #[cfg(feature = "gpu")]
                        ToBeCompressed::Cuda(cuda_radix) => {
                            {
                                let streams = &cuda_key.streams;
                                cuda_radixes.push(cuda_radix.duplicate(streams));
                            };
                        }
                    }
                }

                cuda_key
                    .key
                    .compression_key
                    .as_ref()
                    .ok_or_else(|| {
                        crate::Error::new("Compression key not set in server key".to_owned())
                    })
                    .map(|compression_key| {
                        let packed_list = {
                            let streams = &cuda_key.streams;
                            compression_key
                                .compress_ciphertexts_into_list(cuda_radixes.as_slice(), streams)
                        };
                        let info = self.inner.iter().map(|(_, kind)| *kind).collect();

                        let compressed_list = CudaCompressedCiphertextList { packed_list, info };

                        CompressedCiphertextList {
                            inner: InnerCompressedCiphertextList::Cuda(compressed_list),
                            tag: cuda_key.tag.clone(),
                            re_randomization_metadata: self.rerandomization_metadata.clone(),
                        }
                    })
            }
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::Error::new(
                "Hpu does not support compression".to_string(),
            )),
            None => Err(UninitializedServerKey.into()),
        })
    }
    #[cfg(feature = "gpu")]
    pub fn get_size_on_gpu(&self) -> crate::Result<u64> {
        global_state::with_internal_keys(|key| {
            if let InternalServerKey::Cuda(cuda_key) = key {
                let streams = &cuda_key.streams;
                let mut num_lwes = 0;
                let mut lwe_dimension = LweDimension(0);
                let mut message_modulus = MessageModulus(0);
                let mut carry_modulus = CarryModulus(0);
                for (element, _) in &self.inner {
                    match element {
                        ToBeCompressed::Cpu(cpu_blocks) => {
                            if let Some(block) = cpu_blocks.first() {
                                num_lwes += cpu_blocks.len();
                                lwe_dimension = block.ct.lwe_size().to_lwe_dimension();
                                message_modulus = block.message_modulus;
                                carry_modulus = block.carry_modulus;
                            }
                        }
                        ToBeCompressed::Cuda(cuda_radix) => {
                            num_lwes += cuda_radix.d_blocks.0.lwe_ciphertext_count.0;
                            lwe_dimension = cuda_radix.d_blocks.0.lwe_dimension;
                            message_modulus =
                                cuda_radix.info.blocks.first().unwrap().message_modulus;
                            carry_modulus = cuda_radix.info.blocks.first().unwrap().carry_modulus;
                        }
                    }
                }
                // Every input is moved to the GPU or duplicated by the build
                let copies =
                    (num_lwes * lwe_dimension.to_lwe_size().0 * std::mem::size_of::<u64>()) as u64;
                cuda_key
                    .key
                    .compression_key
                    .as_ref()
                    .ok_or_else(|| {
                        crate::Error::new("Compression key not set in server key".to_owned())
                    })
                    .map(|compression_key| {
                        copies
                            + compression_key.get_compression_size_on_gpu(
                                num_lwes as u32,
                                lwe_dimension,
                                message_modulus,
                                carry_modulus,
                                streams,
                            )
                    })
            } else {
                Ok(0)
            }
        })
    }
}

#[derive(Serialize, Deserialize, Versionize)]
#[serde(
    from = "crate::integer::ciphertext::CompressedCiphertextList",
    into = "crate::integer::ciphertext::CompressedCiphertextList"
)]
#[versionize(convert = "crate::integer::ciphertext::CompressedCiphertextList")]
pub(crate) enum InnerCompressedCiphertextList {
    Cpu(crate::integer::ciphertext::CompressedCiphertextList),
    #[cfg(feature = "gpu")]
    Cuda(crate::integer::gpu::ciphertext::compressed_ciphertext_list::CudaCompressedCiphertextList),
}

impl Clone for InnerCompressedCiphertextList {
    fn clone(&self) -> Self {
        match self {
            Self::Cpu(inner) => Self::Cpu(inner.clone()),
            #[cfg(feature = "gpu")]
            Self::Cuda(inner) => Self::Cuda(cuda_clone(inner)),
        }
    }
}

impl From<InnerCompressedCiphertextList> for crate::integer::ciphertext::CompressedCiphertextList {
    fn from(value: InnerCompressedCiphertextList) -> Self {
        value
            .into_cpu()
            .expect("Failed to copy the compressed list to the CPU")
    }
}

impl From<crate::integer::ciphertext::CompressedCiphertextList> for InnerCompressedCiphertextList {
    fn from(value: crate::integer::ciphertext::CompressedCiphertextList) -> Self {
        Self::Cpu(value)
    }
}

impl InnerCompressedCiphertextList {
    fn current_device(&self) -> crate::Device {
        match self {
            Self::Cpu(_) => crate::Device::Cpu,
            #[cfg(feature = "gpu")]
            Self::Cuda(_) => crate::Device::CudaGpu,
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
            if let Self::Cuda(cuda_ct) = self {
                with_cuda_internal_keys(|keys| {
                    let streams = &keys.streams;
                    if !streams.is_on_first_gpu(cuda_ct.gpu_indexes()) {
                        *cuda_ct = cuda_ct.duplicate(streams);
                    }
                })
            }
            return Ok(());
        }

        // The logic is that the common device is the CPU, all other devices
        // know how to transfer from and to CPU.

        // So we first transfer to CPU
        let cpu_ct = self.on_cpu()?;

        // Then we can transfer the desired device
        // Each arm builds the new self, so a transfer cannot be forgotten
        *self = match target_device {
            // self is not on the CPU here, so cpu_ct is a fresh copy that has to replace it
            Device::Cpu => Self::Cpu(cpu_ct.into_owned()),
            #[cfg(feature = "gpu")]
            Device::CudaGpu => {
                let new_inner = with_cuda_internal_keys(|keys| {
                    let streams = &keys.streams;
                    cpu_ct.to_cuda_compressed_ciphertext_list(streams)
                });
                Self::Cuda(new_inner)
            }
            #[cfg(feature = "hpu")]
            Device::Hpu => {
                panic!("HPU does not support compression");
            }
        };

        Ok(())
    }

    #[allow(clippy::unnecessary_wraps, reason = "It depends on activated features")]
    fn on_cpu(
        &self,
    ) -> crate::Result<MaybeCloned<'_, crate::integer::ciphertext::CompressedCiphertextList>> {
        match self {
            Self::Cpu(cpu_ct) => Ok(MaybeCloned::Borrowed(cpu_ct)),
            #[cfg(feature = "gpu")]
            Self::Cuda(cuda_ct) => {
                with_thread_local_cuda_streams_for_gpu_indexes(cuda_ct.gpu_indexes(), |streams| {
                    cuda_ct.to_compressed_ciphertext_list(streams)
                })
                .map(MaybeCloned::Cloned)
            }
        }
    }

    #[allow(clippy::unnecessary_wraps, reason = "It depends on activated features")]
    fn into_cpu(self) -> crate::Result<crate::integer::ciphertext::CompressedCiphertextList> {
        match self {
            Self::Cpu(cpu_ct) => Ok(cpu_ct),
            #[cfg(feature = "gpu")]
            Self::Cuda(cuda_ct) => {
                with_thread_local_cuda_streams_for_gpu_indexes(cuda_ct.gpu_indexes(), |streams| {
                    cuda_ct.to_compressed_ciphertext_list(streams)
                })
            }
        }
    }

    #[cfg(feature = "gpu")]
    fn on_gpu(
        &self,
        streams: &CudaStreams,
    ) -> MaybeCloned<
        '_,
        crate::integer::gpu::ciphertext::compressed_ciphertext_list::CudaCompressedCiphertextList,
    > {
        match self {
            Self::Cpu(cpu_ct) => {
                let cuda_ct = cpu_ct.to_cuda_compressed_ciphertext_list(streams);
                MaybeCloned::Cloned(cuda_ct)
            }
            Self::Cuda(cuda_ct) => {
                if streams.is_on_first_gpu(cuda_ct.gpu_indexes()) {
                    MaybeCloned::Borrowed(cuda_ct)
                } else {
                    MaybeCloned::Cloned(cuda_ct.duplicate(streams))
                }
            }
        }
    }

    pub(crate) fn info(&self) -> &[DataKind] {
        match self {
            Self::Cpu(compressed_ciphertext_list) => &compressed_ciphertext_list.info,
            #[cfg(feature = "gpu")]
            Self::Cuda(compressed_ciphertext_list) => &compressed_ciphertext_list.info,
        }
    }
}

#[derive(Clone, Serialize, Deserialize, Versionize)]
#[versionize(CompressedCiphertextListVersions)]
pub struct CompressedCiphertextList {
    pub(in crate::high_level_api) inner: InnerCompressedCiphertextList,
    pub(in crate::high_level_api) tag: Tag,
    pub(in crate::high_level_api) re_randomization_metadata: Vec<ReRandomizationMetadata>,
}

impl Named for CompressedCiphertextList {
    const NAME: &'static str = "high_level_api::CompressedCiphertextList";
}

impl Tagged for CompressedCiphertextList {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

#[derive(Copy, Clone)]
pub struct CompressedCiphertextListConformanceParams {
    pub(in crate::high_level_api) params: ShortintCompressedCiphertextListConformanceParams,
}

impl<P: Into<AtomicPatternParameters>> From<(P, CompressionParameters)>
    for CompressedCiphertextListConformanceParams
{
    fn from((compute_params, compression_params): (P, CompressionParameters)) -> Self {
        Self {
            params: ShortintCompressedCiphertextListConformanceParams::from_params(
                compute_params.into(),
                compression_params,
            ),
        }
    }
}

impl TryFrom<&ServerKey> for CompressedCiphertextListConformanceParams {
    type Error = crate::Error;

    fn try_from(sks: &ServerKey) -> Result<Self, Self::Error> {
        let compression_key = &sks
            .key
            .compression_key
            .as_ref()
            .ok_or_else(|| crate::Error::new("Compression key not set in server key".to_owned()))?
            .key;
        let packing_ksk = &compression_key.packing_key_switching_key;
        let compute_params = sks.key.pbs_key().key.conformance_params();

        Ok(Self {
            params: ShortintCompressedCiphertextListConformanceParams {
                ct_params: GlweCiphertextConformanceParams {
                    glwe_dim: packing_ksk.output_glwe_size().to_glwe_dimension(),
                    polynomial_size: packing_ksk.output_polynomial_size(),
                    ct_modulus: compute_params.ct_params.ct_modulus,
                },
                lwe_per_glwe: compression_key.lwe_per_glwe,
                message_modulus: compute_params.message_modulus,
                carry_modulus: compute_params.carry_modulus,
                atomic_pattern: compute_params.atomic_pattern,
                storage_log_modulus: compression_key.storage_log_modulus,
            },
        })
    }
}

impl ParameterSetConformant for CompressedCiphertextList {
    type ParameterSet = CompressedCiphertextListConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self {
            inner,
            tag: _,
            re_randomization_metadata,
        } = self;

        re_randomization_metadata.len() == inner.info().len()
            && inner
                .on_cpu()
                .is_ok_and(|list| list.is_conformant(&parameter_set.params))
    }
}

impl CiphertextList for CompressedCiphertextList {
    fn len(&self) -> usize {
        match &self.inner {
            InnerCompressedCiphertextList::Cpu(inner) => inner.len(),
            #[cfg(feature = "gpu")]
            InnerCompressedCiphertextList::Cuda(inner) => inner.len(),
        }
    }

    fn is_empty(&self) -> bool {
        match &self.inner {
            InnerCompressedCiphertextList::Cpu(inner) => inner.len() == 0,
            #[cfg(feature = "gpu")]
            InnerCompressedCiphertextList::Cuda(inner) => inner.len() == 0,
        }
    }

    fn get_kind_of(&self, index: usize) -> Option<crate::FheTypes> {
        match &self.inner {
            InnerCompressedCiphertextList::Cpu(inner) => {
                inner.get_kind_of(index).and_then(|data_kind| {
                    crate::FheTypes::from_data_kind(data_kind, inner.packed_list.message_modulus()?)
                })
            }
            #[cfg(feature = "gpu")]
            InnerCompressedCiphertextList::Cuda(inner) => {
                inner.get_kind_of(index).and_then(|data_kind| {
                    crate::FheTypes::from_data_kind(data_kind, inner.packed_list.message_modulus()?)
                })
            }
        }
    }

    fn get<T>(&self, index: usize) -> crate::Result<Option<T>>
    where
        T: HlExpandable + Tagged,
    {
        // We use the server key to know where computation should happen,
        // if the data is not on the correct device, a temporary copy (and transfer) will happen
        //
        // This should be mitigated by the fact that the deserialization uses the current sks as a
        // hint on where to move data.
        crate::high_level_api::global_state::try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => cpu_key
                .key
                .decompression_key
                .as_ref()
                .ok_or_else(|| {
                    crate::Error::new("Compression key not set in server key".to_owned())
                })
                .and_then(|decompression_key| {
                    self.get_using_key(index, decompression_key, &cpu_key.tag)
                }),
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(cuda_key)) => cuda_key
                .key
                .decompression_key
                .as_ref()
                .ok_or_else(|| {
                    crate::Error::new("Compression key not set in server key".to_owned())
                })
                .and_then(|decompression_key| {
                    self.get_using_cuda_key(
                        index,
                        decompression_key,
                        &cuda_key.streams,
                        &cuda_key.tag,
                    )
                }),
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => {
                panic!("HPU does not support compression");
            }
            None => Err(UninitializedServerKey.into()),
        })
    }

    #[cfg(feature = "gpu")]
    fn get_decompression_size_on_gpu(&self, index: usize) -> crate::Result<Option<u64>> {
        global_state::with_internal_keys(|key| {
            if let InternalServerKey::Cuda(cuda_key) = key {
                let streams = &cuda_key.streams;
                match &self.inner {
                    InnerCompressedCiphertextList::Cpu(ct_list) => cuda_key
                        .key
                        .decompression_key
                        .as_ref()
                        .ok_or_else(|| {
                            crate::Error::new("Compression key not set in server key".to_owned())
                        })
                        .and_then(|decompression_key| {
                            // The whole packed list is copied to the GPU before decompressing
                            let copy = ct_list
                                .packed_list
                                .modulus_switched_glwe_ciphertext_list
                                .iter()
                                .map(|ct| ct.packed_integers().packed_coeffs().len())
                                .sum::<usize>()
                                * std::mem::size_of::<u64>();
                            ct_list
                                .get_decompression_size_on_gpu(index, decompression_key, streams)
                                .map(|size| size.map(|size| size + copy as u64))
                        }),
                    InnerCompressedCiphertextList::Cuda(cuda_ct_list) => cuda_key
                        .key
                        .decompression_key
                        .as_ref()
                        .ok_or_else(|| {
                            crate::Error::new("Compression key not set in server key".to_owned())
                        })
                        .and_then(|decompression_key| {
                            // A list that is not on the GPU of the key is copied there
                            let copy = if streams.is_on_first_gpu(cuda_ct_list.gpu_indexes()) {
                                0
                            } else {
                                cuda_ct_list.packed_list.data.len() * std::mem::size_of::<u64>()
                            };
                            cuda_ct_list
                                .get_decompression_size_on_gpu(index, decompression_key, streams)
                                .map(|size| size.map(|size| size + copy as u64))
                        }),
                }
            } else {
                Ok(Some(0))
            }
        })
    }
}

impl CompressedCiphertextList {
    /// # Panics
    ///
    /// Panics if the list is on a GPU and its metadata are incorrect
    pub fn into_raw_parts(
        self,
    ) -> (
        crate::integer::ciphertext::CompressedCiphertextList,
        Tag,
        Vec<ReRandomizationMetadata>,
    ) {
        let Self {
            inner,
            tag,
            re_randomization_metadata,
        } = self;
        match inner {
            InnerCompressedCiphertextList::Cpu(inner) => (inner, tag, re_randomization_metadata),
            #[cfg(feature = "gpu")]
            InnerCompressedCiphertextList::Cuda(inner) => (
                with_thread_local_cuda_streams_for_gpu_indexes(inner.gpu_indexes(), |streams| {
                    inner.to_compressed_ciphertext_list(streams)
                })
                .expect("Failed to copy the compressed list to the CPU"),
                tag,
                re_randomization_metadata,
            ),
        }
    }

    pub fn from_raw_parts(
        inner: crate::integer::ciphertext::CompressedCiphertextList,
        tag: Tag,
        re_randomization_metadata: Vec<ReRandomizationMetadata>,
    ) -> Self {
        Self {
            inner: InnerCompressedCiphertextList::Cpu(inner),
            tag,
            re_randomization_metadata,
        }
    }

    pub fn current_device(&self) -> crate::Device {
        self.inner.current_device()
    }

    /// Moves (in-place) the list to the device of the current thread-local server key
    ///
    /// Does nothing if the list is already in the desired device or if no server key is set.
    /// Deserialized lists are always on the CPU.
    pub fn move_to_current_device(&mut self) -> crate::Result<()> {
        if let Some(device) = device_of_internal_keys() {
            self.inner.move_to_device(device)?;
        }
        Ok(())
    }

    fn get_re_randomization_metadata(
        &self,
        index: usize,
    ) -> crate::Result<ReRandomizationMetadata> {
        Ok(self
            .re_randomization_metadata
            .get(index)
            .ok_or_else(|| {
                crate::error!("Unable to retrieve metadata for ciphertext at index {index}.")
            })?
            .clone())
    }

    pub(crate) fn get_using_key<T>(
        &self,
        index: usize,
        decompression_key: &DecompressionKey,
        tag: &Tag,
    ) -> crate::Result<Option<T>>
    where
        T: HlExpandable + Tagged,
    {
        let mut ct = self.inner.on_cpu()?.get::<T>(index, decompression_key);
        if let Ok(Some(ct_ref)) = &mut ct {
            ct_ref.tag_mut().set_data(tag.data());

            ct_ref.set_re_randomization_metadata(self.get_re_randomization_metadata(index)?);
        }
        ct
    }

    #[cfg(feature = "gpu")]
    pub(crate) fn get_using_cuda_key<T>(
        &self,
        index: usize,
        decompression_key: &CudaDecompressionKey,
        streams: &CudaStreams,
        tag: &Tag,
    ) -> crate::Result<Option<T>>
    where
        T: HlExpandable + Tagged,
    {
        let mut ct = self
            .inner
            .on_gpu(streams)
            .get::<T>(index, decompression_key, streams);
        if let Ok(Some(ct_ref)) = &mut ct {
            ct_ref.tag_mut().set_data(tag.data());

            ct_ref.set_re_randomization_metadata(self.get_re_randomization_metadata(index)?);
        }
        ct
    }

    #[cfg(feature = "gpu")]
    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        match &self.inner {
            InnerCompressedCiphertextList::Cpu(_) => &[],
            InnerCompressedCiphertextList::Cuda(cuda_ct) => cuda_ct.gpu_indexes(),
        }
    }
}

#[cfg(feature = "gpu")]
pub mod gpu {
    use crate::core_crypto::gpu::CudaStreams;
    use crate::high_level_api::integers::{FheIntId, FheUintId};
    use crate::high_level_api::utils::{
        check_signed_kind, check_unsigned_kind, kind_mismatch_error,
    };
    use crate::integer::ciphertext::DataKind;
    use crate::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
    use crate::integer::gpu::ciphertext::compressed_ciphertext_list::{
        CudaCompressible, CudaExpandable,
    };
    use crate::integer::gpu::ciphertext::CudaRadixCiphertext;
    use crate::shortint::MessageModulus;
    use crate::{FheBool, FheInt, FheUint, ReRandomizationMetadata, Tag};

    impl<Id: FheUintId> CudaCompressible for FheUint<Id> {
        fn compress_into(
            self,
            messages: &mut Vec<CudaRadixCiphertext>,
            streams: &CudaStreams,
        ) -> Option<DataKind> {
            self.ciphertext
                .into_gpu(streams)
                .compress_into(messages, streams)
        }
    }

    impl<Id: FheIntId> CudaCompressible for FheInt<Id> {
        fn compress_into(
            self,
            messages: &mut Vec<CudaRadixCiphertext>,
            streams: &CudaStreams,
        ) -> Option<DataKind> {
            self.ciphertext
                .into_gpu(streams)
                .compress_into(messages, streams)
        }
    }

    impl CudaCompressible for FheBool {
        fn compress_into(
            self,
            messages: &mut Vec<CudaRadixCiphertext>,
            streams: &CudaStreams,
        ) -> Option<DataKind> {
            self.ciphertext
                .into_gpu(streams)
                .compress_into(messages, streams)
        }
    }

    fn cuda_num_bits_of_blocks(blocks: &CudaRadixCiphertext) -> u32 {
        blocks
            .info
            .blocks
            .iter()
            .map(|block| block.message_modulus.0.ilog2())
            .sum::<u32>()
    }

    impl<Id: FheUintId> CudaExpandable for FheUint<Id> {
        fn check_kind(kind: DataKind, message_modulus: MessageModulus) -> crate::Result<()> {
            check_unsigned_kind(kind, message_modulus, Id::num_bits())
        }

        fn from_expanded_blocks(
            blocks: CudaRadixCiphertext,
            kind: DataKind,
        ) -> crate::Result<Self> {
            match kind {
                DataKind::Unsigned(_) => {
                    let stored_num_bits = cuda_num_bits_of_blocks(&blocks) as usize;
                    if stored_num_bits == Id::num_bits() {
                        // The expander will be responsible for setting the correct tag
                        Ok(Self::new(
                            crate::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext {
                                ciphertext: blocks,
                            },
                            Tag::default(),
                            ReRandomizationMetadata::default(),
                        ))
                    } else {
                        Err(crate::error!(
                            "Tried to expand a FheUint{} while a FheUint{} is stored in this slot",
                            Id::num_bits(),
                            stored_num_bits
                        ))
                    }
                }
                DataKind::Signed(_) => {
                    let stored_num_bits = cuda_num_bits_of_blocks(&blocks) as usize;
                    Err(crate::error!(
                        "Tried to expand a FheUint{} while a FheInt{} is stored in this slot",
                        Id::num_bits(),
                        stored_num_bits
                    ))
                }
                DataKind::Boolean => Err(crate::error!(
                    "Tried to expand a FheUint{} while a FheBool is stored in this slot",
                    Id::num_bits(),
                )),
                DataKind::String { .. } => Err(crate::error!(
                    "Tried to expand a FheUint{} while a FheString is stored in this slot",
                    Id::num_bits()
                )),
            }
        }
    }

    impl<Id: FheIntId> CudaExpandable for FheInt<Id> {
        fn check_kind(kind: DataKind, message_modulus: MessageModulus) -> crate::Result<()> {
            check_signed_kind(kind, message_modulus, Id::num_bits())
        }

        fn from_expanded_blocks(
            blocks: CudaRadixCiphertext,
            kind: DataKind,
        ) -> crate::Result<Self> {
            match kind {
                DataKind::Unsigned(_) => {
                    let stored_num_bits = cuda_num_bits_of_blocks(&blocks) as usize;
                    Err(crate::error!(
                        "Tried to expand a FheInt{} while a FheUint{} is stored in this slot",
                        Id::num_bits(),
                        stored_num_bits
                    ))
                }
                DataKind::Signed(_) => {
                    let stored_num_bits = cuda_num_bits_of_blocks(&blocks) as usize;
                    if stored_num_bits == Id::num_bits() {
                        // The expander will be responsible for setting the correct tag
                        Ok(Self::new(
                            crate::integer::gpu::ciphertext::CudaSignedRadixCiphertext {
                                ciphertext: blocks,
                            },
                            Tag::default(),
                            ReRandomizationMetadata::default(),
                        ))
                    } else {
                        Err(crate::error!(
                            "Tried to expand a FheInt{} while a FheInt{} is stored in this slot",
                            Id::num_bits(),
                            stored_num_bits
                        ))
                    }
                }
                DataKind::Boolean => Err(crate::error!(
                    "Tried to expand a FheInt{} while a FheBool is stored in this slot",
                    Id::num_bits(),
                )),
                DataKind::String { .. } => Err(crate::error!(
                    "Tried to expand a FheInt{} while a FheString is stored in this slot",
                    Id::num_bits()
                )),
            }
        }
    }

    impl CudaExpandable for FheBool {
        fn check_kind(kind: DataKind, message_modulus: MessageModulus) -> crate::Result<()> {
            if kind == DataKind::Boolean {
                return Ok(());
            }
            Err(kind_mismatch_error("FheBool", kind, message_modulus))
        }

        fn from_expanded_blocks(
            blocks: CudaRadixCiphertext,
            kind: DataKind,
        ) -> crate::Result<Self> {
            match kind {
                DataKind::Unsigned(_) => {
                    let stored_num_bits = cuda_num_bits_of_blocks(&blocks) as usize;
                    Err(crate::error!(
                        "Tried to expand a FheBool while a FheUint{stored_num_bits} is stored in this slot",
                    ))
                }
                DataKind::Signed(_) => {
                    let stored_num_bits = cuda_num_bits_of_blocks(&blocks) as usize;
                    Err(crate::error!(
                        "Tried to expand a FheBool while a FheInt{stored_num_bits} is stored in this slot",
                    ))
                }
                DataKind::Boolean => {
                    let mut boolean_block = CudaBooleanBlock::from_cuda_radix_ciphertext(blocks);
                    // We know the value is a boolean one (via the data kind)
                    boolean_block.0.ciphertext.info.blocks[0].degree =
                        crate::shortint::ciphertext::Degree::new(1);

                    // The expander will be responsible for setting the correct tag
                    Ok(Self::new(
                        boolean_block,
                        Tag::default(),
                        ReRandomizationMetadata::default(),
                    ))
                }
                DataKind::String { .. } => Err(crate::error!(
                    "Tried to expand a FheBool while a FheString is stored in this slot"
                )),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::conformance::ParameterSetConformant;
    use crate::prelude::*;
    use crate::safe_serialization::{safe_deserialize, safe_serialize};
    #[cfg(feature = "gpu-experimental-pbs")]
    use crate::shortint::parameters::COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    #[cfg(feature = "gpu-experimental-pbs")]
    use crate::shortint::parameters::PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    #[cfg(not(feature = "gpu"))]
    use crate::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128;
    use crate::shortint::parameters::{
        CompressionParameters, COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };
    use crate::shortint::AtomicPatternParameters;
    #[cfg(feature = "gpu")]
    use crate::GpuIndex;
    use crate::{
        set_server_key, unset_server_key, ClientKey, CompressedCiphertextList,
        CompressedCiphertextListBuilder, CompressedCiphertextListConformanceParams, FheBool,
        FheInt64, FheUint16, FheUint2, FheUint32, ReRandomizationMetadata,
    };

    #[test]
    #[cfg_attr(
        all(feature = "gpu", not(feature = "gpu-experimental-pbs")),
        allow(clippy::single_element_loop)
    )]
    fn test_compressed_ct_list_cpu_gpu() {
        for (params, comp_params) in [
            (
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
                COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
            #[cfg(not(feature = "gpu"))]
            (
                PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128.into(),
                COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
            #[cfg(feature = "gpu-experimental-pbs")]
            (
                PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
                COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
        ] {
            let config =
                crate::ConfigBuilder::with_custom_parameters::<AtomicPatternParameters>(params)
                    .enable_compression(comp_params)
                    .build();

            let ck = crate::ClientKey::generate(config);
            let sk = crate::CompressedServerKey::new(&ck);

            // Test with input data being on CPU
            {
                let ct1 = FheUint32::encrypt(17_u32, &ck);
                let ct2 = FheInt64::encrypt(-1i64, &ck);
                let ct3 = FheBool::encrypt(false, &ck);
                let ct4 = FheUint2::encrypt(3u8, &ck);

                let mut compressed_list_builder = CompressedCiphertextListBuilder::new();
                compressed_list_builder
                    .push(ct1)
                    .push(ct2)
                    .push(ct3)
                    .push(ct4);

                set_server_key(sk.decompress());
                let compressed_list = compressed_list_builder.build().unwrap();

                // Add a serialize-deserialize round trip as it will generally be
                // how compressed list are use as its meant for data exchange
                let mut serialized = vec![];
                safe_serialize(&compressed_list, &mut serialized, 1024 * 1024 * 16).unwrap();
                let compressed_list: CompressedCiphertextList =
                    safe_deserialize(serialized.as_slice(), 1024 * 1024 * 16).unwrap();

                let conformance_params_from_key =
                    CompressedCiphertextListConformanceParams::try_from(&sk.decompress()).unwrap();
                let conformance_params_from_params =
                    CompressedCiphertextListConformanceParams::from((params, comp_params));
                assert!(compressed_list.is_conformant(&conformance_params_from_key));
                assert!(compressed_list.is_conformant(&conformance_params_from_params));

                let mut wrong_comp_params = comp_params;
                match &mut wrong_comp_params {
                    CompressionParameters::Classic(p) => p.storage_log_modulus.0 += 1,
                    CompressionParameters::MultiBit(p) => p.storage_log_modulus.0 += 1,
                }
                let wrong_conformance_params =
                    CompressedCiphertextListConformanceParams::from((params, wrong_comp_params));
                assert!(!compressed_list.is_conformant(&wrong_conformance_params));

                let mut missing_metadata = compressed_list.clone();
                missing_metadata.re_randomization_metadata.pop();
                assert!(!missing_metadata.is_conformant(&conformance_params_from_params));

                let mut extra_metadata = compressed_list.clone();
                extra_metadata
                    .re_randomization_metadata
                    .push(ReRandomizationMetadata::default());
                assert!(!extra_metadata.is_conformant(&conformance_params_from_params));

                check_is_correct(&compressed_list, &ck);

                #[cfg(feature = "gpu")]
                {
                    set_server_key(sk.decompress_to_gpu());
                    let mut gpu_compressed_list = compressed_list;
                    gpu_compressed_list.move_to_current_device().unwrap();
                    assert_eq!(gpu_compressed_list.current_device(), crate::Device::CudaGpu);
                    check_is_correct(&gpu_compressed_list, &ck);
                }

                // Now redo the tests, but with the server_key not being set when deserializing
                {
                    unset_server_key();
                    let compressed_list: CompressedCiphertextList =
                        safe_deserialize(serialized.as_slice(), 1024 * 1024 * 16).unwrap();
                    assert_eq!(compressed_list.current_device(), crate::Device::Cpu);
                    set_server_key(sk.decompress());
                    check_is_correct(&compressed_list, &ck);

                    #[cfg(feature = "gpu")]
                    {
                        unset_server_key();
                        let compressed_list: CompressedCiphertextList =
                            safe_deserialize(serialized.as_slice(), 1024 * 1024 * 16).unwrap();
                        assert_eq!(compressed_list.current_device(), crate::Device::Cpu);
                        set_server_key(sk.decompress_to_gpu());
                        check_is_correct(&compressed_list, &ck);
                    }
                }
            }

            // Test with input data being on GPU
            #[cfg(feature = "gpu")]
            {
                let mut ct1 = FheUint32::encrypt(17_u32, &ck);
                let mut ct2 = FheInt64::encrypt(-1i64, &ck);
                let mut ct3 = FheBool::encrypt(false, &ck);
                let mut ct4 = FheUint2::encrypt(3u8, &ck);

                ct1.move_to_device(crate::Device::CudaGpu);
                ct2.move_to_device(crate::Device::Cpu);
                ct3.move_to_device(crate::Device::CudaGpu);
                ct4.move_to_device(crate::Device::Cpu);

                let mut compressed_list_builder = CompressedCiphertextListBuilder::new();
                let compressed_list = compressed_list_builder
                    .push(ct1)
                    .push(ct2)
                    .push(ct3)
                    .push(ct4)
                    .build()
                    .unwrap();

                // Add a serialize-deserialize round trip as it will generally be
                // how compressed list are use as its meant for data exchange
                let mut serialized = vec![];
                safe_serialize(&compressed_list, &mut serialized, 1024 * 1024 * 16).unwrap();
                let mut compressed_list: CompressedCiphertextList =
                    safe_deserialize(serialized.as_slice(), 1024 * 1024 * 16).unwrap();
                // A GPU server key is set, but deserialized data stays on the CPU
                assert_eq!(compressed_list.current_device(), crate::Device::Cpu);
                compressed_list.move_to_current_device().unwrap();
                assert_eq!(compressed_list.current_device(), crate::Device::CudaGpu);

                // The GPU packs all the bodies a GLWE can hold, the unused ones must not leak into
                // the list copied to the CPU
                let conformance_params =
                    CompressedCiphertextListConformanceParams::from((params, comp_params));
                assert!(compressed_list.is_conformant(&conformance_params));

                set_server_key(sk.decompress());
                check_is_correct(&compressed_list, &ck);

                set_server_key(sk.decompress_to_gpu());
                check_is_correct(&compressed_list, &ck);

                // Now redo the tests, but with the server_key not being set when deserializing
                {
                    unset_server_key();
                    let compressed_list: CompressedCiphertextList =
                        safe_deserialize(serialized.as_slice(), 1024 * 1024 * 16).unwrap();
                    assert_eq!(compressed_list.current_device(), crate::Device::Cpu);
                    set_server_key(sk.decompress());
                    check_is_correct(&compressed_list, &ck);

                    unset_server_key();
                    let compressed_list: CompressedCiphertextList =
                        safe_deserialize(serialized.as_slice(), 1024 * 1024 * 16).unwrap();
                    assert_eq!(compressed_list.current_device(), crate::Device::Cpu);
                    set_server_key(sk.decompress_to_gpu());
                    check_is_correct(&compressed_list, &ck);
                }
            }

            fn check_is_correct(compressed_list: &CompressedCiphertextList, ck: &ClientKey) {
                {
                    let a: FheUint32 = compressed_list.get(0).unwrap().unwrap();
                    let b: FheInt64 = compressed_list.get(1).unwrap().unwrap();
                    let c: FheBool = compressed_list.get(2).unwrap().unwrap();
                    let d: FheUint2 = compressed_list.get(3).unwrap().unwrap();

                    let a: u32 = a.decrypt(ck);
                    assert_eq!(a, 17);
                    let b: i64 = b.decrypt(ck);
                    assert_eq!(b, -1);
                    let c = c.decrypt(ck);
                    assert!(!c);
                    let d: u8 = d.decrypt(ck);
                    assert_eq!(d, 3);

                    assert!(compressed_list.get::<FheBool>(4).unwrap().is_none());
                }

                {
                    // Incorrect type
                    assert!(compressed_list.get::<FheInt64>(0).is_err());

                    // Correct type but wrong number of bits
                    assert!(compressed_list.get::<FheUint16>(0).is_err());
                }
            }
        }
    }

    //Extra gpu test to swap lists with random size.
    #[cfg(feature = "gpu")]
    #[test]
    #[cfg_attr(
        not(feature = "gpu-experimental-pbs"),
        allow(clippy::single_element_loop)
    )]
    fn test_compressed_ct_list_gpu_many_sizes() {
        let is_sanitizer_run = crate::core_crypto::gpu::algorithms::test::is_sanitizer_run();

        let sizes: Vec<usize> = if is_sanitizer_run {
            vec![1, 2]
        } else {
            use rand::{thread_rng, Rng};
            let mut rng = thread_rng();
            let mut s: Vec<usize> = (0..10).map(|_| rng.gen_range(1..=512)).collect();
            // Add some fixed sizes.
            s.extend([32, 64, 128, 256]);
            s
        };
        // Printed so a CI failure can be reproduced.
        println!("compressed list sizes under test: {sizes:?}");

        for (flavor, params, comp_params) in [
            #[cfg(feature = "gpu-experimental-pbs")]
            (
                "multi-bit",
                PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
                COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
            (
                "classical",
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
                COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
        ] {
            let config =
                crate::ConfigBuilder::with_custom_parameters::<AtomicPatternParameters>(params)
                    .enable_compression(comp_params)
                    .build();

            let ck = ClientKey::generate(config);
            let sk = crate::CompressedServerKey::new(&ck);
            // Compress and decompress on the GPU.
            set_server_key(sk.decompress_to_gpu());

            // A FheUint2 is one block under MESSAGE_2_CARRY_2, so the list length is
            // the block count.
            for &num_blocks in &sizes {
                let mut builder = CompressedCiphertextListBuilder::new();
                for i in 0..num_blocks {
                    builder.push(FheUint2::encrypt((i % 4) as u8, &ck));
                }
                let compressed_list = builder.build().unwrap();

                for i in 0..num_blocks {
                    let ct: FheUint2 = compressed_list.get(i).unwrap().unwrap();
                    let decrypted: u8 = ct.decrypt(&ck);
                    assert_eq!(
                        decrypted,
                        (i % 4) as u8,
                        "wrong value at index {i} of a {num_blocks}-block list ({flavor} PBS)"
                    );
                }
            }
        }
    }

    #[cfg(feature = "strings")]
    #[test]
    fn test_compressed_strings_cpu() {
        let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let config = crate::ConfigBuilder::with_custom_parameters(params)
            .enable_compression(COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .build();

        let ck = crate::ClientKey::generate(config);
        let sk = crate::CompressedServerKey::new(&ck);

        // Test with input data being on CPU
        {
            let ct1 = crate::FheAsciiString::encrypt("Hello, World", &ck);
            let ct2 =
                crate::FheAsciiString::try_encrypt_with_fixed_sized("Hello", 50, &ck).unwrap();

            let mut compressed_list_builder = CompressedCiphertextListBuilder::new();
            compressed_list_builder.push(ct1).push(ct2);

            set_server_key(sk.decompress());
            let compressed_list = compressed_list_builder.build().unwrap();

            // Add a serialize-deserialize round trip as it will generally be
            // how compressed list are use as its meant for data exchange
            let mut serialized = vec![];
            safe_serialize(&compressed_list, &mut serialized, 1024 * 1024 * 16).unwrap();
            let compressed_list: CompressedCiphertextList =
                safe_deserialize(serialized.as_slice(), 1024 * 1024 * 16).unwrap();

            check_is_correct(&compressed_list, &ck);
        }

        fn check_is_correct(compressed_list: &CompressedCiphertextList, ck: &ClientKey) {
            {
                let a: crate::FheAsciiString = compressed_list.get(0).unwrap().unwrap();
                let b: crate::FheAsciiString = compressed_list.get(1).unwrap().unwrap();

                assert_eq!(
                    compressed_list.get_kind_of(0),
                    Some(crate::FheTypes::AsciiString)
                );

                let a = a.decrypt(ck);
                assert_eq!(&a, "Hello, World");
                let b = b.decrypt(ck);
                assert_eq!(&b, "Hello");
            }
        }
    }

    #[test]
    #[cfg(feature = "gpu")]
    #[cfg_attr(
        not(feature = "gpu-experimental-pbs"),
        allow(clippy::single_element_loop)
    )]
    fn test_compression_decompression_size_on_gpu() {
        for (params, comp_params) in [
            (
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
                COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
            #[cfg(feature = "gpu-experimental-pbs")]
            (
                PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
                COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
        ] {
            let config =
                crate::ConfigBuilder::with_custom_parameters::<AtomicPatternParameters>(params)
                    .enable_compression(comp_params)
                    .build();

            let ck = crate::ClientKey::generate(config);
            let sk = crate::CompressedServerKey::new(&ck);

            set_server_key(sk.decompress_to_gpu());

            let mut ct1 = FheUint32::encrypt(17_u32, &ck);
            let mut ct2 = FheBool::encrypt(false, &ck);

            ct1.move_to_device(crate::Device::CudaGpu);
            ct2.move_to_device(crate::Device::CudaGpu);

            let mut compressed_list_builder = CompressedCiphertextListBuilder::new();
            let compressed_list_init = compressed_list_builder.push(ct1).push(ct2);
            let compression_size_on_gpu = compressed_list_init.get_size_on_gpu().unwrap();
            const N_ATTEMPTS: usize = 10usize;
            for i in 0..N_ATTEMPTS {
                if check_valid_cuda_malloc(compression_size_on_gpu, GpuIndex::new(0)) {
                    break;
                }
                std::thread::sleep(std::time::Duration::from_millis(10));
                assert!(
                    i != N_ATTEMPTS - 1,
                    "test_compression_decompression_size_on_gpu:
                         could not allocate enough memory for compression on GPU"
                );
            }

            let mut compressed_list = compressed_list_init.build().unwrap();
            let decompress_ct1_size_on_gpu = compressed_list
                .get_decompression_size_on_gpu(0)
                .unwrap()
                .unwrap();
            check_valid_cuda_malloc_assert_oom(decompress_ct1_size_on_gpu, GpuIndex::new(0));
            let decompress_ct2_size_on_gpu = compressed_list
                .get_decompression_size_on_gpu(1)
                .unwrap()
                .unwrap();
            check_valid_cuda_malloc_assert_oom(decompress_ct2_size_on_gpu, GpuIndex::new(0));
            // ct2 is a single-block item (a FheBool): decompressing it still needs memory
            assert!(
                decompress_ct2_size_on_gpu > 0,
                "decompression size of a single-block item must not be 0"
            );
            compressed_list.move_to_current_device().unwrap();
            let decompress_ct1_size_on_gpu_1 = compressed_list
                .get_decompression_size_on_gpu(0)
                .unwrap()
                .unwrap();
            let decompress_ct2_size_on_gpu_1 = compressed_list
                .get_decompression_size_on_gpu(1)
                .unwrap()
                .unwrap();
            assert_eq!(decompress_ct1_size_on_gpu, decompress_ct1_size_on_gpu_1);
            assert_eq!(decompress_ct2_size_on_gpu, decompress_ct2_size_on_gpu_1);
        }
    }
}
