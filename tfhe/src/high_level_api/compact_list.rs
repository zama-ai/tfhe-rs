use crate::backward_compatibility::compact_list::CompactCiphertextListVersions;
use crate::conformance::ParameterSetConformant;
use crate::core_crypto::prelude::Numeric;
use crate::high_level_api::global_state;
#[cfg(feature = "gpu")]
use crate::high_level_api::global_state::cuda_clone;
use crate::high_level_api::keys::InternalServerKeyRef;
use crate::high_level_api::traits::Tagged;
use crate::integer::block_decomposition::DecomposableInto;
use crate::integer::ciphertext::{Compactable, DataKind};
use crate::integer::encryption::KnowsMessageModulus;
use crate::integer::parameters::CompactCiphertextListConformanceParams;
use crate::named::Named;
use crate::prelude::CiphertextList;
pub use crate::shortint::public_key::SeededEncryptionMode;
use crate::shortint::MessageModulus;
use crate::HlExpandable;
use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;
#[cfg(feature = "zk-pok")]
pub use zk::ProvenCompactCiphertextList;

#[cfg(feature = "gpu")]
use crate::high_level_api::global_state::{
    with_cuda_internal_keys, with_thread_local_cuda_streams_for_gpu_indexes,
};

#[cfg(feature = "zk-pok")]
use crate::zk::{CompactPkeCrs, ZkComputeLoad};
use crate::{CompactPublicKey, Tag};

#[cfg(feature = "strings")]
use super::ClearString;

#[cfg(feature = "gpu")]
use crate::high_level_api::details::MaybeCloned;
#[cfg(feature = "gpu")]
use crate::integer::gpu::ciphertext::compact_list::CudaFlattenedVecCompactCiphertextList;

impl crate::FheTypes {
    pub(crate) fn from_data_kind(
        data_kind: DataKind,
        message_modulus: MessageModulus,
    ) -> Option<Self> {
        Some(match data_kind {
            DataKind::Unsigned(n) => {
                let num_bits_per_block = message_modulus.0.ilog2() as usize;
                let num_bits = n.get() * num_bits_per_block;
                match num_bits {
                    4 => Self::Uint4,
                    8 => Self::Uint8,
                    16 => Self::Uint16,
                    32 => Self::Uint32,
                    64 => Self::Uint64,
                    128 => Self::Uint128,
                    160 => Self::Uint160,
                    256 => Self::Uint256,
                    512 => Self::Uint512,
                    1024 => Self::Uint1024,
                    2048 => Self::Uint2048,
                    _ => return None,
                }
            }
            DataKind::Signed(n) => {
                let num_bits_per_block = message_modulus.0.ilog2() as usize;
                let num_bits = n.get() * num_bits_per_block;
                match num_bits {
                    4 => Self::Int4,
                    8 => Self::Int8,
                    16 => Self::Int16,
                    32 => Self::Int32,
                    64 => Self::Int64,
                    128 => Self::Int128,
                    160 => Self::Int160,
                    256 => Self::Int256,
                    512 => Self::Int512,
                    1024 => Self::Int1024,
                    2048 => Self::Int2048,
                    _ => return None,
                }
            }
            DataKind::Boolean => Self::Bool,
            DataKind::String { .. } => Self::AsciiString,
        })
    }
}

#[derive(Serialize, Deserialize, Versionize)]
#[serde(
    from = "crate::integer::ciphertext::CompactCiphertextList",
    into = "crate::integer::ciphertext::CompactCiphertextList"
)]
#[versionize(convert = "crate::integer::ciphertext::CompactCiphertextList")]
pub enum InnerCompactCiphertextList {
    Cpu(crate::integer::ciphertext::CompactCiphertextList),
    #[cfg(feature = "gpu")]
    // A InnerCompactCiphertextList is a CudaFlattenedVecCompactCiphertextList initialized as a
    // vector of a single compact list
    Cuda(crate::integer::gpu::ciphertext::compact_list::CudaFlattenedVecCompactCiphertextList),
}

impl From<InnerCompactCiphertextList> for crate::integer::ciphertext::CompactCiphertextList {
    fn from(value: InnerCompactCiphertextList) -> Self {
        value
            .into_cpu()
            .expect("Failed to move the compact list to CPU")
    }
}

impl From<crate::integer::ciphertext::CompactCiphertextList> for InnerCompactCiphertextList {
    fn from(value: crate::integer::ciphertext::CompactCiphertextList) -> Self {
        Self::Cpu(value)
    }
}

impl Clone for InnerCompactCiphertextList {
    fn clone(&self) -> Self {
        match self {
            Self::Cpu(inner) => Self::Cpu(inner.clone()),
            #[cfg(feature = "gpu")]
            Self::Cuda(inner) => Self::Cuda(cuda_clone(inner)),
        }
    }
}

impl PartialEq for InnerCompactCiphertextList {
    fn eq(&self, other: &Self) -> bool {
        match (self.on_cpu(), other.on_cpu()) {
            (Ok(lhs), Ok(rhs)) => lhs == rhs,
            _ => false,
        }
    }
}

impl InnerCompactCiphertextList {
    fn current_device(&self) -> crate::Device {
        match self {
            Self::Cpu(_) => crate::Device::Cpu,
            #[cfg(feature = "gpu")]
            Self::Cuda(_) => crate::Device::CudaGpu,
        }
    }

    #[allow(clippy::unnecessary_wraps, reason = "It depends on activated features")]
    pub(crate) fn on_cpu(
        &self,
    ) -> crate::Result<crate::integer::ciphertext::CompactCiphertextList> {
        match self {
            Self::Cpu(inner) => Ok(inner.clone()),
            #[cfg(feature = "gpu")]
            Self::Cuda(inner) => {
                with_thread_local_cuda_streams_for_gpu_indexes(inner.gpu_indexes(), |streams| {
                    inner.to_integer_compact_ciphertext_list(streams)
                })
            }
        }
    }

    #[allow(clippy::unnecessary_wraps, reason = "It depends on activated features")]
    fn into_cpu(self) -> crate::Result<crate::integer::ciphertext::CompactCiphertextList> {
        match self {
            Self::Cpu(inner) => Ok(inner),
            #[cfg(feature = "gpu")]
            Self::Cuda(inner) => {
                with_thread_local_cuda_streams_for_gpu_indexes(inner.gpu_indexes(), |streams| {
                    inner.to_integer_compact_ciphertext_list(streams)
                })
            }
        }
    }

    #[allow(clippy::unnecessary_wraps)] // Method can return an error if hpu is enabled
    fn move_to_device(&mut self, device: crate::Device) -> Result<(), crate::Error> {
        let new_value = match (&self, device) {
            (Self::Cpu(_), crate::Device::Cpu) => None,
            #[cfg(feature = "gpu")]
            (Self::Cuda(cuda_ct), crate::Device::CudaGpu) => with_cuda_internal_keys(|keys| {
                let streams = &keys.streams;
                if streams.is_on_first_gpu(cuda_ct.gpu_indexes()) {
                    None
                } else {
                    Some(Self::Cuda(cuda_ct.duplicate(streams)))
                }
            }),
            #[cfg(feature = "gpu")]
            (Self::Cuda(cuda_ct), crate::Device::Cpu) => {
                let cpu_ct = with_thread_local_cuda_streams_for_gpu_indexes(
                    cuda_ct.gpu_indexes(),
                    |streams| cuda_ct.to_integer_compact_ciphertext_list(streams),
                )?;
                Some(Self::Cpu(cpu_ct))
            }
            // The GPU cannot hold an empty list: it stays on CPU, where expanding it with any key
            // yields an empty expander
            #[cfg(feature = "gpu")]
            (Self::Cpu(cpu_ct), crate::Device::CudaGpu) if cpu_ct.is_empty() => None,
            #[cfg(feature = "gpu")]
            (Self::Cpu(cpu_ct), crate::Device::CudaGpu) => {
                let cuda_ct = with_cuda_internal_keys(|keys| {
                    let streams = &keys.streams;
                    CudaFlattenedVecCompactCiphertextList::from_integer_compact_ciphertext_list(
                        cpu_ct, streams,
                    )
                })?;
                Some(Self::Cuda(cuda_ct))
            }
            #[cfg(feature = "hpu")]
            (Self::Cpu(_), crate::Device::Hpu) => {
                return Err(crate::error!("HPU device does not support compact list"));
            }
            #[cfg(all(feature = "hpu", feature = "gpu"))]
            (Self::Cuda(_), crate::Device::Hpu) => {
                return Err(crate::error!("HPU device does not support compact list"));
            }
        };

        if let Some(v) = new_value {
            *self = v;
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Serialize, Deserialize, Versionize)]
#[versionize(CompactCiphertextListVersions)]
pub struct CompactCiphertextList {
    pub(crate) inner: InnerCompactCiphertextList,
    pub(crate) tag: Tag,
}

impl Named for CompactCiphertextList {
    const NAME: &'static str = "high_level_api::CompactCiphertextList";
}

impl CompactCiphertextList {
    pub fn current_device(&self) -> crate::Device {
        self.inner.current_device()
    }

    /// Moves (in-place) the list to the device of the current thread-local server key
    ///
    /// Does nothing if the list is already in the desired device or if no server key is set.
    pub fn move_to_current_device(&mut self) -> crate::Result<()> {
        if let Some(device) = crate::high_level_api::global_state::device_of_internal_keys() {
            self.inner.move_to_device(device)?;
        }
        Ok(())
    }

    pub fn builder(pk: &CompactPublicKey) -> CompactCiphertextListBuilder {
        CompactCiphertextListBuilder::new(pk)
    }

    pub fn len(&self) -> usize {
        match &self.inner {
            InnerCompactCiphertextList::Cpu(inner) => inner.len(),
            #[cfg(feature = "gpu")]
            InnerCompactCiphertextList::Cuda(inner) => inner.data_info.len(),
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_kind_of(&self, index: usize) -> Option<crate::FheTypes> {
        match &self.inner {
            InnerCompactCiphertextList::Cpu(inner) => {
                inner.get_kind_of(index).and_then(|data_kind| {
                    crate::FheTypes::from_data_kind(data_kind, inner.ct_list.message_modulus)
                })
            }
            #[cfg(feature = "gpu")]
            InnerCompactCiphertextList::Cuda(inner) => {
                inner.get_kind_of(index).and_then(|data_kind| {
                    crate::FheTypes::from_data_kind(data_kind, inner.message_modulus)
                })
            }
        }
    }

    pub fn expand_with_key<'a>(
        &self,
        sks: impl Into<InternalServerKeyRef<'a>>,
    ) -> crate::Result<CompactCiphertextListExpander> {
        let sks = sks.into();
        match (&self.inner, sks) {
            (InnerCompactCiphertextList::Cpu(cpu_inner), InternalServerKeyRef::Cpu(cpu_key)) => {
                // CPU data, CPU key case
                cpu_inner
                    .expand(cpu_key.integer_compact_ciphertext_list_expansion_mode())
                    .map(|inner| CompactCiphertextListExpander {
                        inner: InnerCompactCiphertextListExpander::Cpu(inner),
                        tag: self.tag.clone(),
                    })
            }
            #[cfg(feature = "gpu")]
            (InnerCompactCiphertextList::Cpu(cpu_inner), InternalServerKeyRef::Cuda(cuda_key)) => {
                // An empty list cannot be moved to the GPU, expand it as the CPU does
                if cpu_inner.is_empty() {
                    return Ok(CompactCiphertextListExpander::empty(self.tag.clone()));
                }

                if !cpu_inner.is_packed() {
                    return Err(crate::error!(
                        "GPU only supports packed lists. (built with build_packed)"
                    ));
                }

                // CPU data, CUDA key case
                // We copy data to GPU and then expand it
                let streams = &cuda_key.streams;
                let gpu_inner =
                    CudaFlattenedVecCompactCiphertextList::from_integer_compact_ciphertext_list(
                        cpu_inner, streams,
                    )?;

                let expander = cuda_key.with_compact_list_expansion_key(|key| {
                    gpu_inner.expand_with_key(key, streams)
                })?;

                Ok(CompactCiphertextListExpander {
                    inner: InnerCompactCiphertextListExpander::Cuda(expander),
                    tag: self.tag.clone(),
                })
            }
            #[cfg(feature = "gpu")]
            (InnerCompactCiphertextList::Cuda(gpu_inner), InternalServerKeyRef::Cpu(cpu_key)) => {
                // CUDA data, CPU key case
                // We copy data to CPU and then expand it
                let cpu_inner = with_thread_local_cuda_streams_for_gpu_indexes(
                    gpu_inner.gpu_indexes(),
                    |streams| gpu_inner.to_integer_compact_ciphertext_list(streams),
                )?;

                cpu_inner
                    .expand(cpu_key.integer_compact_ciphertext_list_expansion_mode())
                    .map(|inner| CompactCiphertextListExpander {
                        inner: InnerCompactCiphertextListExpander::Cpu(inner),
                        tag: self.tag.clone(),
                    })
            }
            #[cfg(feature = "gpu")]
            (InnerCompactCiphertextList::Cuda(gpu_inner), InternalServerKeyRef::Cuda(cuda_key)) => {
                if !gpu_inner.is_packed() {
                    return Err(crate::error!(
                        "GPU only supports packed lists. (built with build_packed)"
                    ));
                }

                // CUDA data, CUDA key case
                let streams = &cuda_key.streams;
                // The list may be on another GPU than the key, e.g. if the key changed
                let gpu_inner = if streams.is_on_first_gpu(gpu_inner.gpu_indexes()) {
                    MaybeCloned::Borrowed(gpu_inner)
                } else {
                    MaybeCloned::Cloned(gpu_inner.duplicate(streams))
                };
                let expander = cuda_key.with_compact_list_expansion_key(|key| {
                    gpu_inner.expand_with_key(key, streams)
                })?;

                Ok(CompactCiphertextListExpander {
                    inner: InnerCompactCiphertextListExpander::Cuda(expander),
                    tag: self.tag.clone(),
                })
            }
            #[cfg(feature = "hpu")]
            (InnerCompactCiphertextList::Cpu(_), InternalServerKeyRef::Hpu(_)) => Err(
                crate::Error::new("Expand not supported for HPU".to_string()),
            ),
            #[cfg(all(feature = "hpu", feature = "gpu"))]
            (InnerCompactCiphertextList::Cuda(_), InternalServerKeyRef::Hpu(_)) => Err(
                crate::Error::new("Expand not supported for HPU".to_string()),
            ),
        }
    }

    /// Expand the list, using the server key that has been set with
    /// [`set_server_key`](crate::set_server_key).
    pub fn expand(&self) -> crate::Result<CompactCiphertextListExpander> {
        global_state::try_with_internal_keys(|maybe_keys| {
            maybe_keys.map_or_else(
                || Err(crate::high_level_api::errors::UninitializedServerKey.into()),
                |internal_key| self.expand_with_key(internal_key),
            )
        })
    }

    /// Expand an unpacked list without a server key.
    ///
    /// No sanitizing lookup table is applied to its blocks, so they may hold values above the
    /// degree they advertise. The list needs to be unpacked.
    /// Use [`expand`](Self::expand) if you need sanitization or unpacking.
    #[cfg(any(feature = "__wasm_api", test))]
    pub(crate) fn expand_without_key(&self) -> crate::Result<CompactCiphertextListExpander> {
        match &self.inner {
            InnerCompactCiphertextList::Cpu(inner) => {
                let expanded = inner.expand_without_key()?;
                Ok(CompactCiphertextListExpander {
                    inner: InnerCompactCiphertextListExpander::Cpu(expanded),
                    tag: self.tag.clone(),
                })
            }
            #[cfg(feature = "gpu")]
            InnerCompactCiphertextList::Cuda(_) => Err(crate::error!(
                "Expansion without a ServerKey is only supported on CPU lists"
            )),
        }
    }
}

impl Tagged for CompactCiphertextList {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

impl ParameterSetConformant for CompactCiphertextList {
    type ParameterSet = CompactCiphertextListConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self { inner, tag: _ } = self;
        inner
            .on_cpu()
            .is_ok_and(|list| list.is_conformant(parameter_set))
    }
}

#[cfg(feature = "zk-pok")]
pub(crate) mod zk {
    use super::*;
    use crate::backward_compatibility::compact_list::ProvenCompactCiphertextListVersions;
    use crate::conformance::ParameterSetConformant;
    use crate::high_level_api::keys::InternalServerKey;
    use crate::high_level_api::re_randomization::ReRandContextAdd;
    use crate::integer::ciphertext::{
        IntegerProvenCompactCiphertextListConformanceParams, ReRandomizationSeed,
    };
    #[cfg(feature = "gpu")]
    use crate::integer::gpu::ciphertext::compact_list::has_expected_container_length;
    #[cfg(feature = "gpu")]
    use crate::integer::gpu::zk::CudaProvenCompactCiphertextList;

    #[derive(Serialize, Deserialize, Versionize)]
    #[serde(
        from = "crate::integer::ciphertext::ProvenCompactCiphertextList",
        into = "crate::integer::ciphertext::ProvenCompactCiphertextList"
    )]
    #[versionize(convert = "crate::integer::ciphertext::ProvenCompactCiphertextList")]
    pub enum InnerProvenCompactCiphertextList {
        Cpu(crate::integer::ciphertext::ProvenCompactCiphertextList),
        #[cfg(feature = "gpu")]
        Cuda(crate::integer::gpu::zk::CudaProvenCompactCiphertextList),
    }

    impl Clone for InnerProvenCompactCiphertextList {
        fn clone(&self) -> Self {
            match self {
                Self::Cpu(inner) => Self::Cpu(inner.clone()),
                #[cfg(feature = "gpu")]
                Self::Cuda(inner) => Self::Cuda(cuda_clone(inner)),
            }
        }
    }

    impl PartialEq for InnerProvenCompactCiphertextList {
        fn eq(&self, other: &Self) -> bool {
            match (self, other) {
                (Self::Cpu(a), Self::Cpu(b)) => a == b,
                #[cfg(feature = "gpu")]
                (Self::Cuda(a), Self::Cuda(b)) => a.h_proved_lists == b.h_proved_lists,
                #[cfg(feature = "gpu")]
                _ => self.on_cpu() == other.on_cpu(),
            }
        }
    }

    #[derive(Clone, PartialEq, Serialize, Deserialize, Versionize)]
    #[versionize(ProvenCompactCiphertextListVersions)]
    pub struct ProvenCompactCiphertextList {
        pub(crate) inner: InnerProvenCompactCiphertextList,
        pub(crate) tag: Tag,
    }

    impl InnerProvenCompactCiphertextList {
        fn current_device(&self) -> crate::Device {
            match self {
                Self::Cpu(_) => crate::Device::Cpu,
                #[cfg(feature = "gpu")]
                Self::Cuda(_) => crate::Device::CudaGpu,
            }
        }

        pub(crate) fn on_cpu(&self) -> &crate::integer::ciphertext::ProvenCompactCiphertextList {
            match self {
                Self::Cpu(inner) => inner,
                #[cfg(feature = "gpu")]
                Self::Cuda(inner) => &inner.h_proved_lists,
            }
        }

        #[allow(clippy::unnecessary_wraps)] // Method can return an error if hpu is enabled
        fn move_to_device(&mut self, device: crate::Device) -> Result<(), crate::Error> {
            let new_value = match (&self, device) {
                (Self::Cpu(_), crate::Device::Cpu) => None,
                #[cfg(feature = "gpu")]
                (Self::Cuda(cuda_ct), crate::Device::CudaGpu) => with_cuda_internal_keys(|keys| {
                    let streams = &keys.streams;
                    if streams.is_on_first_gpu(cuda_ct.gpu_indexes()) {
                        None
                    } else {
                        Some(Self::Cuda(cuda_ct.duplicate(streams)))
                    }
                }),
                #[cfg(feature = "gpu")]
                (Self::Cuda(cuda_ct), crate::Device::Cpu) => {
                    let cpu_ct = cuda_ct.h_proved_lists.clone();
                    Some(Self::Cpu(cpu_ct))
                }
                // The GPU cannot hold an empty list: it stays on CPU, where expanding it with any
                // key yields an empty expander
                #[cfg(feature = "gpu")]
                (Self::Cpu(cpu_ct), crate::Device::CudaGpu) if cpu_ct.is_empty() => None,
                #[cfg(feature = "gpu")]
                (Self::Cpu(cpu_ct), crate::Device::CudaGpu) => {
                    let cuda_ct = with_cuda_internal_keys(|keys| {
                        let streams = &keys.streams;
                        CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
                            cpu_ct, streams,
                        )
                    })?;
                    Some(Self::Cuda(cuda_ct))
                }
                #[cfg(feature = "hpu")]
                (_, crate::Device::Hpu) => {
                    return Err(crate::error!(
                        "Hpu does not support ProvenCompactCiphertextList"
                    ))
                }
            };

            if let Some(v) = new_value {
                *self = v;
            }
            Ok(())
        }
    }

    impl From<InnerProvenCompactCiphertextList>
        for crate::integer::ciphertext::ProvenCompactCiphertextList
    {
        fn from(value: InnerProvenCompactCiphertextList) -> Self {
            match value {
                InnerProvenCompactCiphertextList::Cpu(inner) => inner,
                #[cfg(feature = "gpu")]
                InnerProvenCompactCiphertextList::Cuda(inner) => inner.h_proved_lists,
            }
        }
    }

    impl From<crate::integer::ciphertext::ProvenCompactCiphertextList>
        for InnerProvenCompactCiphertextList
    {
        fn from(value: crate::integer::ciphertext::ProvenCompactCiphertextList) -> Self {
            Self::Cpu(value)
        }
    }

    impl Tagged for ProvenCompactCiphertextList {
        fn tag(&self) -> &Tag {
            &self.tag
        }

        fn tag_mut(&mut self) -> &mut Tag {
            &mut self.tag
        }
    }
    impl Named for ProvenCompactCiphertextList {
        const NAME: &'static str = "high_level_api::ProvenCompactCiphertextList";
    }

    impl ReRandContextAdd for ProvenCompactCiphertextList {
        fn add_to_re_randomization_context(&self, context: &mut crate::ReRandomizationContext) {
            let on_cpu = self.inner.on_cpu();
            context.inner.add_proven_ciphertext_list(on_cpu)
        }
    }

    impl ProvenCompactCiphertextList {
        pub fn current_device(&self) -> crate::Device {
            self.inner.current_device()
        }

        /// Moves (in-place) the list to the device of the current thread-local server key
        ///
        /// Does nothing if the list is already in the desired device or if no server key is set.
        /// Deserialized lists are always on the CPU.
        pub fn move_to_current_device(&mut self) -> crate::Result<()> {
            if let Some(device) = crate::high_level_api::global_state::device_of_internal_keys() {
                self.inner.move_to_device(device)?;
            }
            Ok(())
        }

        pub fn builder(pk: &CompactPublicKey) -> CompactCiphertextListBuilder {
            CompactCiphertextListBuilder::new(pk)
        }

        pub fn len(&self) -> usize {
            self.inner.on_cpu().len()
        }

        pub fn is_empty(&self) -> bool {
            self.len() == 0
        }

        pub fn get_kind_of(&self, index: usize) -> Option<crate::FheTypes> {
            let inner_cpu = self.inner.on_cpu();
            inner_cpu.get_kind_of(index).and_then(|data_kind| {
                crate::FheTypes::from_data_kind(data_kind, inner_cpu.ct_list.message_modulus())
            })
        }

        /// Verify the zk proofs associated with the list.
        ///
        /// The list and crs are assumed to be correctly built. When handling untrusted user inputs,
        /// they should be deserialized using
        /// [`safe_deserialize_conformant`](crate::safe_serialization::safe_deserialize_conformant)
        /// or checked using
        /// [`is_conformant`](crate::conformance::ParameterSetConformant::is_conformant)
        pub fn verify(
            &self,
            crs: &CompactPkeCrs,
            pk: &CompactPublicKey,
            metadata: &[u8],
        ) -> crate::zk::ZkVerificationOutcome {
            self.inner.on_cpu().verify(crs, &pk.key.key, metadata)
        }

        /// Verify the zk proofs associated with the list and expand it.
        ///
        /// The list and crs are assumed to be correctly built. When handling untrusted user inputs,
        /// they should be deserialized using
        /// [`safe_deserialize_conformant`](crate::safe_serialization::safe_deserialize_conformant)
        /// or checked using
        /// [`is_conformant`](crate::conformance::ParameterSetConformant::is_conformant)
        pub fn verify_and_expand(
            &self,
            crs: &CompactPkeCrs,
            pk: &CompactPublicKey,
            metadata: &[u8],
        ) -> crate::Result<CompactCiphertextListExpander> {
            self.maybe_verify_maybe_re_randomize_and_expand(Some((crs, pk, metadata)), None)
        }

        #[doc(hidden)]
        /// This function allows to expand a ciphertext without verifying the associated proof.
        ///
        /// If you are here you were probably looking for it: use at your own risks.
        pub fn expand_without_verification(&self) -> crate::Result<CompactCiphertextListExpander> {
            self.maybe_verify_maybe_re_randomize_and_expand(None, None)
        }

        /// Verify the zk proofs associated with the list, re-randomize it and expand it.
        ///
        /// The list and crs are assumed to be correctly built. When handling untrusted user inputs,
        /// they should be deserialized using
        /// [`safe_deserialize_conformant`](crate::safe_serialization::safe_deserialize_conformant)
        /// or checked using
        /// [`is_conformant`](crate::conformance::ParameterSetConformant::is_conformant)
        pub fn verify_re_randomize_and_expand(
            &self,
            crs: &CompactPkeCrs,
            pk: &CompactPublicKey,
            metadata: &[u8],
            seed: ReRandomizationSeed,
        ) -> crate::Result<CompactCiphertextListExpander> {
            self.maybe_verify_maybe_re_randomize_and_expand(
                Some((crs, pk, metadata)),
                Some((pk, seed)),
            )
        }

        #[doc(hidden)]
        /// This function allows to re_randomize and expand a ciphertext without verifying the
        /// associated proof.
        ///
        /// If you are here you were probably looking for it: use at your own risks.
        pub fn re_randomize_and_expand_without_verification(
            &self,
            pk: &CompactPublicKey,
            seed: ReRandomizationSeed,
        ) -> crate::Result<CompactCiphertextListExpander> {
            self.maybe_verify_maybe_re_randomize_and_expand(None, Some((pk, seed)))
        }

        /// Internal helper that does expansion, and optionally verification and re_randomization if
        /// the required materials are provided
        fn maybe_verify_maybe_re_randomize_and_expand(
            &self,
            verification_materials: Option<(&CompactPkeCrs, &CompactPublicKey, &[u8])>,
            re_randomization_materials: Option<(&CompactPublicKey, ReRandomizationSeed)>,
        ) -> crate::Result<CompactCiphertextListExpander> {
            global_state::try_with_internal_keys(|maybe_keys| match maybe_keys {
                None => Err(crate::high_level_api::errors::UninitializedServerKey.into()),
                Some(InternalServerKey::Cpu(cpu_key)) => {
                    #[allow(clippy::infallible_destructuring_match)]
                    let proven_ct = match &self.inner {
                        InnerProvenCompactCiphertextList::Cpu(inner) => inner,
                        #[cfg(feature = "gpu")]
                        InnerProvenCompactCiphertextList::Cuda(inner) => &inner.h_proved_lists,
                    };

                    let expander = match (verification_materials, re_randomization_materials) {
                        (Some((crs, pk, metadata)), Some((_, seed))) => proven_ct
                            .verify_re_randomize_and_expand(
                                crs,
                                &pk.key.key,
                                metadata,
                                cpu_key.integer_compact_ciphertext_list_expansion_mode(),
                                seed,
                            ),
                        (Some((crs, pk, metadata)), None) => proven_ct.verify_and_expand(
                            crs,
                            &pk.key.key,
                            metadata,
                            cpu_key.integer_compact_ciphertext_list_expansion_mode(),
                        ),
                        (None, Some((pk, seed))) => proven_ct
                            .re_randomize_and_expand_without_verification(
                                cpu_key.integer_compact_ciphertext_list_expansion_mode(),
                                &pk.key.key,
                                seed,
                            ),
                        (None, None) => proven_ct.expand_without_verification(
                            cpu_key.integer_compact_ciphertext_list_expansion_mode(),
                        ),
                    }?;
                    Ok(CompactCiphertextListExpander {
                        inner: InnerCompactCiphertextListExpander::Cpu(expander),
                        tag: self.tag.clone(),
                    })
                }
                #[cfg(feature = "gpu")]
                Some(InternalServerKey::Cuda(gpu_key)) => {
                    // An empty list cannot be moved to the GPU, handle it as the CPU does: verify
                    // it if requested, then return an empty expander. Re-randomization would not
                    // change that result.
                    let cpu_ct = self.inner.on_cpu();
                    let verify_on_cpu = || -> crate::Result<()> {
                        if let Some((crs, pk, metadata)) = verification_materials {
                            if cpu_ct.verify(crs, &pk.key.key, metadata)
                                == crate::zk::ZkVerificationOutcome::Invalid
                            {
                                return Err(crate::ErrorKind::InvalidZkProof.into());
                            }
                        }
                        Ok(())
                    };
                    if cpu_ct.is_empty() {
                        verify_on_cpu()?;
                        return Ok(CompactCiphertextListExpander::empty(self.tag.clone()));
                    }

                    let streams = &gpu_key.streams;
                    let proven_ct = match &self.inner {
                        InnerProvenCompactCiphertextList::Cpu(inner) => {
                            match CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
                                inner, streams,
                            ) {
                                Ok(gpu_ct) => MaybeCloned::Cloned(gpu_ct),
                                // As on the CPU, an invalid proof is reported before an error of
                                // the expansion. The proof is only verified here when the list
                                // cannot be moved to the GPU. The CPU verification does not check
                                // the container lengths, so it only runs when they are correct.
                                Err(err) => {
                                    let has_valid_containers = inner
                                        .ct_list
                                        .proved_lists
                                        .iter()
                                        .all(|(list, _)| has_expected_container_length(&list.ct_list));
                                    if has_valid_containers {
                                        verify_on_cpu()?;
                                    }
                                    return Err(err);
                                }
                            }
                        }
                        InnerProvenCompactCiphertextList::Cuda(inner)
                            if streams.is_on_first_gpu(inner.gpu_indexes()) =>
                        {
                            MaybeCloned::Borrowed(inner)
                        }
                        // The list may be on another GPU than the key, e.g. if the key changed
                        InnerProvenCompactCiphertextList::Cuda(inner) => {
                            MaybeCloned::Cloned(inner.duplicate(streams))
                        }
                    };

                    let verification = verification_materials
                        .map(|(crs, pk, metadata)| (crs, &pk.key.key, metadata));
                    // As on the CPU, the verification public key is also used for the
                    // re-randomization when both are given
                    let re_randomization =
                        match (verification_materials, re_randomization_materials) {
                            (Some((_, pk, _)), Some((_, seed))) | (None, Some((pk, seed))) => {
                                Some((&pk.key.key, seed))
                            }
                            (_, None) => None,
                        };
                    let expander = gpu_key.with_compact_list_expansion_key(|key| {
                        proven_ct.maybe_verify_maybe_re_randomize_and_expand(
                            verification,
                            re_randomization,
                            key,
                            streams,
                        )
                    })?;

                    Ok(CompactCiphertextListExpander {
                        inner: InnerCompactCiphertextListExpander::Cuda(expander),
                        tag: self.tag.clone(),
                    })
                }
                #[cfg(feature = "hpu")]
                Some(InternalServerKey::Hpu(_)) => Err(crate::error!(
                    "Hpu does not support ProvenCompactCiphertextList"
                )),
            })
        }
    }

    impl ParameterSetConformant for ProvenCompactCiphertextList {
        type ParameterSet = IntegerProvenCompactCiphertextListConformanceParams;

        fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
            self.inner.on_cpu().is_conformant(parameter_set)
        }
    }

    #[cfg(test)]
    mod test {
        use super::*;
        use crate::integer::ciphertext::IntegerProvenCompactCiphertextListConformanceParams;
        use crate::shortint::parameters::*;

        use rand::{thread_rng, Rng};

        #[test]
        fn conformance_zk_compact_ciphertext_list() {
            let mut rng = thread_rng();

            let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let cpk_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let casting_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

            let config = crate::ConfigBuilder::with_custom_parameters(params)
                .use_dedicated_compact_public_key_parameters((cpk_params, casting_params));

            let client_key = crate::ClientKey::generate(config.clone());

            let crs = CompactPkeCrs::from_config(config.into(), 64).unwrap();
            let public_key = crate::CompactPublicKey::try_new(&client_key).unwrap();

            let metadata = b"TFHE-rs";

            let clear_a = rng.gen::<u64>();
            let clear_b = rng.gen::<bool>();

            let proven_compact_list = crate::ProvenCompactCiphertextList::builder(&public_key)
                .push(clear_a)
                .push(clear_b)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            let params =
                IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                    cpk_params, &crs,
                );

            assert!(proven_compact_list.is_conformant(&params));
        }
    }
}

pub enum InnerCompactCiphertextListExpander {
    Cpu(crate::integer::ciphertext::CompactCiphertextListExpander),
    #[cfg(feature = "gpu")]
    Cuda(crate::integer::gpu::ciphertext::compact_list::CudaCompactCiphertextListExpander),
}

pub struct CompactCiphertextListExpander {
    pub inner: InnerCompactCiphertextListExpander,
    pub(crate) tag: Tag,
}

#[cfg(feature = "gpu")]
impl CompactCiphertextListExpander {
    /// Expander of an empty list, which always returns `Ok(None)` when asked for an item.
    ///
    /// The GPU cannot hold an empty list, so this is a CPU expander whatever the key in use: as it
    /// holds no blocks, it never hands out anything that lives on the wrong device.
    fn empty(tag: Tag) -> Self {
        Self {
            inner: InnerCompactCiphertextListExpander::Cpu(
                crate::integer::ciphertext::CompactCiphertextListExpander::new(vec![], vec![]),
            ),
            tag,
        }
    }
}

impl CiphertextList for CompactCiphertextListExpander {
    fn len(&self) -> usize {
        match &self.inner {
            InnerCompactCiphertextListExpander::Cpu(inner) => inner.len(),
            #[cfg(feature = "gpu")]
            InnerCompactCiphertextListExpander::Cuda(inner) => inner.len(),
        }
    }

    fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn get_kind_of(&self, index: usize) -> Option<crate::FheTypes> {
        match &self.inner {
            InnerCompactCiphertextListExpander::Cpu(inner) => {
                inner.get_kind_of(index).and_then(|data_kind| {
                    crate::FheTypes::from_data_kind(data_kind, inner.message_modulus()?)
                })
            }
            #[cfg(feature = "gpu")]
            InnerCompactCiphertextListExpander::Cuda(inner) => {
                inner.get_kind_of(index).and_then(|data_kind| {
                    crate::FheTypes::from_data_kind(data_kind, inner.message_modulus(index)?)
                })
            }
        }
    }

    fn get<T>(&self, index: usize) -> crate::Result<Option<T>>
    where
        T: HlExpandable + Tagged,
    {
        let mut expanded = match &self.inner {
            InnerCompactCiphertextListExpander::Cpu(inner) => inner.get::<T>(index),
            #[cfg(feature = "gpu")]
            InnerCompactCiphertextListExpander::Cuda(inner) => {
                with_thread_local_cuda_streams_for_gpu_indexes(
                    inner.expanded_blocks.gpu_indexes(),
                    |streams| inner.get::<T>(index, streams),
                )
            }
        };

        if let Ok(Some(inner)) = &mut expanded {
            inner.tag_mut().set_data(self.tag.data());
        }
        expanded
    }
    #[cfg(feature = "gpu")]
    fn get_decompression_size_on_gpu(&self, index: usize) -> crate::Result<Option<u64>> {
        {
            match &self.inner {
                InnerCompactCiphertextListExpander::Cpu(_) => Ok(Some(0)),
                InnerCompactCiphertextListExpander::Cuda(inner) => {
                    with_thread_local_cuda_streams_for_gpu_indexes(
                        inner.expanded_blocks.gpu_indexes(),
                        |streams| inner.get_decompression_size_on_gpu(index, streams),
                    )
                }
            }
        }
    }
}

fn num_bits_to_strict_num_blocks(
    num_bits: usize,
    message_modulus: MessageModulus,
) -> crate::Result<usize> {
    let bits_per_block = message_modulus.0.ilog2();
    if !(num_bits as u32).is_multiple_of(bits_per_block) {
        let message = format!("Number of bits must be a multiple of the parameter's MessageModulus.ilog2 ({bits_per_block} here)");
        return Err(crate::Error::new(message));
    }
    Ok(num_bits.div_ceil(bits_per_block as usize))
}

pub trait HlCompactable: Compactable {}

impl HlCompactable for bool {}

impl<T> HlCompactable for T where
    T: Numeric + DecomposableInto<u64> + std::ops::Shl<usize, Output = T>
{
}

pub struct CompactCiphertextListBuilder {
    pub(crate) inner: crate::integer::ciphertext::CompactCiphertextListBuilder,
    pub(crate) tag: Tag,
}

impl CompactCiphertextListBuilder {
    pub fn new(pk: &CompactPublicKey) -> Self {
        Self {
            inner: crate::integer::ciphertext::CompactCiphertextListBuilder::new(&pk.key.key),
            tag: pk.tag.clone(),
        }
    }

    pub fn push<T>(&mut self, value: T) -> &mut Self
    where
        T: HlCompactable,
    {
        self.inner.push(value);
        self
    }

    pub fn extend<T>(&mut self, values: impl Iterator<Item = T>) -> &mut Self
    where
        T: HlCompactable,
    {
        self.inner.extend(values);
        self
    }

    pub fn push_with_num_bits<T>(&mut self, number: T, num_bits: usize) -> crate::Result<&mut Self>
    where
        T: HlCompactable + Numeric,
    {
        let num_blocks =
            num_bits_to_strict_num_blocks(num_bits, self.inner.pk.key.message_modulus())?;
        self.inner.push_with_num_blocks(number, num_blocks);
        Ok(self)
    }

    pub fn extend_with_num_bits<T>(
        &mut self,
        values: impl Iterator<Item = T>,
        num_bits: usize,
    ) -> crate::Result<&mut Self>
    where
        T: HlCompactable + Numeric,
    {
        let num_blocks =
            num_bits_to_strict_num_blocks(num_bits, self.inner.pk.key.message_modulus())?;
        self.inner.extend_with_num_blocks(values, num_blocks);
        Ok(self)
    }

    pub fn build(&self) -> CompactCiphertextList {
        CompactCiphertextList {
            inner: crate::high_level_api::compact_list::InnerCompactCiphertextList::Cpu(
                self.inner.build(),
            ),
            tag: self.tag.clone(),
        }
    }

    pub fn build_packed(&self) -> CompactCiphertextList {
        self.inner
            .build_packed()
            .map(|list| CompactCiphertextList {
                inner: crate::high_level_api::compact_list::InnerCompactCiphertextList::Cpu(list),
                tag: self.tag.clone(),
            })
            .expect("Internal error, invalid parameters should not have been allowed")
    }

    /// Builds the list using the given seed, useful to have determinism for encryption
    ///
    /// `mode` selects how the seed is expanded into the encryption randomness. The seed must be
    /// at least [`SeededEncryptionMode::min_seed_len`] bytes long, only its length is checked:
    /// making sure it contains enough entropy is the caller's responsibility.
    ///
    /// # Warning
    ///
    /// The seed must be kept secure, if attackers gets the seed they can break the encryption
    pub fn build_packed_seeded(
        &self,
        seed: &[u8],
        mode: SeededEncryptionMode,
    ) -> crate::Result<CompactCiphertextList> {
        self.inner
            .build_packed_seeded(seed, mode)
            .map(|list| CompactCiphertextList {
                inner: crate::high_level_api::compact_list::InnerCompactCiphertextList::Cpu(list),
                tag: self.tag.clone(),
            })
    }

    #[cfg(feature = "zk-pok")]
    pub fn build_with_proof_packed(
        &self,
        crs: &CompactPkeCrs,
        metadata: &[u8],
        compute_load: ZkComputeLoad,
    ) -> crate::Result<ProvenCompactCiphertextList> {
        self.inner
            .build_with_proof_packed(crs, metadata, compute_load)
            .map(|proved_list| ProvenCompactCiphertextList {
                inner:
                    crate::high_level_api::compact_list::zk::InnerProvenCompactCiphertextList::Cpu(
                        proved_list,
                    ),
                tag: self.tag.clone(),
            })
    }

    /// Builds a proved list using the given seed, useful to have determinism for encryption
    ///
    /// The proof is also derived from the seed. `mode` selects how the seed is expanded, the seed
    /// must be at least [`SeededEncryptionMode::min_seed_len`] bytes long, only its length is
    /// checked: making sure it contains enough entropy is the caller's responsibility.
    ///
    /// # Warning
    ///
    /// The seed must be kept secure, if attackers gets the seed they can break the encryption
    #[cfg(feature = "zk-pok")]
    pub fn build_with_proof_packed_seeded(
        &self,
        crs: &CompactPkeCrs,
        metadata: &[u8],
        compute_load: ZkComputeLoad,
        seed: &[u8],
        mode: SeededEncryptionMode,
    ) -> crate::Result<ProvenCompactCiphertextList> {
        self.inner
            .build_with_proof_packed_seeded(crs, metadata, compute_load, seed, mode)
            .map(|proved_list| ProvenCompactCiphertextList {
                inner:
                    crate::high_level_api::compact_list::zk::InnerProvenCompactCiphertextList::Cpu(
                        proved_list,
                    ),
                tag: self.tag.clone(),
            })
    }
}

#[cfg(feature = "strings")]
impl CompactCiphertextListBuilder {
    pub fn push_string(&mut self, string: &ClearString) -> &mut Self {
        self.push(string)
    }

    pub fn push_string_with_padding(
        &mut self,
        clear_string: &ClearString,
        padding_count: u32,
    ) -> &mut Self {
        self.inner
            .push_string_with_padding(clear_string, padding_count);
        self
    }

    pub fn push_string_with_fixed_size(
        &mut self,
        clear_string: &ClearString,
        size: u32,
    ) -> &mut Self {
        self.inner.push_string_with_fixed_size(clear_string, size);
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::ListSizeConstraint;
    use crate::high_level_api::{generate_keys, ConfigBuilder};
    use crate::prelude::*;
    use crate::shortint::parameters::{PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128, *};
    use crate::{
        set_server_key, CompactCiphertextList, CompactCiphertextListConformanceParams,
        CompactPublicKey, FheBool, FheInt64, FheUint16, FheUint32, FheUint4, FheUint8,
    };
    use rand::{thread_rng, Rng};
    use tfhe_safe_serialize::{DeserializationConfig, SerializationConfig};

    #[cfg(feature = "gpu")]
    use crate::CompressedServerKey;

    #[test]
    fn test_expand_requires_a_server_key() {
        let config = crate::ConfigBuilder::default().build();

        let ck = crate::ClientKey::generate(config);
        let pk = crate::CompactPublicKey::new(&ck);

        let compact_list = CompactCiphertextList::builder(&pk).push(17u32).build();

        // The server key is stored in a thread local unset it to make sure there is not one
        // remaining from a previous test (e.g. with `--test-threads=1`).
        crate::unset_server_key();

        assert!(compact_list.expand().is_err());
    }

    #[test]
    fn test_compact_list() {
        let config = crate::ConfigBuilder::default().build();

        let ck = crate::ClientKey::generate(config);
        let sk = crate::ServerKey::new(&ck);
        let pk = crate::CompactPublicKey::new(&ck);

        set_server_key(sk);

        let compact_list = CompactCiphertextList::builder(&pk)
            .push(17u32)
            .push(-1i64)
            .push(false)
            .push(true)
            .push_with_num_bits(3u8, 4)
            .unwrap()
            .build_packed();

        let serialized = bincode::serialize(&compact_list).unwrap();
        let compact_list: CompactCiphertextList = bincode::deserialize(&serialized).unwrap();
        let expander = compact_list.expand().unwrap();

        {
            let a: FheUint32 = expander.get(0).unwrap().unwrap();
            let b: FheInt64 = expander.get(1).unwrap().unwrap();
            let c: FheBool = expander.get(2).unwrap().unwrap();
            let d: FheBool = expander.get(3).unwrap().unwrap();
            let e: FheUint4 = expander.get(4).unwrap().unwrap();

            let a: u32 = a.decrypt(&ck);
            assert_eq!(a, 17);
            let b: i64 = b.decrypt(&ck);
            assert_eq!(b, -1);
            let c = c.decrypt(&ck);
            assert!(!c);
            let d = d.decrypt(&ck);
            assert!(d);
            let e: u8 = e.decrypt(&ck);
            assert_eq!(e, 3);

            assert!(expander.get::<FheBool>(5).unwrap().is_none());
        }

        {
            // Incorrect type
            assert!(expander.get::<FheInt64>(0).is_err());

            // Correct type but wrong number of bits
            assert!(expander.get::<FheUint16>(0).is_err());
        }
    }

    #[test]
    fn test_seeded_compact_list() {
        let config = crate::ConfigBuilder::default().build();

        let ck = crate::ClientKey::generate(config);
        let sk = crate::ServerKey::new(&ck);
        let pk = crate::CompactPublicKey::new(&ck);

        set_server_key(sk);

        let mut rng = thread_rng();
        let seed_a: [u8; 32] = rng.gen();
        let seed_b: [u8; 32] = rng.gen();
        println!("seeded test — seed_a: {seed_a:?}, seed_b: {seed_b:?}");

        let build = |seed: &[u8]| {
            CompactCiphertextList::builder(&pk)
                .push(17u32)
                .push(-1i64)
                .push(false)
                .build_packed_seeded(seed, SeededEncryptionMode::Aes256)
        };

        let list_a1 = build(&seed_a).unwrap();
        let list_a2 = build(&seed_a).unwrap();
        let list_b = build(&seed_b).unwrap();

        assert!(
            list_a1 == list_a2,
            "same seed must produce identical output"
        );
        assert!(
            list_a1 != list_b,
            "different seeds must produce different output"
        );

        let min_seed_len = SeededEncryptionMode::Aes256.min_seed_len();
        assert!(
            build(&seed_a[..min_seed_len - 1]).is_err(),
            "seeds shorter than the minimum length must be rejected"
        );

        let expander = list_a1.expand().unwrap();
        let a: FheUint32 = expander.get(0).unwrap().unwrap();
        let b: FheInt64 = expander.get(1).unwrap().unwrap();
        let c: FheBool = expander.get(2).unwrap().unwrap();

        let da: u32 = a.decrypt(&ck);
        let db: i64 = b.decrypt(&ck);
        assert_eq!(da, 17u32);
        assert_eq!(db, -1i64);
        assert!(!c.decrypt(&ck));
    }

    #[test]
    fn test_empty_list() {
        let config = crate::ConfigBuilder::default().build();

        let ck = crate::ClientKey::generate(config);
        let sk = crate::ServerKey::new(&ck);
        let pk = crate::CompactPublicKey::new(&ck);

        set_server_key(sk);

        let compact_list = CompactCiphertextList::builder(&pk).build_packed();

        let expander = compact_list.expand().unwrap();

        assert!(expander.get::<FheBool>(0).unwrap().is_none());
    }

    /// Same contract as on CPU, see [`test_empty_list`]. The GPU cannot hold an empty list, so this
    /// also checks that moving one to the GPU keeps it on CPU instead of failing.
    #[cfg(feature = "gpu")]
    #[test]
    fn test_gpu_empty_list() {
        let config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();

        let ck = crate::ClientKey::generate(config);
        let gpu_sk = CompressedServerKey::new(&ck).decompress_to_gpu();
        let pk = crate::CompactPublicKey::new(&ck);

        set_server_key(gpu_sk);

        let compact_list = CompactCiphertextList::builder(&pk).build_packed();

        let mut moved = compact_list.clone();
        moved.move_to_current_device().unwrap();
        assert_eq!(moved.current_device(), crate::Device::Cpu);

        for list in [&compact_list, &moved] {
            let expander = list.expand().unwrap();

            assert!(expander.is_empty());
            assert!(expander.get::<FheBool>(0).unwrap().is_none());
        }
    }

    #[cfg(feature = "gpu")]
    #[test]
    fn test_gpu_compact_list() {
        let iters = [
            0,
            #[cfg(feature = "gpu-experimental-pbs")]
            1,
        ];
        for i in iters {
            let config = if i == 0 {
                crate::ConfigBuilder::with_custom_parameters(
                    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                )
                .use_dedicated_compact_public_key_parameters((
                    PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                ))
                .build()
            } else {
                #[cfg(feature = "gpu-experimental-pbs")]
                {
                    crate::ConfigBuilder::with_custom_parameters(
                        PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    )
                    .use_dedicated_compact_public_key_parameters((
                        PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                        PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    ))
                    .build()
                }
                #[cfg(not(feature = "gpu-experimental-pbs"))]
                panic!("Unexpected parameter set")
            };

            let ck = crate::ClientKey::generate(config);
            let compressed_server_key = CompressedServerKey::new(&ck);
            let gpu_sk = compressed_server_key.decompress_to_gpu();
            let pk = crate::CompactPublicKey::new(&ck);

            set_server_key(gpu_sk);

            let compact_list = CompactCiphertextList::builder(&pk)
                .push(17u32)
                .push(-1i64)
                .push(false)
                .push(true)
                .push_with_num_bits(3u8, 4)
                .unwrap()
                .build_packed();

            let serialized = bincode::serialize(&compact_list).unwrap();
            let compact_list: CompactCiphertextList = bincode::deserialize(&serialized).unwrap();
            let expander = compact_list.expand().unwrap();

            {
                let a: FheUint32 = expander.get(0).unwrap().unwrap();
                let b: FheInt64 = expander.get(1).unwrap().unwrap();
                let c: FheBool = expander.get(2).unwrap().unwrap();
                let d: FheBool = expander.get(3).unwrap().unwrap();
                let e: FheUint4 = expander.get(4).unwrap().unwrap();

                // The list is on the CPU, the expansion runs on the GPU of the server key
                assert_eq!(compact_list.current_device(), crate::Device::Cpu);
                assert_eq!(
                    [
                        a.current_device(),
                        b.current_device(),
                        c.current_device(),
                        d.current_device(),
                        e.current_device(),
                    ],
                    [crate::Device::CudaGpu; 5]
                );

                let a: u32 = a.decrypt(&ck);
                assert_eq!(a, 17);
                let b: i64 = b.decrypt(&ck);
                assert_eq!(b, -1);
                let c = c.decrypt(&ck);
                assert!(!c);
                let d = d.decrypt(&ck);
                assert!(d);
                let e: u8 = e.decrypt(&ck);
                assert_eq!(e, 3);

                assert!(expander.get::<FheBool>(5).unwrap().is_none());
            }

            {
                // Incorrect type
                assert!(expander.get::<FheInt64>(0).is_err());

                // Correct type but wrong number of bits
                assert!(expander.get::<FheUint16>(0).is_err());
            }
        }
    }

    /// Tests expanding compact ciphertext lists containing a single item on GPU.
    /// This is an edge case since the underlying expand implementation handles
    /// odd numbers of LWE ciphertexts differently.
    #[test]
    #[cfg(feature = "gpu")]
    fn test_gpu_compact_list_single_item() {
        let iters = [
            0,
            #[cfg(feature = "gpu-experimental-pbs")]
            1,
        ];
        for i in iters {
            let config = if i == 0 {
                crate::ConfigBuilder::with_custom_parameters(
                    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                )
                .use_dedicated_compact_public_key_parameters((
                    PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                ))
                .build()
            } else {
                #[cfg(feature = "gpu-experimental-pbs")]
                {
                    crate::ConfigBuilder::with_custom_parameters(
                        PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    )
                    .use_dedicated_compact_public_key_parameters((
                        PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                        PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    ))
                    .build()
                }
                #[cfg(not(feature = "gpu-experimental-pbs"))]
                panic!("Unexpected parameter set")
            };

            let ck = crate::ClientKey::generate(config);
            let compressed_server_key = CompressedServerKey::new(&ck);
            let gpu_sk = compressed_server_key.decompress_to_gpu();
            let pk = crate::CompactPublicKey::new(&ck);

            set_server_key(gpu_sk);

            // Single boolean
            {
                let compact_list = CompactCiphertextList::builder(&pk)
                    .push(true)
                    .build_packed();

                let expander = compact_list.expand().unwrap();
                let a: FheBool = expander.get(0).unwrap().unwrap();
                let decrypted = a.decrypt(&ck);
                assert!(decrypted);
            }

            // Single signed integer
            {
                let compact_list = CompactCiphertextList::builder(&pk)
                    .push(-42i64)
                    .build_packed();

                let expander = compact_list.expand().unwrap();
                let a: FheInt64 = expander.get(0).unwrap().unwrap();
                let decrypted: i64 = a.decrypt(&ck);
                assert_eq!(decrypted, -42);
            }

            // Single unsigned integer
            {
                let compact_list = CompactCiphertextList::builder(&pk)
                    .push(17u32)
                    .build_packed();

                let expander = compact_list.expand().unwrap();
                let a: FheUint32 = expander.get(0).unwrap().unwrap();
                let decrypted: u32 = a.decrypt(&ck);
                assert_eq!(decrypted, 17);
            }
        }
    }

    /// A compact list holds one mask for each group of `lwe_dimension` LWE ciphertexts, then the
    /// bodies of all its LWE ciphertexts. A packed list puts two blocks in each LWE ciphertext.
    /// This test expands packed lists that use one to four masks, including a last mask group with
    /// one LWE ciphertext.
    #[test]
    #[cfg(feature = "gpu")]
    fn test_gpu_compact_list_with_several_masks() {
        // A FheUint64 has 32 blocks of 2 bits, packed into 16 LWE ciphertexts
        const LWES_PER_U64: usize = 16;
        // Blocks of one (FheUint64, FheBool, FheUint16) group of the mixed list
        const BLOCKS_PER_MIXED_GROUP: usize = 32 + 1 + 8;

        // The tests below are only meaningful if the lists have the expected number of masks
        fn mask_count(list: &CompactCiphertextList) -> usize {
            match &list.inner {
                InnerCompactCiphertextList::Cpu(inner) => inner.ct_list.ct_list.lwe_mask_count().0,
                InnerCompactCiphertextList::Cuda(_) => panic!("the list must be on the CPU"),
            }
        }

        let with_dedicated_cpk_params = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();
        let without_dedicated_cpk_params = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .build();

        for config in [with_dedicated_cpk_params, without_dedicated_cpk_params] {
            let ck = crate::ClientKey::generate(config);
            let gpu_sk = CompressedServerKey::new(&ck).decompress_to_gpu();
            let pk = crate::CompactPublicKey::new(&ck);

            set_server_key(gpu_sk);

            let lwe_dimension = pk.parameters().encryption_lwe_dimension.0;
            let u64_count_in_one_mask = lwe_dimension / LWES_PER_U64;

            // One full mask, then one full mask and a partial group
            for (u64_count, expected_mask_count) in
                [(u64_count_in_one_mask, 1), (u64_count_in_one_mask + 1, 2)]
            {
                println!("lwe_dimension: {lwe_dimension}, FheUint64 count: {u64_count}");
                let clears: Vec<u64> = (0..u64_count as u64)
                    .map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15))
                    .collect();
                let compact_list = CompactCiphertextList::builder(&pk)
                    .extend(clears.iter().copied())
                    .build_packed();
                assert_eq!(mask_count(&compact_list), expected_mask_count);

                let expander = compact_list.expand().unwrap();
                assert_eq!(expander.len(), u64_count);
                for (i, clear) in clears.iter().enumerate() {
                    let encrypted: crate::FheUint64 = expander.get(i).unwrap().unwrap();
                    let decrypted: u64 = encrypted.decrypt(&ck);
                    assert_eq!(decrypted, *clear, "FheUint64 {i} of {u64_count}");
                }
            }

            // More than 4 * lwe_dimension blocks, so more than two masks
            let mixed_group_count = 4 * lwe_dimension / BLOCKS_PER_MIXED_GROUP + 1;
            println!("lwe_dimension: {lwe_dimension}, mixed group count: {mixed_group_count}");
            let clears: Vec<(u64, bool, u16)> = (0..mixed_group_count as u64)
                .map(|i| {
                    (
                        i.wrapping_mul(0x9E37_79B9_7F4A_7C15),
                        i % 3 == 0,
                        (i as u16).wrapping_mul(7919),
                    )
                })
                .collect();
            let mut builder = CompactCiphertextList::builder(&pk);
            for (a, b, c) in clears.iter().copied() {
                builder.push(a).push(b).push(c);
            }
            let compact_list = builder.build_packed();
            assert_eq!(mask_count(&compact_list), 3);

            let mut moved = compact_list.clone();
            moved.move_to_current_device().unwrap();
            assert!(matches!(moved.current_device(), crate::Device::CudaGpu));

            for list in [&compact_list, &moved] {
                let expander = list.expand().unwrap();
                assert_eq!(expander.len(), 3 * mixed_group_count);
                for (i, (a, b, c)) in clears.iter().enumerate() {
                    let enc_a: crate::FheUint64 = expander.get(3 * i).unwrap().unwrap();
                    let enc_b: FheBool = expander.get(3 * i + 1).unwrap().unwrap();
                    let enc_c: FheUint16 = expander.get(3 * i + 2).unwrap().unwrap();
                    let dec_a: u64 = enc_a.decrypt(&ck);
                    let dec_c: u16 = enc_c.decrypt(&ck);
                    assert_eq!(dec_a, *a, "FheUint64 of group {i}");
                    assert_eq!(enc_b.decrypt(&ck), *b, "FheBool of group {i}");
                    assert_eq!(dec_c, *c, "FheUint16 of group {i}");
                }
            }

            // Items of two blocks, packed into one LWE ciphertext each, so that a packed list can
            // have an odd LWE count. Exactly four full masks, four masks with one LWE ciphertext
            // in the last group, then random item counts that give one to four masks.
            let mut rng = thread_rng();
            let max_item_count = 4 * lwe_dimension;
            let item_counts = [
                max_item_count,
                3 * lwe_dimension + 1,
                rng.gen_range(1..=max_item_count),
                rng.gen_range(1..=max_item_count),
            ];
            for item_count in item_counts {
                let lwe_count = item_count;
                let expected_mask_count = lwe_count.div_ceil(lwe_dimension);
                println!(
                    "lwe_dimension: {lwe_dimension}, FheUint4 count: {item_count}, \
                    mask count: {expected_mask_count}"
                );
                let clears: Vec<u8> = (0..item_count).map(|_| rng.gen_range(0..16)).collect();
                let mut builder = CompactCiphertextList::builder(&pk);
                for clear in clears.iter().copied() {
                    builder.push_with_num_bits(clear, 4).unwrap();
                }
                let compact_list = builder.build_packed();
                assert_eq!(mask_count(&compact_list), expected_mask_count);

                let expander = compact_list.expand().unwrap();
                assert_eq!(expander.len(), item_count);
                for (i, clear) in clears.iter().enumerate() {
                    let encrypted: FheUint4 = expander.get(i).unwrap().unwrap();
                    let decrypted: u8 = encrypted.decrypt(&ck);
                    assert_eq!(decrypted, *clear, "FheUint4 {i} of {item_count}");
                }
            }
        }
    }

    /// Packed lists of 1 to 20 128-bit integers, with TUniform parameters, expanded with a GPU
    /// key. The CPU model is `radix_encrypt_decrypt_compact_128_bits_list` of the integer public
    /// key tests. The GPU only expands packed lists, so this test has no unpacked list.
    #[test]
    #[cfg(feature = "gpu")]
    fn test_gpu_compact_list_128_bits_random_count() {
        const MAX_ITEM_COUNT: usize = 20;
        const ITERATIONS: usize = 25;

        let with_dedicated_cpk_params = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();
        let without_dedicated_cpk_params = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .build();

        let mut rng = thread_rng();
        for config in [with_dedicated_cpk_params, without_dedicated_cpk_params] {
            let ck = crate::ClientKey::generate(config);
            set_server_key(CompressedServerKey::new(&ck).decompress_to_gpu());
            let pk = crate::CompactPublicKey::new(&ck);

            for _ in 0..ITERATIONS {
                let item_count = rng.gen_range(1..=MAX_ITEM_COUNT);
                let clears: Vec<u128> = (0..item_count).map(|_| rng.gen()).collect();

                let compact_list = CompactCiphertextList::builder(&pk)
                    .extend(clears.iter().copied())
                    .build_packed();
                let mut gpu_compact_list = compact_list.clone();
                gpu_compact_list.move_to_current_device().unwrap();
                assert_eq!(gpu_compact_list.current_device(), crate::Device::CudaGpu);

                for list in [&compact_list, &gpu_compact_list] {
                    let expander = list.expand().unwrap();
                    assert_eq!(expander.len(), item_count);
                    for (i, clear) in clears.iter().enumerate() {
                        let encrypted: crate::FheUint128 = expander.get(i).unwrap().unwrap();
                        assert_eq!(encrypted.current_device(), crate::Device::CudaGpu);
                        assert_eq!(encrypted.ciphertext.on_cpu().blocks.len(), 64);
                        let decrypted: u128 = encrypted.decrypt(&ck);
                        assert_eq!(decrypted, *clear, "FheUint128 {i} of {item_count}");
                    }
                    assert!(expander
                        .get::<crate::FheUint128>(item_count)
                        .unwrap()
                        .is_none());
                }
            }
        }
    }

    #[cfg(feature = "gpu")]
    fn check_expander_without_casting_key(
        expander: &CompactCiphertextListExpander,
        ck: &crate::ClientKey,
    ) {
        let a: FheUint32 = expander.get(0).unwrap().unwrap();
        let b: FheInt64 = expander.get(1).unwrap().unwrap();
        let c: FheBool = expander.get(2).unwrap().unwrap();
        let d: FheBool = expander.get(3).unwrap().unwrap();

        let a: u32 = a.decrypt(ck);
        assert_eq!(a, 17);
        let b: i64 = b.decrypt(ck);
        assert_eq!(b, -1);
        assert!(c.decrypt(ck));
        assert!(!d.decrypt(ck));
        assert!(expander.get::<FheBool>(4).unwrap().is_none());
    }

    #[test]
    #[cfg(feature = "gpu")]
    fn test_gpu_compact_list_without_casting_key() {
        #[cfg_attr(
            not(feature = "gpu-experimental-pbs"),
            allow(clippy::single_element_loop)
        )]
        for params in [
            AtomicPatternParameters::from(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128),
            #[cfg(feature = "gpu-experimental-pbs")]
            PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
        ] {
            let config = crate::ConfigBuilder::with_custom_parameters(params).build();

            let ck = crate::ClientKey::generate(config);
            let gpu_sk = CompressedServerKey::new(&ck).decompress_to_gpu();
            let pk = crate::CompactPublicKey::new(&ck);

            set_server_key(gpu_sk);

            let compact_list = CompactCiphertextList::builder(&pk)
                .push(17u32)
                .push(-1i64)
                .push(true)
                .push(false)
                .build_packed();

            let mut moved = compact_list.clone();
            moved.move_to_current_device().unwrap();
            assert!(matches!(moved.current_device(), crate::Device::CudaGpu));

            for list in [&compact_list, &moved] {
                let expander = list.expand().unwrap();
                check_expander_without_casting_key(&expander, &ck);
            }
        }
    }

    #[test]
    #[cfg(feature = "gpu")]
    fn test_gpu_compact_list_without_casting_key_rejects_ks32_key() {
        let config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
        )
        .build();

        let ck = crate::ClientKey::generate(config);
        let gpu_sk = CompressedServerKey::new(&ck).decompress_to_gpu();
        let pk = crate::CompactPublicKey::new(&ck);

        set_server_key(gpu_sk);

        let compact_list = CompactCiphertextList::builder(&pk)
            .push(17u32)
            .build_packed();

        assert!(compact_list.expand().is_err());
    }

    #[test]
    #[cfg(feature = "gpu")]
    fn test_gpu_casting_key_rejects_compact_list_without_casting() {
        let casting_config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();
        let casting_ck = crate::ClientKey::generate(casting_config);
        set_server_key(CompressedServerKey::new(&casting_ck).decompress_to_gpu());

        let ck = crate::ClientKey::generate(
            crate::ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .build(),
        );
        let pk = crate::CompactPublicKey::new(&ck);

        let compact_list = CompactCiphertextList::builder(&pk)
            .push(17u32)
            .build_packed();

        let Err(err) = compact_list.expand() else {
            panic!("expanding a list that does not require casting with a casting key must fail");
        };
        assert!(
            err.to_string().contains("does not require casting"),
            "{err}"
        );
    }

    /// A GPU expander can be read when the thread has no server key or a CPU server key: the items
    /// stay on the GPU of the expander, and the next operation moves them to the device of the key.
    #[test]
    #[cfg(feature = "gpu")]
    fn test_gpu_compact_list_expander_read_without_a_cuda_server_key() {
        let config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();

        let ck = crate::ClientKey::generate(config);
        let compressed_sk = CompressedServerKey::new(&ck);
        let gpu_sk = compressed_sk.decompress_to_gpu();
        let cpu_sk = compressed_sk.decompress();
        let pk = crate::CompactPublicKey::new(&ck);

        let clear_integer = rand::random::<u32>();
        let clear_booleans = [false, true];
        println!("clear_integer: {clear_integer}, clear_booleans: {clear_booleans:?}");

        let compact_list = CompactCiphertextList::builder(&pk)
            .push(clear_integer)
            .push(clear_booleans[0])
            .push(clear_booleans[1])
            .build_packed();

        let check_read = |expander: &CompactCiphertextListExpander| {
            assert!(matches!(
                expander.inner,
                InnerCompactCiphertextListExpander::Cuda(_)
            ));
            let a: FheUint32 = expander.get(0).unwrap().unwrap();
            let clear_a: u32 = a.decrypt(&ck);
            assert_eq!(clear_a, clear_integer);
            let booleans = [1, 2].map(|index| {
                let boolean: FheBool = expander.get(index).unwrap().unwrap();
                boolean
            });
            for (boolean, expected) in booleans.iter().zip(clear_booleans) {
                assert_eq!(boolean.decrypt(&ck), expected);
            }
            assert!(expander.get_decompression_size_on_gpu(0).unwrap().is_some());
            (a, booleans)
        };

        set_server_key(gpu_sk.clone());
        let expander = compact_list.expand().unwrap();

        // CPU key on the thread: the items are usable in a CPU operation
        set_server_key(cpu_sk);
        let (a, booleans) = check_read(&expander);
        let c: u32 = (a + 3u32).decrypt(&ck);
        assert_eq!(c, clear_integer.wrapping_add(3));
        for (boolean, expected) in booleans.into_iter().zip(clear_booleans) {
            let not_boolean = !boolean;
            assert_eq!(not_boolean.decrypt(&ck), !expected);
        }

        // No key on the thread
        crate::unset_server_key();
        check_read(&expander);

        // Expander read on another thread, which has no key
        set_server_key(gpu_sk.clone());
        std::thread::scope(|scope| {
            scope
                .spawn(|| {
                    check_read(&expander);
                })
                .join()
                .unwrap();
        });

        // Expansion with an explicit key, on a thread with no key
        crate::unset_server_key();
        let expander = compact_list.expand_with_key(&gpu_sk).unwrap();
        check_read(&expander);

        // The same expander is read when the CUDA server key is set
        set_server_key(gpu_sk);
        check_read(&expander);
    }

    #[test]
    fn test_compact_list_with_casting() {
        for compute_param in [
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128.into(),
        ] {
            test_compact_list_with_casting_inner(compute_param);
        }
    }

    fn test_compact_list_with_casting_inner(params: AtomicPatternParameters) {
        let config = crate::ConfigBuilder::with_custom_parameters(params)
            .use_dedicated_compact_public_key_parameters((
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ))
            .build();

        let ck = crate::ClientKey::generate(config);
        let sk = crate::ServerKey::new(&ck);
        let pk = crate::CompactPublicKey::new(&ck);

        let compact_list = CompactCiphertextList::builder(&pk)
            .push(17u32)
            .push(-1i64)
            .push(false)
            .push(true)
            .push_with_num_bits(3u8, 4)
            .unwrap()
            .build_packed();

        let serialized = bincode::serialize(&compact_list).unwrap();
        let compact_list: CompactCiphertextList = bincode::deserialize(&serialized).unwrap();
        let expander = compact_list.expand_with_key(&sk).unwrap();

        {
            let a: FheUint32 = expander.get(0).unwrap().unwrap();
            let b: FheInt64 = expander.get(1).unwrap().unwrap();
            let c: FheBool = expander.get(2).unwrap().unwrap();
            let d: FheBool = expander.get(3).unwrap().unwrap();
            let e: FheUint4 = expander.get(4).unwrap().unwrap();

            let a: u32 = a.decrypt(&ck);
            assert_eq!(a, 17);
            let b: i64 = b.decrypt(&ck);
            assert_eq!(b, -1);
            let c = c.decrypt(&ck);
            assert!(!c);
            let d = d.decrypt(&ck);
            assert!(d);
            let e: u8 = e.decrypt(&ck);
            assert_eq!(e, 3);

            assert!(expander.get::<FheBool>(5).unwrap().is_none());
        }

        {
            // Incorrect type
            assert!(expander.get::<FheInt64>(0).is_err());

            // Correct type but wrong number of bits
            assert!(expander.get::<FheUint16>(0).is_err());
        }
    }

    #[cfg(feature = "zk-pok")]
    #[test]
    fn test_proven_compact_list() {
        for compute_param in [
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128.into(),
        ] {
            test_proven_compact_list_inner(compute_param);
        }
    }

    #[cfg(feature = "zk-pok")]
    fn test_proven_compact_list_inner(params: AtomicPatternParameters) {
        let config = crate::ConfigBuilder::with_custom_parameters(params)
            .use_dedicated_compact_public_key_parameters((
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ))
            .build();

        let ck = crate::ClientKey::generate(config);
        let pk = crate::CompactPublicKey::new(&ck);
        let sks = crate::ServerKey::new(&ck);

        set_server_key(sks);

        // Intentionally low so that we test when multiple lists and proofs are needed
        let crs = CompactPkeCrs::from_config(config, 32).unwrap();

        let metadata = b"hlapi";

        let compact_list = ProvenCompactCiphertextList::builder(&pk)
            .push(17u32)
            .push(-1i64)
            .push(false)
            .push_with_num_bits(3u32, 4)
            .unwrap()
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        let serialized = bincode::serialize(&compact_list).unwrap();
        let compact_list: ProvenCompactCiphertextList = bincode::deserialize(&serialized).unwrap();
        let expander = compact_list.verify_and_expand(&crs, &pk, metadata).unwrap();

        {
            let a: FheUint32 = expander.get(0).unwrap().unwrap();
            let b: FheInt64 = expander.get(1).unwrap().unwrap();
            let c: FheBool = expander.get(2).unwrap().unwrap();
            let d: FheUint4 = expander.get(3).unwrap().unwrap();

            let a: u32 = a.decrypt(&ck);
            assert_eq!(a, 17);
            let b: i64 = b.decrypt(&ck);
            assert_eq!(b, -1);
            let c = c.decrypt(&ck);
            assert!(!c);
            let d: u8 = d.decrypt(&ck);
            assert_eq!(d, 3);

            assert!(expander.get::<FheBool>(4).unwrap().is_none());
        }

        {
            // Incorrect type
            assert!(expander.get::<FheInt64>(0).is_err());

            // Correct type but wrong number of bits
            assert!(expander.get::<FheUint16>(0).is_err());
        }

        let unverified_expander = compact_list.expand_without_verification().unwrap();

        {
            let a: FheUint32 = unverified_expander.get(0).unwrap().unwrap();
            let b: FheInt64 = unverified_expander.get(1).unwrap().unwrap();
            let c: FheBool = unverified_expander.get(2).unwrap().unwrap();
            let d: FheUint4 = unverified_expander.get(3).unwrap().unwrap();

            let a: u32 = a.decrypt(&ck);
            assert_eq!(a, 17);
            let b: i64 = b.decrypt(&ck);
            assert_eq!(b, -1);
            let c = c.decrypt(&ck);
            assert!(!c);
            let d: u8 = d.decrypt(&ck);
            assert_eq!(d, 3);

            assert!(unverified_expander.get::<FheBool>(4).unwrap().is_none());
        }
    }

    /// Sets a server key of `device`, decompressed from `compressed_sk`, as the key of the thread
    #[cfg(feature = "zk-pok")]
    fn set_server_key_on(device: crate::Device, compressed_sk: &crate::CompressedServerKey) {
        match device {
            crate::Device::Cpu => set_server_key(compressed_sk.decompress()),
            #[cfg(feature = "gpu")]
            crate::Device::CudaGpu => set_server_key(compressed_sk.decompress_to_gpu()),
            #[cfg(feature = "hpu")]
            crate::Device::Hpu => panic!("Hpu does not support ProvenCompactCiphertextList"),
        }
    }

    #[cfg(feature = "zk-pok")]
    #[test]
    fn test_seeded_proven_compact_list() {
        execute_seeded_proven_compact_list(crate::Device::Cpu);
    }

    /// With the `gpu-zk` feature the proofs are computed on the GPU, so this also checks that the
    /// GPU prover gives the same proof for the same seed. Without `gpu-zk` the proofs are computed
    /// on the CPU, and only the expansion runs on the GPU.
    #[cfg(all(feature = "zk-pok", feature = "gpu"))]
    #[test]
    fn test_gpu_seeded_proven_compact_list() {
        execute_seeded_proven_compact_list(crate::Device::CudaGpu);
    }

    /// Two proven lists built with the same seed are equal, and two lists built with different
    /// seeds have different proofs. The list, and a copy moved to `device`, expand on `device`.
    #[cfg(feature = "zk-pok")]
    fn execute_seeded_proven_compact_list(device: crate::Device) {
        let config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();

        let ck = crate::ClientKey::generate(config);
        let pk = crate::CompactPublicKey::new(&ck);
        set_server_key_on(device, &crate::CompressedServerKey::new(&ck));

        // Intentionally low so that we test when multiple lists and proofs are needed
        let crs = CompactPkeCrs::from_config(config, 32).unwrap();
        let metadata = b"seed";

        let mut rng = thread_rng();
        let seed_a: [u8; 32] = rng.gen();
        let seed_b: [u8; 32] = rng.gen();
        println!("seed_a: {seed_a:?}, seed_b: {seed_b:?}");

        let build = |seed: &[u8]| {
            ProvenCompactCiphertextList::builder(&pk)
                .push(17u32)
                .push(-1i64)
                .push(false)
                .push(true)
                .build_with_proof_packed_seeded(
                    &crs,
                    metadata,
                    ZkComputeLoad::Proof,
                    seed,
                    SeededEncryptionMode::Aes256,
                )
        };

        let list_a1 = build(&seed_a).unwrap();
        let list_a2 = build(&seed_a).unwrap();
        let list_b = build(&seed_b).unwrap();

        assert!(
            list_a1 == list_a2,
            "same seed must produce identical output"
        );
        assert!(
            list_a1 != list_b,
            "different seeds must produce different output"
        );
        // The proofs alone must differ for different seeds, not only the ciphertexts
        let proofs = |list: &ProvenCompactCiphertextList| {
            let integer_list: crate::integer::ciphertext::ProvenCompactCiphertextList =
                list.inner.clone().into();
            integer_list
                .ct_list
                .proved_lists
                .into_iter()
                .map(|(_, proof)| proof)
                .collect::<Vec<_>>()
        };
        assert!(proofs(&list_a1).len() > 1);
        assert!(
            proofs(&list_a1) != proofs(&list_b),
            "different seeds must produce different proofs"
        );

        let min_seed_len = SeededEncryptionMode::Aes256.min_seed_len();
        assert!(
            build(&seed_a[..min_seed_len - 1]).is_err(),
            "seeds shorter than the minimum length must be rejected"
        );

        let mut moved_list = list_a1.clone();
        moved_list.move_to_current_device().unwrap();
        assert_eq!(moved_list.current_device(), device);

        for list in [&list_a1, &moved_list] {
            let expander = list.verify_and_expand(&crs, &pk, metadata).unwrap();
            let a: FheUint32 = expander.get(0).unwrap().unwrap();
            let b: FheInt64 = expander.get(1).unwrap().unwrap();
            let c: FheBool = expander.get(2).unwrap().unwrap();
            let d: FheBool = expander.get(3).unwrap().unwrap();
            assert_eq!(
                [
                    a.current_device(),
                    b.current_device(),
                    c.current_device(),
                    d.current_device(),
                ],
                [device; 4]
            );
            let da: u32 = a.decrypt(&ck);
            let db: i64 = b.decrypt(&ck);
            assert_eq!(da, 17u32);
            assert_eq!(db, -1i64);
            assert!(!c.decrypt(&ck));
            assert!(d.decrypt(&ck));
        }
    }

    #[cfg(feature = "zk-pok")]
    #[test]
    fn test_empty_proven_list() {
        let config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();

        let ck = crate::ClientKey::generate(config);
        let sk = crate::ServerKey::new(&ck);
        let pk = crate::CompactPublicKey::new(&ck);

        set_server_key(sk);

        let crs = CompactPkeCrs::from_config(config, 32).unwrap();

        let metadata = b"hlapi";

        let compact_list = CompactCiphertextList::builder(&pk)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        let expander = compact_list.verify_and_expand(&crs, &pk, metadata).unwrap();

        assert!(expander.get::<FheBool>(0).unwrap().is_none());
    }

    /// Same contract as on CPU, see [`test_empty_proven_list`]. The GPU cannot hold an empty list,
    /// so this also checks that moving one to the GPU keeps it on CPU instead of failing.
    #[cfg(all(feature = "zk-pok", feature = "gpu"))]
    #[test]
    fn test_gpu_empty_proven_list() {
        let config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();

        let ck = crate::ClientKey::generate(config);
        let gpu_sk = CompressedServerKey::new(&ck).decompress_to_gpu();
        let pk = crate::CompactPublicKey::new(&ck);

        set_server_key(gpu_sk);

        let crs = CompactPkeCrs::from_config(config, 32).unwrap();

        let metadata = b"hlapi";

        let compact_list = CompactCiphertextList::builder(&pk)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        let mut moved = compact_list.clone();
        moved.move_to_current_device().unwrap();
        assert_eq!(moved.current_device(), crate::Device::Cpu);

        for list in [&compact_list, &moved] {
            assert_eq!(
                list.verify(&crs, &pk, metadata),
                crate::zk::ZkVerificationOutcome::Valid
            );

            let expanders = [
                list.verify_and_expand(&crs, &pk, metadata).unwrap(),
                list.expand_without_verification().unwrap(),
            ];
            for expander in expanders {
                assert!(expander.is_empty());
                assert!(expander.get::<FheBool>(0).unwrap().is_none());
            }
        }
    }

    #[cfg(all(feature = "zk-pok", feature = "gpu"))]
    #[test]
    fn test_gpu_proven_compact_list() {
        let iters = [
            0,
            #[cfg(feature = "gpu-experimental-pbs")]
            1,
        ];
        for i in iters {
            let config = if i == 0 {
                crate::ConfigBuilder::with_custom_parameters(
                    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                )
                .use_dedicated_compact_public_key_parameters((
                    PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                ))
                .build()
            } else {
                #[cfg(feature = "gpu-experimental-pbs")]
                {
                    crate::ConfigBuilder::with_custom_parameters(
                        PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    )
                    .use_dedicated_compact_public_key_parameters((
                        PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                        PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                    ))
                    .build()
                }
                #[cfg(not(feature = "gpu-experimental-pbs"))]
                panic!("Unexpected parameter set")
            };

            let ck = crate::ClientKey::generate(config);
            let compressed_server_key = CompressedServerKey::new(&ck);
            let gpu_sk = compressed_server_key.decompress_to_gpu();
            let pk = crate::CompactPublicKey::new(&ck);

            set_server_key(gpu_sk);

            // Intentionally low so that we test when multiple lists and proofs are needed
            let crs = CompactPkeCrs::from_config(config, 32).unwrap();

            let metadata = b"hlapi";

            let compact_list = ProvenCompactCiphertextList::builder(&pk)
                .push(17u32)
                .push(-1i64)
                .push(false)
                .push_with_num_bits(3u32, 4)
                .unwrap()
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            let serialized = bincode::serialize(&compact_list).unwrap();
            let mut compact_list: ProvenCompactCiphertextList =
                bincode::deserialize(&serialized).unwrap();
            compact_list.move_to_current_device().unwrap();
            assert_eq!(compact_list.current_device(), crate::Device::CudaGpu);
            let expander = compact_list.verify_and_expand(&crs, &pk, metadata).unwrap();

            {
                let a: FheUint32 = expander.get(0).unwrap().unwrap();
                let b: FheInt64 = expander.get(1).unwrap().unwrap();
                let c: FheBool = expander.get(2).unwrap().unwrap();
                let d: FheUint4 = expander.get(3).unwrap().unwrap();

                assert_eq!(
                    [
                        a.current_device(),
                        b.current_device(),
                        c.current_device(),
                        d.current_device(),
                    ],
                    [crate::Device::CudaGpu; 4]
                );

                let a: u32 = a.decrypt(&ck);
                assert_eq!(a, 17);
                let b: i64 = b.decrypt(&ck);
                assert_eq!(b, -1);
                let c = c.decrypt(&ck);
                assert!(!c);
                let d: u8 = d.decrypt(&ck);
                assert_eq!(d, 3);

                assert!(expander.get::<FheBool>(4).unwrap().is_none());
            }

            {
                // Incorrect type
                assert!(expander.get::<FheInt64>(0).is_err());

                // Correct type but wrong number of bits
                assert!(expander.get::<FheUint16>(0).is_err());
            }

            let unverified_expander = compact_list.expand_without_verification().unwrap();

            {
                let a: FheUint32 = unverified_expander.get(0).unwrap().unwrap();
                let b: FheInt64 = unverified_expander.get(1).unwrap().unwrap();
                let c: FheBool = unverified_expander.get(2).unwrap().unwrap();
                let d: FheUint4 = unverified_expander.get(3).unwrap().unwrap();

                assert_eq!(
                    [
                        a.current_device(),
                        b.current_device(),
                        c.current_device(),
                        d.current_device(),
                    ],
                    [crate::Device::CudaGpu; 4]
                );

                let a: u32 = a.decrypt(&ck);
                assert_eq!(a, 17);
                let b: i64 = b.decrypt(&ck);
                assert_eq!(b, -1);
                let c = c.decrypt(&ck);
                assert!(!c);
                let d: u8 = d.decrypt(&ck);
                assert_eq!(d, 3);

                assert!(unverified_expander.get::<FheBool>(4).unwrap().is_none());
            }
        }
    }

    /// Lists that cannot be moved to the GPU must still give `InvalidZkProof` when their proof is
    /// not valid, as on CPU.
    #[cfg(all(feature = "zk-pok", feature = "gpu"))]
    #[test]
    fn test_gpu_verify_and_expand_unsupported_list_with_invalid_proof() {
        let config = crate::ConfigBuilder::with_custom_parameters(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .use_dedicated_compact_public_key_parameters((
            PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ))
        .build();

        let ck = crate::ClientKey::generate(config);
        let pk = crate::CompactPublicKey::new(&ck);
        set_server_key(CompressedServerKey::new(&ck).decompress_to_gpu());

        let crs = CompactPkeCrs::from_config(config, 32).unwrap();
        let metadata = b"hlapi";

        let packed_list = ProvenCompactCiphertextList::builder(&pk)
            .push(17u32)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        // The GPU only expands packed lists
        let mut unpacked_list = packed_list.clone();
        unpacked_list.inner =
            crate::integer::ciphertext::CompactCiphertextList::builder(&pk.key.key)
                .push(17u32)
                .build_with_proof(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap()
                .into();

        // The GPU does not expand strings. The 16 blocks of the u32 hold 4 ASCII characters.
        let mut string_list = packed_list.clone();
        let mut integer_list: crate::integer::ciphertext::ProvenCompactCiphertextList =
            string_list.inner.clone().into();
        integer_list.info = vec![DataKind::String {
            n_chars: 4,
            padded: false,
        }];
        string_list.inner = integer_list.into();

        for list in [unpacked_list, string_list] {
            let err = list.verify_and_expand(&crs, &pk, b"other").err().unwrap();
            assert_eq!(*err.kind(), crate::ErrorKind::InvalidZkProof);

            // With a valid proof, the error of the move to the GPU is returned
            let err = list.verify_and_expand(&crs, &pk, metadata).err().unwrap();
            assert_ne!(*err.kind(), crate::ErrorKind::InvalidZkProof);
        }

        // A container that does not have the length given by the LWE size and the ciphertext
        // count cannot be verified, the error of the move to the GPU is returned
        type LweListFields = (
            Vec<u64>,
            crate::core_crypto::prelude::LweSize,
            crate::core_crypto::prelude::LweCiphertextCount,
            crate::core_crypto::prelude::CiphertextModulus<u64>,
        );
        let changes: [fn(&mut LweListFields); 2] = [
            // Shorter than the mask
            |fields| fields.0.truncate(1),
            // The expected length does not fit in a usize
            |fields| {
                fields.0.clear();
                fields.1 = crate::core_crypto::prelude::LweSize(3);
                fields.2 = crate::core_crypto::prelude::LweCiphertextCount(1 << 63);
            },
        ];
        for change in changes {
            let mut changed_list = packed_list.clone();
            let mut integer_list: crate::integer::ciphertext::ProvenCompactCiphertextList =
                changed_list.inner.clone().into();
            let lwe_list = &mut integer_list.ct_list.proved_lists[0].0.ct_list;
            // `from_container` rejects a container of the wrong length, so edit the serialized
            // fields
            let mut lwe_list_fields: LweListFields =
                bincode::deserialize(&bincode::serialize(lwe_list).unwrap()).unwrap();
            change(&mut lwe_list_fields);
            *lwe_list =
                bincode::deserialize(&bincode::serialize(&lwe_list_fields).unwrap()).unwrap();
            changed_list.inner = integer_list.into();

            let err = changed_list
                .verify_and_expand(&crs, &pk, b"other")
                .err()
                .unwrap();
            assert_ne!(*err.kind(), crate::ErrorKind::InvalidZkProof);
        }
    }

    #[cfg(feature = "zk-pok")]
    mod mixed_types {
        use super::*;
        use crate::CompressedServerKey;

        /// Clear values of one boolean and of unsigned integers of 8, 16, 32, 64, 128, 160 and 256
        /// bits, in the order of [`Self::KINDS`]
        #[derive(Debug)]
        struct MixedTypeClearValues {
            boolean: bool,
            uint8: u8,
            uint16: u16,
            uint32: u32,
            uint64: u64,
            uint128: u128,
            uint160: crate::integer::U256,
            uint256: crate::integer::U256,
        }

        impl MixedTypeClearValues {
            const KINDS: [crate::FheTypes; 8] = [
                crate::FheTypes::Bool,
                crate::FheTypes::Uint8,
                crate::FheTypes::Uint16,
                crate::FheTypes::Uint32,
                crate::FheTypes::Uint64,
                crate::FheTypes::Uint128,
                crate::FheTypes::Uint160,
                crate::FheTypes::Uint256,
            ];

            fn random() -> Self {
                let mut rng = thread_rng();
                let uint160_high_bits = rng.gen::<u128>() & ((1u128 << 32) - 1);
                Self {
                    boolean: rng.gen(),
                    uint8: rng.gen(),
                    uint16: rng.gen(),
                    uint32: rng.gen(),
                    uint64: rng.gen(),
                    uint128: rng.gen(),
                    uint160: crate::integer::U256::from((rng.gen::<u128>(), uint160_high_bits)),
                    uint256: crate::integer::U256::from((rng.gen::<u128>(), rng.gen::<u128>())),
                }
            }

            fn push_into(&self, builder: &mut CompactCiphertextListBuilder) {
                builder
                    .push(self.boolean)
                    .push(self.uint8)
                    .push(self.uint16)
                    .push(self.uint32)
                    .push(self.uint64)
                    .push(self.uint128)
                    .push_with_num_bits(self.uint160, 160)
                    .unwrap()
                    .push(self.uint256);
            }

            /// Checks the length, the kinds, the values and the device of the items of `expander`,
            /// and that a get with a type other than the stored one gives an error.
            fn check_expander(
                &self,
                expander: &CompactCiphertextListExpander,
                ck: &crate::ClientKey,
                expected_device: crate::Device,
            ) {
                assert_eq!(expander.len(), Self::KINDS.len());
                for (index, kind) in Self::KINDS.iter().enumerate() {
                    assert_eq!(expander.get_kind_of(index), Some(*kind), "index {index}");
                }
                assert_eq!(expander.get_kind_of(Self::KINDS.len()), None);
                assert!(expander
                    .get::<FheBool>(Self::KINDS.len())
                    .unwrap()
                    .is_none());

                let expanded = MixedTypeValues::get_from(expander);
                assert_eq!(expanded.devices(), [expected_device; 8]);

                let boolean: bool = expanded.boolean.decrypt(ck);
                assert_eq!(boolean, self.boolean);
                let uint8: u8 = expanded.uint8.decrypt(ck);
                assert_eq!(uint8, self.uint8);
                let uint16: u16 = expanded.uint16.decrypt(ck);
                assert_eq!(uint16, self.uint16);
                let uint32: u32 = expanded.uint32.decrypt(ck);
                assert_eq!(uint32, self.uint32);
                let uint64: u64 = expanded.uint64.decrypt(ck);
                assert_eq!(uint64, self.uint64);
                let uint128: u128 = expanded.uint128.decrypt(ck);
                assert_eq!(uint128, self.uint128);
                let uint160: crate::integer::U256 = expanded.uint160.decrypt(ck);
                assert_eq!(uint160, self.uint160);
                let uint256: crate::integer::U256 = expanded.uint256.decrypt(ck);
                assert_eq!(uint256, self.uint256);

                // Each slot refuses the types that have another kind or another number of blocks
                assert!(expander.get::<FheUint8>(0).is_err());
                assert!(expander.get::<FheBool>(1).is_err());
                assert!(expander.get::<FheUint16>(1).is_err());
                assert!(expander.get::<FheUint8>(2).is_err());
                assert!(expander.get::<crate::FheUint64>(3).is_err());
                assert!(expander.get::<FheUint32>(4).is_err());
                assert!(expander.get::<crate::FheUint160>(5).is_err());
                assert!(expander.get::<crate::FheUint256>(6).is_err());
                assert!(expander.get::<crate::FheUint160>(7).is_err());
                assert!(expander.get::<crate::FheInt256>(7).is_err());
            }
        }

        /// The eight items of a list built by [`MixedTypeClearValues::push_into`]
        struct MixedTypeValues {
            boolean: FheBool,
            uint8: FheUint8,
            uint16: FheUint16,
            uint32: FheUint32,
            uint64: crate::FheUint64,
            uint128: crate::FheUint128,
            uint160: crate::FheUint160,
            uint256: crate::FheUint256,
        }

        impl MixedTypeValues {
            fn get_from(expander: &CompactCiphertextListExpander) -> Self {
                Self {
                    boolean: expander.get(0).unwrap().unwrap(),
                    uint8: expander.get(1).unwrap().unwrap(),
                    uint16: expander.get(2).unwrap().unwrap(),
                    uint32: expander.get(3).unwrap().unwrap(),
                    uint64: expander.get(4).unwrap().unwrap(),
                    uint128: expander.get(5).unwrap().unwrap(),
                    uint160: expander.get(6).unwrap().unwrap(),
                    uint256: expander.get(7).unwrap().unwrap(),
                }
            }

            fn devices(&self) -> [crate::Device; 8] {
                [
                    self.boolean.current_device(),
                    self.uint8.current_device(),
                    self.uint16.current_device(),
                    self.uint32.current_device(),
                    self.uint64.current_device(),
                    self.uint128.current_device(),
                    self.uint160.current_device(),
                    self.uint256.current_device(),
                ]
            }

            /// The blocks of each item, copied to the CPU
            #[cfg(feature = "gpu")]
            fn blocks(&self) -> [Vec<crate::shortint::Ciphertext>; 8] {
                [
                    vec![self.boolean.ciphertext.on_cpu().0.clone()],
                    self.uint8.ciphertext.on_cpu().blocks.clone(),
                    self.uint16.ciphertext.on_cpu().blocks.clone(),
                    self.uint32.ciphertext.on_cpu().blocks.clone(),
                    self.uint64.ciphertext.on_cpu().blocks.clone(),
                    self.uint128.ciphertext.on_cpu().blocks.clone(),
                    self.uint160.ciphertext.on_cpu().blocks.clone(),
                    self.uint256.ciphertext.on_cpu().blocks.clone(),
                ]
            }
        }

        const METADATA: &[u8] = b"hlapi";

        /// The keys, the CRS, random clear values, and a plain list and a proven list of these
        /// values
        fn setup_mixed_type_lists() -> (
            crate::ClientKey,
            CompressedServerKey,
            crate::CompactPublicKey,
            CompactPkeCrs,
            MixedTypeClearValues,
            CompactCiphertextList,
            ProvenCompactCiphertextList,
        ) {
            let config = crate::ConfigBuilder::with_custom_parameters(
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .use_dedicated_compact_public_key_parameters((
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ))
            .build();

            let ck = crate::ClientKey::generate(config);
            let compressed_sk = CompressedServerKey::new(&ck);
            let pk = crate::CompactPublicKey::new(&ck);

            // Intentionally low so that we test when multiple lists and proofs are needed
            let crs = CompactPkeCrs::from_config(config, 32).unwrap();

            let values = MixedTypeClearValues::random();
            println!("values: {values:?}");

            let mut builder = CompactCiphertextList::builder(&pk);
            values.push_into(&mut builder);
            let compact_list = builder.build_packed();

            let mut builder = ProvenCompactCiphertextList::builder(&pk);
            values.push_into(&mut builder);
            let proven_list = builder
                .build_with_proof_packed(&crs, METADATA, ZkComputeLoad::Proof)
                .unwrap();

            (
                ck,
                compressed_sk,
                pk,
                crs,
                values,
                compact_list,
                proven_list,
            )
        }

        #[test]
        fn test_compact_list_mixed_types() {
            execute_compact_list_mixed_types(crate::Device::Cpu);
        }

        #[cfg(feature = "gpu")]
        #[test]
        fn test_gpu_compact_list_mixed_types() {
            execute_compact_list_mixed_types(crate::Device::CudaGpu);
        }

        /// A boolean and unsigned integers of 8 to 256 bits, in one plain list and in one proven
        /// list, expanded with a key of `device`. Each list is expanded as built, and after a move
        /// to `device`.
        fn execute_compact_list_mixed_types(device: crate::Device) {
            let (ck, compressed_sk, pk, crs, values, compact_list, proven_list) =
                setup_mixed_type_lists();
            set_server_key_on(device, &compressed_sk);

            let mut moved_compact_list = compact_list.clone();
            moved_compact_list.move_to_current_device().unwrap();
            assert_eq!(moved_compact_list.current_device(), device);
            for list in [&compact_list, &moved_compact_list] {
                assert_eq!(list.len(), MixedTypeClearValues::KINDS.len());
                for (index, kind) in MixedTypeClearValues::KINDS.iter().enumerate() {
                    assert_eq!(list.get_kind_of(index), Some(*kind), "index {index}");
                }
                values.check_expander(&list.expand().unwrap(), &ck, device);
            }

            let mut moved_proven_list = proven_list.clone();
            moved_proven_list.move_to_current_device().unwrap();
            assert_eq!(moved_proven_list.current_device(), device);
            for list in [&proven_list, &moved_proven_list] {
                assert_eq!(list.len(), MixedTypeClearValues::KINDS.len());
                for (index, kind) in MixedTypeClearValues::KINDS.iter().enumerate() {
                    assert_eq!(list.get_kind_of(index), Some(*kind), "index {index}");
                }
                let expanders = [
                    list.verify_and_expand(&crs, &pk, METADATA).unwrap(),
                    list.expand_without_verification().unwrap(),
                ];
                for expander in &expanders {
                    values.check_expander(expander, &ck, device);
                }
            }
        }

        /// Each block of a boolean and of unsigned integers of 8 to 256 bits gets the same degree,
        /// noise level, moduli and atomic pattern from a GPU expansion as from a CPU expansion
        #[cfg(feature = "gpu")]
        #[test]
        fn test_gpu_compact_list_mixed_types_block_metadata() {
            use crate::shortint::ciphertext::{Degree, NoiseLevel};

            let (_ck, compressed_sk, pk, crs, _values, compact_list, proven_list) =
                setup_mixed_type_lists();

            let expand_all = || {
                [
                    compact_list.expand().unwrap(),
                    proven_list.verify_and_expand(&crs, &pk, METADATA).unwrap(),
                    proven_list.expand_without_verification().unwrap(),
                ]
            };

            set_server_key(compressed_sk.decompress());
            let cpu_blocks =
                expand_all().map(|expander| MixedTypeValues::get_from(&expander).blocks());

            set_server_key(compressed_sk.decompress_to_gpu());
            let gpu_values = expand_all().map(|expander| MixedTypeValues::get_from(&expander));

            for (expander_idx, (cpu_items, gpu_items)) in
                cpu_blocks.iter().zip(gpu_values.iter()).enumerate()
            {
                // Without this check, a CPU fallback would compare the CPU with itself
                assert_eq!(gpu_items.devices(), [crate::Device::CudaGpu; 8]);

                for (item_idx, (cpu_item, gpu_item)) in
                    cpu_items.iter().zip(gpu_items.blocks()).enumerate()
                {
                    let context = format!("expander {expander_idx}, item {item_idx}");
                    assert_eq!(gpu_item.len(), cpu_item.len(), "block count, {context}");
                    for (block_idx, (cpu_block, gpu_block)) in
                        cpu_item.iter().zip(gpu_item.iter()).enumerate()
                    {
                        let context = format!("{context}, block {block_idx}");
                        assert_eq!(gpu_block.degree, cpu_block.degree, "degree, {context}");
                        assert_eq!(
                            gpu_block.noise_level(),
                            cpu_block.noise_level(),
                            "noise level, {context}"
                        );
                        assert_eq!(
                            gpu_block.message_modulus, cpu_block.message_modulus,
                            "message modulus, {context}"
                        );
                        assert_eq!(
                            gpu_block.carry_modulus, cpu_block.carry_modulus,
                            "carry modulus, {context}"
                        );
                        assert_eq!(
                            gpu_block.atomic_pattern, cpu_block.atomic_pattern,
                            "atomic pattern, {context}"
                        );
                        assert_eq!(
                            gpu_block.ct.ciphertext_modulus(),
                            cpu_block.ct.ciphertext_modulus(),
                            "ciphertext modulus, {context}"
                        );
                        assert_eq!(
                            gpu_block.ct.lwe_size(),
                            cpu_block.ct.lwe_size(),
                            "LWE size, {context}"
                        );

                        // The expected values, so that a defect present on the two backends is
                        // also detected: item 0 is the boolean
                        let expected_degree = if item_idx == 0 {
                            Degree::new(1)
                        } else {
                            Degree::new(cpu_block.message_modulus.0 - 1)
                        };
                        assert_eq!(gpu_block.degree, expected_degree, "degree value, {context}");
                        assert_eq!(
                            gpu_block.noise_level(),
                            NoiseLevel::NOMINAL,
                            "noise level value, {context}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(feature = "strings")]
    #[test]
    fn test_compact_list_with_string_and_casting() {
        for compute_param in [
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128.into(),
        ] {
            test_compact_list_with_string_and_casting_inner(compute_param);
        }
    }

    #[cfg(feature = "strings")]
    fn test_compact_list_with_string_and_casting_inner(params: AtomicPatternParameters) {
        use crate::FheAsciiString;

        let config = crate::ConfigBuilder::with_custom_parameters(params)
            .use_dedicated_compact_public_key_parameters((
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ))
            .build();

        let ck = crate::ClientKey::generate(config);
        let sk = crate::ServerKey::new(&ck);
        let pk = crate::CompactPublicKey::new(&ck);

        let string1 = ClearString::new("The quick brown fox".to_string());
        let string2 = ClearString::new("jumps over the lazy dog".to_string());

        let compact_list = CompactCiphertextList::builder(&pk)
            .push(17u32)
            .push(true)
            .push(&string1)
            .push_string_with_fixed_size(&string2, 55)
            .build_packed();

        let serialized = bincode::serialize(&compact_list).unwrap();
        let compact_list: CompactCiphertextList = bincode::deserialize(&serialized).unwrap();
        let expander = compact_list.expand_with_key(&sk).unwrap();

        {
            let a: FheUint32 = expander.get(0).unwrap().unwrap();
            let b: FheBool = expander.get(1).unwrap().unwrap();
            let c: FheAsciiString = expander.get(2).unwrap().unwrap();
            let d: FheAsciiString = expander.get(3).unwrap().unwrap();

            assert_eq!(expander.get_kind_of(0), Some(crate::FheTypes::Uint32));
            assert_eq!(expander.get_kind_of(1), Some(crate::FheTypes::Bool));
            assert_eq!(expander.get_kind_of(2), Some(crate::FheTypes::AsciiString));
            assert_eq!(expander.get_kind_of(3), Some(crate::FheTypes::AsciiString));

            let a: u32 = a.decrypt(&ck);
            assert_eq!(a, 17);
            let b: bool = b.decrypt(&ck);
            assert!(b);
            let c = c.decrypt(&ck);
            assert_eq!(&c, string1.str());
            let d = d.decrypt(&ck);
            assert_eq!(&d, string2.str());

            assert!(expander.get::<FheBool>(4).unwrap().is_none());
        }

        {
            // Incorrect type
            assert!(expander.get::<FheInt64>(0).is_err());

            // Correct type but wrong number of bits
            assert!(expander.get::<FheAsciiString>(0).is_err());
        }
    }

    fn test_safe_deserialization_ct_list(is_packed: bool) {
        let (client_key, sks) = generate_keys(ConfigBuilder::default().build());
        set_server_key(sks);

        let public_key = CompactPublicKey::new(&client_key);

        let msg = [27u8, 10, 3];

        let mut builder = CompactCiphertextList::builder(&public_key);
        for value in msg {
            builder.push(value);
        }

        let ct_list = if is_packed {
            builder.build_packed()
        } else {
            builder.build()
        };

        let mut buffer = vec![];

        let config = SerializationConfig::new(1 << 20).disable_versioning();

        let size = config.serialized_size(&ct_list).unwrap();
        config.serialize_into(&ct_list, &mut buffer).unwrap();

        assert_eq!(size as usize, buffer.len());

        let to_param_set = |list_size_constraint| {
            let params =
                CompactCiphertextListConformanceParams::from_parameters_and_size_constraint(
                    public_key.parameters(),
                    list_size_constraint,
                );

            if is_packed {
                params
            } else {
                params.allow_unpacked()
            }
        };

        let wrong_pke_params =
            CompactCiphertextListConformanceParams::from_parameters_and_size_constraint(
                PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128
                    .try_into()
                    .unwrap(),
                ListSizeConstraint::exact_size(3),
            );

        for param_set in [
            if is_packed {
                wrong_pke_params
            } else {
                wrong_pke_params.allow_unpacked()
            },
            to_param_set(ListSizeConstraint::exact_size(2)),
            to_param_set(ListSizeConstraint::exact_size(4)),
            to_param_set(ListSizeConstraint::try_size_in_range(1, 2).unwrap()),
            to_param_set(ListSizeConstraint::try_size_in_range(4, 5).unwrap()),
        ] {
            assert!(DeserializationConfig::new(1 << 20)
                .deserialize_from::<CompactCiphertextList>(buffer.as_slice(), &param_set)
                .is_err());
        }

        for len_constraint in [
            ListSizeConstraint::exact_size(3),
            ListSizeConstraint::try_size_in_range(2, 3).unwrap(),
            ListSizeConstraint::try_size_in_range(3, 4).unwrap(),
            ListSizeConstraint::try_size_in_range(2, 4).unwrap(),
        ] {
            let params = to_param_set(len_constraint);

            DeserializationConfig::new(1 << 20)
                .deserialize_from::<CompactCiphertextList>(buffer.as_slice(), &params)
                .unwrap();
        }

        let params = to_param_set(ListSizeConstraint::exact_size(3));
        let ct2 = DeserializationConfig::new(1 << 20)
            .deserialize_from::<CompactCiphertextList>(buffer.as_slice(), &params)
            .unwrap();

        let mut cts = Vec::with_capacity(3);
        let expander = ct2.expand().unwrap();
        for i in 0..3 {
            cts.push(expander.get::<FheUint8>(i).unwrap().unwrap());
        }

        let dec: Vec<u8> = cts.iter().map(|a| a.decrypt(&client_key)).collect();

        assert_eq!(&msg[..], &dec);
    }

    #[test]
    fn safe_deserialization_ct_list() {
        test_safe_deserialization_ct_list(false);
    }

    #[test]
    fn safe_deserialization_ct_list_packed() {
        test_safe_deserialization_ct_list(true);
    }

    #[test]
    fn safe_deserialization_ct_list_versioned() {
        let (client_key, sks) = generate_keys(ConfigBuilder::default().build());
        set_server_key(sks);

        let public_key = CompactPublicKey::new(&client_key);

        let msg = [27u8, 10, 3];

        let ct_list = CompactCiphertextList::builder(&public_key)
            .push(27u8)
            .push(10u8)
            .push(3u8)
            .build();

        let mut buffer = vec![];

        let config = SerializationConfig::new(1 << 20);

        let size = config.serialized_size(&ct_list).unwrap();
        config.serialize_into(&ct_list, &mut buffer).unwrap();

        assert_eq!(size as usize, buffer.len());

        let to_param_set = |list_size_constraint| {
            CompactCiphertextListConformanceParams::from_parameters_and_size_constraint(
                public_key.parameters(),
                list_size_constraint,
            )
            .allow_unpacked()
        };

        for param_set in [
            CompactCiphertextListConformanceParams::from_parameters_and_size_constraint(
                PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128
                    .try_into()
                    .unwrap(),
                ListSizeConstraint::exact_size(3),
            )
            .allow_unpacked(),
            to_param_set(ListSizeConstraint::exact_size(2)),
            to_param_set(ListSizeConstraint::exact_size(4)),
            to_param_set(ListSizeConstraint::try_size_in_range(1, 2).unwrap()),
            to_param_set(ListSizeConstraint::try_size_in_range(4, 5).unwrap()),
        ] {
            assert!(DeserializationConfig::new(1 << 20)
                .deserialize_from::<CompactCiphertextList>(buffer.as_slice(), &param_set)
                .is_err());
        }

        for len_constraint in [
            ListSizeConstraint::exact_size(3),
            ListSizeConstraint::try_size_in_range(2, 3).unwrap(),
            ListSizeConstraint::try_size_in_range(3, 4).unwrap(),
            ListSizeConstraint::try_size_in_range(2, 4).unwrap(),
        ] {
            let params = to_param_set(len_constraint);

            DeserializationConfig::new(1 << 20)
                .deserialize_from::<CompactCiphertextList>(buffer.as_slice(), &params)
                .unwrap();
        }

        let params = to_param_set(ListSizeConstraint::exact_size(3));
        let ct2 = DeserializationConfig::new(1 << 20)
            .deserialize_from::<CompactCiphertextList>(buffer.as_slice(), &params)
            .unwrap();

        let mut cts = Vec::with_capacity(3);
        let expander = ct2.expand().unwrap();
        for i in 0..3 {
            cts.push(expander.get::<FheUint8>(i).unwrap().unwrap());
        }

        let dec: Vec<u8> = cts.iter().map(|a| a.decrypt(&client_key)).collect();

        assert_eq!(&msg[..], &dec);
    }
}
