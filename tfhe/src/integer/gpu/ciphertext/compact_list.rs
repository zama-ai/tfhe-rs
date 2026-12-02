use crate::core_crypto::commons::traits::contiguous_entity_container::ContiguousEntityContainer;
use crate::core_crypto::entities::LweCompactCiphertextList;
use crate::core_crypto::gpu::lwe_ciphertext_list::CudaLweCiphertextList;
use crate::core_crypto::gpu::lwe_keyswitch_key::CudaLweKeyswitchKey;
use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::{
    lwe_compact_ciphertext_list_mask_count, lwe_compact_ciphertext_list_size, CiphertextModulus,
    LweCiphertext, LweCiphertextCount, LweCompactCiphertextListOwned,
};
use crate::integer::ciphertext::{CompactCiphertextListExpander, DataKind};
use crate::integer::gpu::ciphertext::compressed_ciphertext_list::CudaExpandable;
use crate::integer::gpu::ciphertext::info::{CudaBlockInfo, CudaRadixCiphertextInfo};
use crate::integer::gpu::ciphertext::{CudaRadixCiphertext, CudaVec, KsType, LweDimension};
use crate::integer::gpu::cuda_backend_expand;
use crate::integer::gpu::key_switching_key::CudaKeySwitchingKey;
use crate::integer::gpu::server_key::{CudaDynamicKeyswitchingKey, CudaServerKey};
use crate::shortint::ciphertext::CompactCiphertextList;
use crate::shortint::parameters::{CompactCiphertextListExpansionKind, Degree, NoiseLevel};
use crate::shortint::{AtomicPatternKind, CarryModulus, Ciphertext, MessageModulus, PBSOrder};
use crate::GpuIndex;
use itertools::Itertools;
use std::ops::Range;
use tfhe_cuda_backend::cuda_bind::cuda_memcpy_async_to_gpu;
#[derive(Clone)]
pub struct CudaCompactCiphertextListInfo {
    pub info: CudaBlockInfo,
    pub data_kind: DataKind,
}

impl CudaCompactCiphertextListInfo {
    pub(crate) fn total_block_count(info: &[Self]) -> crate::Result<usize> {
        info.iter().try_fold(0usize, |acc, x| {
            acc.checked_add(x.data_kind.num_blocks(x.info.message_modulus)?)
                .ok_or_else(|| {
                    crate::error!("Overflow while trying to compute total num blocks for list")
                })
        })
    }
}

/// The key used to expand a compact ciphertext list, as `IntegerCompactCiphertextListExpansionMode`
/// on the CPU
pub(crate) enum CudaCompactCiphertextListExpansionKey<'key> {
    /// The list is cast with a dedicated casting key, then unpacked
    CastAndUnpack(&'key CudaKeySwitchingKey<'key>),
    /// The list is encrypted under the computing parameters and is unpacked with the server key
    UnpackAndSanitize(&'key CudaServerKey),
}

pub struct CudaCompactCiphertextListExpander {
    pub(crate) expanded_blocks: CudaLweCiphertextList<u64>,
    pub(crate) blocks_info: Vec<CudaCompactCiphertextListInfo>,
}

impl CudaCompactCiphertextListExpander {
    pub fn new(
        expanded_blocks: CudaLweCiphertextList<u64>,
        info: Vec<CudaCompactCiphertextListInfo>,
    ) -> Self {
        Self {
            expanded_blocks,
            blocks_info: info,
        }
    }

    pub fn len(&self) -> usize {
        self.blocks_info.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_kind_of(&self, index: usize) -> Option<DataKind> {
        let blocks = self.blocks_info.get(index)?;
        Some(blocks.data_kind)
    }

    pub fn message_modulus(&self, index: usize) -> Option<MessageModulus> {
        let blocks = self.blocks_info.get(index)?;
        Some(blocks.info.message_modulus)
    }

    pub fn carry_modulus(&self, index: usize) -> Option<CarryModulus> {
        let blocks = self.blocks_info.get(index)?;
        Some(blocks.info.carry_modulus)
    }

    /// Range of the blocks used by the item at `index`, or None if `index` is out of bounds
    ///
    /// Returns an error if the range overflows or goes past the expanded blocks
    fn block_range(&self, index: usize) -> crate::Result<Option<Range<usize>>> {
        let Some(current_info) = self.blocks_info.get(index) else {
            // Index out of bound.
            return Ok(None);
        };

        let start_block_index =
            CudaCompactCiphertextListInfo::total_block_count(&self.blocks_info[..index])?;
        let block_count = current_info
            .data_kind
            .num_blocks(current_info.info.message_modulus)?;
        let end_block_index = start_block_index
            .checked_add(block_count)
            .ok_or_else(|| crate::error!("Overflow while trying to compute block range in list"))?;

        let expanded_block_count = self.expanded_blocks.0.lwe_ciphertext_count.0;
        if end_block_index > expanded_block_count {
            return Err(crate::error!(
                "Invalid expanded list: its metadata describes more blocks than the \
                {expanded_block_count} it holds"
            ));
        }

        Ok(Some(start_block_index..end_block_index))
    }

    fn blocks_of(
        &self,
        index: usize,
        streams: &CudaStreams,
    ) -> crate::Result<Option<(CudaRadixCiphertext, DataKind)>> {
        let Some(block_range) = self.block_range(index)? else {
            return Ok(None);
        };
        if block_range.is_empty() {
            return Err(crate::error!(
                "Items stored without blocks are not supported on GPU"
            ));
        }

        let current_info = &self.blocks_info[index];
        let block_count = block_range.len();

        let blocks = CudaRadixCiphertext {
            d_blocks: self.expanded_blocks.get(streams, block_range),
            info: CudaRadixCiphertextInfo {
                blocks: vec![current_info.info; block_count],
            },
        };
        Ok(Some((blocks, current_info.data_kind)))
    }
    fn get_blocks_of_size_on_gpu(
        &self,
        index: usize,
        streams: &CudaStreams,
    ) -> crate::Result<Option<u64>> {
        let Some(block_range) = self.block_range(index)? else {
            return Ok(None);
        };
        if block_range.is_empty() {
            return Ok(Some(0));
        }

        Ok(Some(
            self.expanded_blocks
                .get_decompression_size_on_gpu(streams, block_range),
        ))
    }

    pub fn get<T>(&self, index: usize, streams: &CudaStreams) -> crate::Result<Option<T>>
    where
        T: CudaExpandable,
    {
        self.blocks_of(index, streams)?
            .map(|(blocks, kind)| T::from_expanded_blocks(blocks, kind))
            .transpose()
    }

    pub fn get_decompression_size_on_gpu(
        &self,
        index: usize,
        streams: &CudaStreams,
    ) -> crate::Result<Option<u64>> {
        self.get_blocks_of_size_on_gpu(index, streams)
    }

    /// Copies the expanded blocks to the CPU and returns a CPU expander that holds every block,
    /// each with the info of its item.
    ///
    /// The expansion checks that the items describe the blocks of the list, but `new` does not:
    /// an item whose blocks are not all in the list is returned as an error by the `get` of the
    /// CPU expander.
    pub fn to_compact_ciphertext_list_expander(
        &self,
        streams: &CudaStreams,
    ) -> CompactCiphertextListExpander {
        // `blocks_info` has one entry per item: repeat it for each block of the item. The
        // iterator is lazy and the `zip` below stops at the expanded block count, so the block
        // counts of the items cannot cause a large allocation. The CPU `get` never reads the
        // blocks that no item covers (e.g. the unused upper half of the last LWE of a packed list
        // with an odd block count) or that come after an item with an invalid block count, so
        // these blocks get the info of the last item.
        let padding_info = self.blocks_info.last().map(|item| item.info);
        let info_of_each_block = self
            .blocks_info
            .iter()
            .map_while(|item| {
                let block_count = item.data_kind.num_blocks(item.info.message_modulus).ok()?;
                Some(std::iter::repeat_n(item.info, block_count))
            })
            .flatten()
            .chain(padding_info.into_iter().flat_map(std::iter::repeat));

        let lwe_ciphertext_list = self.expanded_blocks.to_lwe_ciphertext_list(streams);
        let ciphertext_modulus = self.expanded_blocks.ciphertext_modulus();

        let expanded_blocks = lwe_ciphertext_list
            .iter()
            .zip(info_of_each_block)
            .map(|(ct, info)| {
                let lwe = LweCiphertext::from_container(ct.as_ref().to_vec(), ciphertext_modulus);
                Ciphertext::new(
                    lwe,
                    info.degree,
                    info.noise_level,
                    info.message_modulus,
                    info.carry_modulus,
                    info.atomic_pattern,
                )
            })
            .collect_vec();
        let info = self
            .blocks_info
            .iter()
            .map(|ct_info| ct_info.data_kind)
            .collect_vec();

        CompactCiphertextListExpander::new(expanded_blocks, info)
    }

    pub fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            expanded_blocks: self.expanded_blocks.duplicate(streams),
            blocks_info: self.blocks_info.iter().cloned().collect_vec(),
        }
    }
}

// FlattenedVecCudaCompactCiphertextList flattens a Vec<CompactCiphertextList> into a single
// contiguous device array for improved GPU memory access. To avoid complex calculations of
// lwe_dimension and lwe_ciphertext_count at runtime, these and other attributes are pre-computed
// and stored directly in the CudaVec structure.
pub struct CudaFlattenedVecCompactCiphertextList {
    d_flattened_vec: CudaVec<u64>,
    num_lwe_per_compact_list: Vec<u32>,
    pub(crate) data_info: Vec<DataKind>,
    is_boolean: Vec<bool>,
    pub(crate) lwe_dimension: LweDimension,
    pub(crate) lwe_ciphertext_count: LweCiphertextCount,
    pub(crate) degree: Degree,
    pub(crate) message_modulus: MessageModulus,
    pub(crate) carry_modulus: CarryModulus,
    pub(crate) expansion_kind: CompactCiphertextListExpansionKind,
    pub(crate) ciphertext_modulus: CiphertextModulus<u64>,
}

/// Checks that `data_info` only describes kinds the GPU is able to expand.
///
/// This is an allow list on purpose: a kind added to [`DataKind`] later is rejected until the GPU
/// explicitly supports it.
fn check_data_info_is_supported_on_gpu(data_info: &[DataKind]) -> crate::Result<()> {
    data_info
        .iter()
        .find(|kind| {
            !matches!(
                kind,
                DataKind::Unsigned(_) | DataKind::Signed(_) | DataKind::Boolean
            )
        })
        .map_or(Ok(()), |kind| {
            Err(crate::error!(
                "{kind:?} is not supported on GPUs, a compact ciphertext list holding it cannot \
                 be expanded with a CUDA server key"
            ))
        })
}

/// Checks that the container of `lwe_list` has the length given by its LWE size and ciphertext
/// count. Both can come from deserialized data, so the length is computed with checked arithmetic
/// and an overflow gives `false`.
pub(crate) fn has_expected_container_length(lwe_list: &LweCompactCiphertextListOwned<u64>) -> bool {
    let Some(lwe_dimension) = lwe_list.lwe_size().0.checked_sub(1).map(LweDimension) else {
        return false;
    };
    let lwe_ciphertext_count = lwe_list.lwe_ciphertext_count();
    let mask_count = lwe_compact_ciphertext_list_mask_count(lwe_dimension, lwe_ciphertext_count);
    mask_count
        .0
        .checked_mul(lwe_dimension.0)
        .and_then(|mask_length| mask_length.checked_add(lwe_ciphertext_count.0))
        == Some(lwe_list.as_ref().len())
}

/// Returns the computing keyswitch key of `sks`. The GPU expansion only supports server keys with
/// the standard atomic pattern and the keyswitch-then-PBS order.
fn standard_computing_ks_key(sks: &CudaServerKey) -> crate::Result<&CudaLweKeyswitchKey<u64>> {
    if sks.pbs_order != PBSOrder::KeyswitchBootstrap {
        return Err(crate::error!(
            "Expanding compact ciphertext lists on GPU requires a server key with PBS order {:?}, \
             got {:?}",
            PBSOrder::KeyswitchBootstrap,
            sks.pbs_order,
        ));
    }
    match &sks.key_switching_key {
        CudaDynamicKeyswitchingKey::Standard(computing_ks_key) => Ok(computing_ks_key),
        CudaDynamicKeyswitchingKey::KeySwitch32(_) => Err(crate::error!(
            "Only the standard atomic pattern is supported to expand compact ciphertext lists on \
             GPU"
        )),
    }
}

impl CudaFlattenedVecCompactCiphertextList {
    /// Moves compact lists sharing the `data_info` metadata to the GPU.
    ///
    /// The lists may be user provided data, so nothing here may panic or make the backend access
    /// memory out of bounds. As on the CPU, the expansion checks that the metadata matches the
    /// ciphertexts.
    pub(crate) fn from_vec_shortint_compact_ciphertext_list(
        vec_compact_list: &[crate::shortint::ciphertext::CompactCiphertextList],
        data_info: Vec<DataKind>,
        streams: &CudaStreams,
    ) -> crate::Result<Self> {
        check_data_info_is_supported_on_gpu(&data_info)?;

        // An empty list is conformant, but there is no lwe dimension to build device buffers from,
        // so callers must handle it beforehand (the HL API does)
        let first = vec_compact_list
            .first()
            .filter(|_| !data_info.is_empty())
            .ok_or_else(|| {
                crate::error!("Cannot move an empty compact ciphertext list to the GPU")
            })?;

        // The GPU expands all the lists with the parameters of the first one. The CPU expands each
        // list with its own parameters, so lists with different parameters are rejected.
        let list_parameters = |list: &crate::shortint::ciphertext::CompactCiphertextList| {
            (
                list.ct_list.lwe_size(),
                list.ct_list.ciphertext_modulus(),
                list.degree,
                list.message_modulus,
                list.carry_modulus,
                list.expansion_kind,
            )
        };
        let first_parameters = list_parameters(first);
        if vec_compact_list
            .iter()
            .any(|list| list_parameters(list) != first_parameters)
        {
            return Err(crate::error!(
                "The compact ciphertext lists do not all have the same parameters, they cannot \
                 be expanded together on the GPU"
            ));
        }
        let (lwe_size, ciphertext_modulus, degree, message_modulus, carry_modulus, expansion_kind) =
            first_parameters;
        let lwe_dimension = lwe_size.to_lwe_dimension();

        // The expansion computes degrees from it, which would underflow
        if message_modulus.0 == 0 {
            return Err(crate::error!("Invalid message modulus in list: 0"));
        }

        // The backend takes LWE counts as u32 and indexes the 2 blocks unpacked from each LWE with
        // u32 as well, so twice the total count must fit in it
        let num_lwe_per_compact_list = vec_compact_list
            .iter()
            .map(|x| u32::try_from(x.ct_list.lwe_ciphertext_count().0))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| {
                crate::error!("A compact ciphertext list holds more than u32::MAX ciphertexts")
            })?;
        let total_lwe_count = num_lwe_per_compact_list
            .iter()
            .try_fold(0u32, |acc, &count| acc.checked_add(count))
            .filter(|&count| count <= u32::MAX / 2)
            .ok_or_else(|| {
                crate::error!("The compact ciphertext list holds too many ciphertexts for the GPU")
            })? as usize;

        // Container lengths are deserialized data: check them before allocating anything sized
        // after the ciphertext counts, as these could otherwise be arbitrarily large
        let total_size = vec_compact_list
            .iter()
            .try_fold(0usize, |acc, compact_list| {
                let actual_length = compact_list.ct_list.as_ref().len();
                if !has_expected_container_length(&compact_list.ct_list) {
                    return Err(crate::error!(
                        "Invalid compact ciphertext list: its container of {actual_length} \
                         elements does not match its LWE size and ciphertext count"
                    ));
                }

                acc.checked_add(actual_length).ok_or_else(|| {
                    crate::error!(
                        "Overflow while computing the size of the compact ciphertext list"
                    )
                })
            })?;

        // Metadata without any ciphertext would lead to a zero sized device buffer
        if total_lwe_count == 0 {
            return Err(crate::error!(
                "Invalid compact ciphertext list: it holds no ciphertext but its metadata \
                 describes {} items",
                data_info.len()
            ));
        }

        // `is_boolean` tells, for each block unpacked by the backend, whether it holds a boolean
        // and has to be sanitized as such. The backend always unpacks 2 blocks per LWE and reads
        // the flag of each of them, so its length is set by the ciphertext count, not by the
        // metadata: pad with `false` (e.g. the unused upper half of the last LWE of a packed list
        // with an odd block count), and cap it so that metadata describing more blocks than the
        // list holds cannot trigger an arbitrarily large allocation.
        let unpacked_block_count = 2 * total_lwe_count;
        let mut is_boolean = Vec::with_capacity(unpacked_block_count);
        for data_kind in &data_info {
            let remaining = unpacked_block_count - is_boolean.len();
            let block_count = data_kind.num_blocks(message_modulus)?.min(remaining);
            is_boolean.extend(std::iter::repeat_n(
                *data_kind == DataKind::Boolean,
                block_count,
            ));
        }
        is_boolean.resize(unpacked_block_count, false);

        // d_vec is an array with the concatenated compact lists
        let d_flattened_d_vec = unsafe {
            let mut d_flattened_d_vec = CudaVec::new_async(total_size, streams, 0);
            let mut offset: usize = 0;
            for compact_list in vec_compact_list {
                // Lengths have been checked above, so this stays within `total_size`
                let container = compact_list.ct_list.as_ref();

                let dest_ptr = d_flattened_d_vec
                    .as_mut_c_ptr(0)
                    .add(offset * std::mem::size_of::<u64>());
                cuda_memcpy_async_to_gpu(
                    dest_ptr,
                    container.as_ptr().cast(),
                    std::mem::size_of_val(container) as u64,
                    streams.ptr[0],
                    streams.gpu_indexes[0].get(),
                );

                offset += container.len();
            }
            d_flattened_d_vec
        };
        streams.synchronize();

        Ok(Self {
            d_flattened_vec: d_flattened_d_vec,
            lwe_dimension,
            lwe_ciphertext_count: LweCiphertextCount(total_lwe_count),
            degree,
            message_modulus,
            carry_modulus,
            expansion_kind,
            ciphertext_modulus,
            num_lwe_per_compact_list,
            data_info,
            is_boolean,
        })
    }

    pub(crate) fn from_integer_compact_ciphertext_list(
        compact_list: &crate::integer::ciphertext::CompactCiphertextList,
        streams: &CudaStreams,
    ) -> crate::Result<Self> {
        Self::from_vec_shortint_compact_ciphertext_list(
            std::slice::from_ref(&compact_list.ct_list),
            compact_list.info.clone(),
            streams,
        )
    }

    pub fn to_vec_shortint_compact_ciphertext_list(
        &self,
        streams: &CudaStreams,
    ) -> crate::Result<Vec<crate::shortint::ciphertext::CompactCiphertextList>> {
        // First we get the h_vec with all data copied from GPU
        let mut h_vec = vec![0u64; self.d_flattened_vec.len()];
        unsafe {
            self.d_flattened_vec
                .copy_to_cpu_async(h_vec.as_mut_slice(), streams, 0);
        }

        // Now we'll split it into individual lists
        let mut result = Vec::new();
        let mut offset = 0usize;

        streams.synchronize();
        // For each size in num_lwe_per_compact_list, compute the length of that slice
        // and extract it from h_vec
        for num_lwe in self.num_lwe_per_compact_list.iter() {
            let num_lwe = *num_lwe as usize;
            let length =
                lwe_compact_ciphertext_list_size(self.lwe_dimension, LweCiphertextCount(num_lwe));

            // Extract the slice from h_vec starting at current_offset with computed length
            let slice = offset
                .checked_add(length)
                .and_then(|end| h_vec.get(offset..end))
                .ok_or_else(|| {
                    crate::error!(
                        "Invalid CudaFlattenedVecCompactCiphertextList: its metadata describes \
                        more than the {} elements it holds",
                        h_vec.len()
                    )
                })?;

            // Create a new Vec from this slice
            let list = slice.to_vec();

            let lwe = LweCompactCiphertextList::from_container(
                list,
                self.lwe_dimension.to_lwe_size(),
                LweCiphertextCount(num_lwe),
                self.ciphertext_modulus,
            );
            let ct = CompactCiphertextList {
                ct_list: lwe,
                degree: self.degree,
                message_modulus: self.message_modulus,
                carry_modulus: self.carry_modulus,
                expansion_kind: self.expansion_kind,
            };
            result.push(ct);

            // Update offset for next iteration
            offset += length;
        }

        Ok(result)
    }

    /// Returns the first compact list in the vector as an integer compact ciphertext list
    pub fn to_integer_compact_ciphertext_list(
        &self,
        streams: &CudaStreams,
    ) -> crate::Result<crate::integer::ciphertext::CompactCiphertextList> {
        let ct_list = self
            .to_vec_shortint_compact_ciphertext_list(streams)?
            .into_iter()
            .next()
            .ok_or_else(|| crate::error!("CudaFlattenedVecCompactCiphertextList holds no list"))?;
        Ok(crate::integer::ciphertext::CompactCiphertextList {
            ct_list,
            info: self.data_info.clone(),
        })
    }

    /// Expands the list with the casting key `key` and its destination server key.
    ///
    /// # Errors
    ///
    /// - `zk_type` is `Casting` and the list expansion kind is not `RequiresCasting`
    /// - the destination server key PBS order is not KS-PBS, or its atomic pattern is not the
    ///   standard one
    /// - the errors of the shared expansion: unsupported data kinds, unpacked list, LWE dimension
    ///   or moduli that do not match the server key, carry modulus different from the message
    ///   modulus, block count of the metadata that does not match the LWE count of the list (2
    ///   blocks per LWE for a packed list)
    pub fn expand(
        &self,
        key: &CudaKeySwitchingKey,
        zk_type: crate::integer::gpu::ZKType,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        if matches!(zk_type, crate::integer::gpu::ZKType::Casting)
            && !matches!(
                self.expansion_kind,
                CompactCiphertextListExpansionKind::RequiresCasting
            )
        {
            return Err(crate::error!(
                "Cannot cast a CompactCiphertextList that does not require casting"
            ));
        }

        let casting_key = key.key_switching_key_material;
        let computing_ks_key = standard_computing_ks_key(key.dest_server_key)?;
        self.expand_with_casting_ksk(
            &casting_key.lwe_keyswitch_key,
            casting_key.destination_key.into(),
            computing_ks_key,
            key.dest_server_key,
            zk_type,
            streams,
        )
    }

    /// Expands the list with the casting key or the computing key in `key`. See
    /// `expand_without_casting` for the errors of the computing-key path.
    pub(crate) fn expand_with_key(
        &self,
        key: &CudaCompactCiphertextListExpansionKey<'_>,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        match key {
            CudaCompactCiphertextListExpansionKey::CastAndUnpack(ksk) => {
                self.expand(ksk, crate::integer::gpu::ZKType::Casting, streams)
            }
            CudaCompactCiphertextListExpansionKey::UnpackAndSanitize(sks) => {
                self.expand_without_casting(sks, streams)
            }
        }
    }

    /// Expands a list encrypted under the big key of a KS-PBS server key: the computing keyswitch
    /// key is given to the backend as a big to small casting key, so the expansion is the
    /// keyswitch and PBS of the CPU `UnpackAndSanitizeIfNecessary` mode.
    ///
    /// # Errors
    ///
    /// - the list expansion kind is not `NoCasting` for the standard KS-PBS atomic pattern
    /// - the server key PBS order is not KS-PBS, or its atomic pattern is not the standard one
    /// - the errors of the shared expansion: unsupported data kinds, unpacked list, LWE dimension
    ///   or moduli that do not match the server key, carry modulus different from the message
    ///   modulus, block count of the metadata that does not match the LWE count of the list (2
    ///   blocks per LWE for a packed list)
    pub(crate) fn expand_without_casting(
        &self,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        let expected_kind = CompactCiphertextListExpansionKind::NoCasting(
            AtomicPatternKind::Standard(PBSOrder::KeyswitchBootstrap),
        );
        if self.expansion_kind != expected_kind {
            return Err(crate::error!(
                "Cannot expand a compact ciphertext list without a casting key on GPU: expected \
                 expansion kind {expected_kind:?}, got {:?}",
                self.expansion_kind,
            ));
        }
        let computing_ks_key = standard_computing_ks_key(sks)?;

        self.expand_with_casting_ksk(
            computing_ks_key,
            KsType::BigToSmall,
            computing_ks_key,
            sks,
            crate::integer::gpu::ZKType::Casting,
            streams,
        )
    }

    fn expand_with_casting_ksk(
        &self,
        casting_ksk: &CudaLweKeyswitchKey<u64>,
        casting_key_type: KsType,
        computing_ks_key: &CudaLweKeyswitchKey<u64>,
        sks: &CudaServerKey,
        zk_type: crate::integer::gpu::ZKType,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        // Already checked on construction, but `data_info` is mutable within the crate
        check_data_info_is_supported_on_gpu(&self.data_info)?;

        // As on the CPU, the metadata must describe the blocks of all the LWEs of the list, which
        // hold 2 blocks each when the list is packed
        let block_count = DataKind::total_block_count(&self.data_info, self.message_modulus)?;
        let expected_lwe_count = if self.is_packed() {
            block_count.div_ceil(2)
        } else {
            block_count
        };
        if expected_lwe_count != self.lwe_ciphertext_count.0 {
            return Err(crate::error!(
                "Invalid compact ciphertext list: its metadata describes {expected_lwe_count} \
                 ciphertexts, got {}",
                self.lwe_ciphertext_count.0
            ));
        }

        // Casting unpacks the message and carry of each LWE into 2 blocks and sanitizes them using
        // `is_boolean`, whose flags are laid out per block: this only lines up for packed lists
        if matches!(zk_type, crate::integer::gpu::ZKType::Casting) && !self.is_packed() {
            return Err(crate::error!(
                "Only packed lists are supported on GPUs (built with build_packed)"
            ));
        }

        // The backend reads the list with the input dimension of the casting key
        let ksk_input_lwe_dimension = casting_ksk.input_key_lwe_size().to_lwe_dimension();
        if self.lwe_dimension != ksk_input_lwe_dimension {
            return Err(crate::error!(
                "Compact ciphertext list LWE dimension {:?} does not match the key switching key \
                 input LWE dimension {ksk_input_lwe_dimension:?}",
                self.lwe_dimension,
            ));
        }

        // Except for `NoCasting`, the backend ends with a PBS that writes blocks of the server key
        // big LWE dimension, but both the backend and the output buffer below are sized with the
        // list LWE dimension: they must be the same
        if !matches!(zk_type, crate::integer::gpu::ZKType::NoCasting) {
            let pbs_output_lwe_dimension = sks.bootstrapping_key.output_lwe_dimension();
            if self.lwe_dimension != pbs_output_lwe_dimension {
                return Err(crate::error!(
                    "Compact ciphertext list LWE dimension {:?} does not match the server key \
                     output LWE dimension {pbs_output_lwe_dimension:?}, this is not supported on \
                     GPU",
                    self.lwe_dimension,
                ));
            }
        }

        // The backend only supports these moduli
        if matches!(zk_type, crate::integer::gpu::ZKType::Casting)
            && sks.carry_modulus.0 != sks.message_modulus.0
        {
            return Err(crate::error!(
                "Expanding compact ciphertext lists on GPU requires the carry modulus to equal \
                 the message modulus"
            ));
        }

        // The degrees of the expanded blocks come from the list moduli and the lookup tables from
        // the server key moduli: they must be the same
        if self.message_modulus != sks.message_modulus || self.carry_modulus != sks.carry_modulus {
            return Err(crate::error!(
                "Compact ciphertext list moduli (message {:?}, carry {:?}) do not match the server \
                 key moduli (message {:?}, carry {:?})",
                self.message_modulus,
                self.carry_modulus,
                sks.message_modulus,
                sks.carry_modulus,
            ));
        }

        // The backend reads the list with the ciphertext modulus of the server key
        if self.ciphertext_modulus != sks.ciphertext_modulus {
            return Err(crate::error!(
                "Compact ciphertext list ciphertext modulus {:?} does not match the server key \
                 ciphertext modulus {:?}",
                self.ciphertext_modulus,
                sks.ciphertext_modulus,
            ));
        }

        let lwe_dimension = self.lwe_dimension;
        let ciphertext_modulus = self.ciphertext_modulus;

        let input_lwe_ciphertext_count = self.lwe_ciphertext_count;
        let output_lwe_ciphertext_count = LweCiphertextCount(2 * input_lwe_ciphertext_count.0);

        let d_expanded_blocks = unsafe {
            let mut d_output = CudaLweCiphertextList::new(
                lwe_dimension,
                output_lwe_ciphertext_count,
                ciphertext_modulus,
                streams,
            );

            let d_input = &self.d_flattened_vec;

            let computing_ksk_params = computing_ks_key.params_ffi();
            let casting_ksk_params = casting_ksk.params_ffi();

            assert_eq!(
                sks.bootstrapping_key.input_lwe_dimension().0 as u32,
                computing_ksk_params.output_lwe_dimension,
                "BSK input LWE dimension must equal computing KSK output LWE dimension",
            );
            cuda_backend_expand(
                streams,
                &mut d_output,
                d_input,
                &computing_ks_key.d_vec,
                &casting_ksk.d_vec,
                &sks.bootstrapping_key,
                sks.message_modulus,
                sks.carry_modulus,
                computing_ksk_params,
                casting_ksk_params,
                casting_key_type,
                self.num_lwe_per_compact_list.as_slice(),
                self.is_boolean.as_slice(),
                self.is_boolean.len() as u32,
                zk_type,
            );
            d_output
        };

        let message_modulus = self.message_modulus;
        let carry_modulus = self.carry_modulus;
        let blocks_info = self
            .data_info
            .iter()
            .map(|data_kind| CudaCompactCiphertextListInfo {
                info: CudaBlockInfo {
                    degree: match data_kind {
                        DataKind::Boolean => Degree(1),
                        _ => Degree(message_modulus.0 - 1),
                    },
                    message_modulus,
                    carry_modulus,
                    atomic_pattern: AtomicPatternKind::Standard(sks.pbs_order),
                    noise_level: NoiseLevel::NOMINAL,
                },
                data_kind: *data_kind,
            })
            .collect_vec();

        Ok(CudaCompactCiphertextListExpander {
            expanded_blocks: d_expanded_blocks,
            blocks_info,
        })
    }

    pub fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            d_flattened_vec: self.d_flattened_vec.duplicate(streams),
            lwe_dimension: self.lwe_dimension,
            lwe_ciphertext_count: self.lwe_ciphertext_count,
            degree: self.degree,
            message_modulus: self.message_modulus,
            carry_modulus: self.carry_modulus,
            expansion_kind: self.expansion_kind,
            ciphertext_modulus: self.ciphertext_modulus,
            num_lwe_per_compact_list: self.num_lwe_per_compact_list.clone(),
            data_info: self.data_info.clone(),
            is_boolean: self.is_boolean.clone(),
        }
    }
    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        self.d_flattened_vec.gpu_indexes.as_slice()
    }

    pub fn get_kind_of(&self, index: usize) -> Option<DataKind> {
        self.data_info.get(index).copied()
    }

    pub fn is_packed(&self) -> bool {
        self.degree.get() > self.message_modulus.corresponding_max_degree().get()
    }
}
