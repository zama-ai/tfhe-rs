use crate::core_crypto::gpu::vec::{CudaVec, GpuIndex};
use crate::core_crypto::gpu::CudaStreams;
use crate::integer::ciphertext::{CompressedCiphertextList, DataKind};
use crate::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
use crate::integer::gpu::ciphertext::{
    CudaIntegerRadixCiphertext, CudaRadixCiphertext, CudaSignedRadixCiphertext,
    CudaUnsignedRadixCiphertext,
};
use crate::integer::gpu::list_compression::server_keys::{
    CudaCompressionKey, CudaDecompressionKey, CudaPackedGlweCiphertextList,
    CudaPackedGlweCiphertextListMeta,
};
use crate::shortint::ciphertext::{
    CompressedCiphertextList as ShortintCompressedCiphertextList, CompressedCiphertextListMeta,
};
use crate::shortint::parameters::AtomicPatternKind;
use crate::shortint::{MessageModulus, PBSOrder};
use itertools::Itertools;
use std::num::NonZeroUsize;
use std::ops::Range;

pub trait CudaExpandable: Sized {
    /// Rejects an item of `kind` that cannot be expanded into `Self`, before paying for its
    /// decompression
    fn check_kind(kind: DataKind, message_modulus: MessageModulus) -> crate::Result<()>;

    fn from_expanded_blocks(blocks: CudaRadixCiphertext, kind: DataKind) -> crate::Result<Self>;
}

/// Checks that an item of `kind` holds a radix with the signedness of `T`
fn check_radix_kind<T: CudaIntegerRadixCiphertext>(kind: DataKind) -> crate::Result<()> {
    match (kind, T::IS_SIGNED) {
        (DataKind::Unsigned(_), false) | (DataKind::Signed(_), true) => Ok(()),
        (_, signed) => {
            let signedness = if signed { "signed" } else { "unsigned" };
            Err(crate::error!(
                "Tried to expand a {signedness} radix while a {kind:?} is stored"
            ))
        }
    }
}

impl<T> CudaExpandable for T
where
    T: CudaIntegerRadixCiphertext,
{
    fn check_kind(kind: DataKind, _message_modulus: MessageModulus) -> crate::Result<()> {
        check_radix_kind::<T>(kind)
    }

    fn from_expanded_blocks(blocks: CudaRadixCiphertext, kind: DataKind) -> crate::Result<Self> {
        check_radix_kind::<T>(kind)?;
        Ok(T::from(blocks))
    }
}

impl CudaExpandable for CudaBooleanBlock {
    fn check_kind(kind: DataKind, _message_modulus: MessageModulus) -> crate::Result<()> {
        if kind == DataKind::Boolean {
            return Ok(());
        }
        Err(crate::error!(
            "Tried to expand a boolean block while a {kind:?} is stored"
        ))
    }

    fn from_expanded_blocks(blocks: CudaRadixCiphertext, kind: DataKind) -> crate::Result<Self> {
        match kind {
            DataKind::Unsigned(_) => Err(crate::Error::new(
                "Tried to expand a boolean block while an unsigned radix was stored".to_string(),
            )),
            DataKind::Signed(_) => Err(crate::Error::new(
                "Tried to expand a boolean block while a signed radix was stored".to_string(),
            )),
            DataKind::Boolean => Ok(Self::from_cuda_radix_ciphertext(blocks)),
            DataKind::String { .. } => Err(crate::Error::new(
                "Tried to expand a boolean block while a string  radix was stored".to_string(),
            )),
        }
    }
}
pub struct CudaCompressedCiphertextList {
    pub(crate) packed_list: CudaPackedGlweCiphertextList<u64>,
    pub(crate) info: Vec<DataKind>,
}

impl CudaCompressedCiphertextList {
    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        &self.packed_list.data.gpu_indexes
    }
    pub fn len(&self) -> usize {
        self.info.len()
    }

    pub fn is_empty(&self) -> bool {
        self.info.len() == 0
    }

    pub fn get_kind_of(&self, index: usize) -> Option<DataKind> {
        self.info.get(index).copied()
    }

    /// Kind and range of the ciphertexts of the item at `index`, or None if `index` is out of
    /// bounds
    fn block_range(&self, index: usize) -> crate::Result<Option<(DataKind, Range<usize>)>> {
        let Some((kind, range)) =
            DataKind::locate(&self.info, index, self.packed_list.message_modulus())?
        else {
            return Ok(None);
        };

        if range.end > self.packed_list.bodies_count() {
            return Err(crate::error!(
                "Invalid list: its metadata describes more than the {} ciphertexts it holds",
                self.packed_list.bodies_count()
            ));
        }

        Ok(Some((kind, range)))
    }

    fn blocks_of<T: CudaExpandable>(
        &self,
        index: usize,
        decomp_key: &CudaDecompressionKey,
        streams: &CudaStreams,
    ) -> crate::Result<Option<(CudaRadixCiphertext, DataKind)>> {
        let Some((current_info, block_range)) = self.block_range(index)? else {
            return Ok(None);
        };

        let message_modulus = self
            .packed_list
            .message_modulus()
            .ok_or_else(|| crate::error!("Missing metadata for list"))?;
        T::check_kind(current_info, message_modulus)?;

        if block_range.is_empty() {
            return Err(crate::error!(
                "Items stored without blocks are not supported on GPU"
            ));
        }

        let blocks = decomp_key.unpack(
            &self.packed_list,
            current_info,
            block_range.start,
            block_range.end - 1,
            streams,
        )?;

        Ok(Some((blocks, current_info)))
    }

    fn get_blocks_of_size_on_gpu(
        &self,
        index: usize,
        decomp_key: &CudaDecompressionKey,
        streams: &CudaStreams,
    ) -> crate::Result<Option<u64>> {
        let Some((_, block_range)) = self.block_range(index)? else {
            return Ok(None);
        };
        Ok(Some(decomp_key.get_gpu_list_unpack_size_on_gpu(
            &self.packed_list,
            block_range,
            streams,
        )))
    }

    pub fn get<T>(
        &self,
        index: usize,
        decomp_key: &CudaDecompressionKey,
        streams: &CudaStreams,
    ) -> crate::Result<Option<T>>
    where
        T: CudaExpandable,
    {
        self.blocks_of::<T>(index, decomp_key, streams)?
            .map(|(blocks, kind)| T::from_expanded_blocks(blocks, kind))
            .transpose()
    }

    pub fn get_decompression_size_on_gpu(
        &self,
        index: usize,
        decomp_key: &CudaDecompressionKey,
        streams: &CudaStreams,
    ) -> crate::Result<Option<u64>> {
        self.get_blocks_of_size_on_gpu(index, decomp_key, streams)
    }

    /// ```rust
    ///  use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
    /// use tfhe::integer::gpu::ciphertext::compressed_ciphertext_list::CudaCompressedCiphertextListBuilder;
    /// use tfhe::integer::gpu::ciphertext::{CudaSignedRadixCiphertext, CudaUnsignedRadixCiphertext};
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::{
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
    /// };
    ///
    /// let block_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// let compression_params = COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// let num_blocks = 32;
    /// let streams = CudaStreams::new_multi_gpu();
    ///
    /// let (radix_cks, _) = gen_keys_radix_gpu(block_params,
    ///     num_blocks,
    ///     &streams,
    /// );
    /// let cks = radix_cks.as_ref();
    ///
    /// let private_compression_key =
    /// cks.new_compression_private_key(compression_params);
    ///
    /// let (cuda_compression_key, cuda_decompression_key) =
    /// radix_cks.new_cuda_compression_decompression_keys(&private_compression_key, &streams);
    ///
    /// let private_compression_key =
    ///     cks.new_compression_private_key(compression_params);
    ///
    /// let (compressed_compression_key, compressed_decompression_key) =
    ///     radix_cks.new_compressed_compression_decompression_keys(&private_compression_key);
    ///
    /// let cuda_compression_key = compressed_compression_key.decompress_to_cuda(&streams);
    ///
    /// let compression_key = compressed_compression_key.decompress();
    /// let decompression_key = compressed_decompression_key.decompress();
    ///
    /// let ct1 = radix_cks.encrypt(3_u32);
    /// let ct2 = radix_cks.encrypt_signed(-2);
    /// let ct3 = radix_cks.encrypt_bool(true);
    ///
    /// // Copy to GPU
    /// let d_ct1 = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct1, &streams);
    /// let d_ct2 = CudaSignedRadixCiphertext::from_signed_radix_ciphertext(&ct2, &streams);
    /// let d_ct3 = CudaBooleanBlock::from_boolean_block(&ct3, &streams);
    ///
    /// let cuda_compressed = CudaCompressedCiphertextListBuilder::new()
    ///     .push(d_ct1, &streams)
    ///     .push(d_ct2, &streams)
    ///     .push(d_ct3, &streams)
    ///     .build(&cuda_compression_key, &streams);
    ///
    /// let converted_compressed = cuda_compressed
    ///     .to_compressed_ciphertext_list(&streams)
    ///     .unwrap();
    /// ```
    pub fn to_compressed_ciphertext_list(
        &self,
        streams: &CudaStreams,
    ) -> crate::Result<CompressedCiphertextList> {
        let Some(gpu_meta) = self.packed_list.meta.as_ref() else {
            // If there is no metadata, the list stores no ciphertext
            let packed_list = ShortintCompressedCiphertextList {
                modulus_switched_glwe_ciphertext_list: Vec::new(),
                meta: None,
            };

            return Ok(CompressedCiphertextList {
                packed_list,
                // Propagate the info vec as it is, so conformance can properly check it
                info: self.info.clone(),
            });
        };

        let ciphertext_modulus = gpu_meta.ciphertext_modulus;
        let message_modulus = gpu_meta.message_modulus;
        let carry_modulus = gpu_meta.carry_modulus;
        let lwe_per_glwe = gpu_meta.lwe_per_glwe;

        let modulus_switched_glwe_ciphertext_list =
            self.packed_list.to_compressed_glwe_list(streams)?;

        let atomic_pattern = AtomicPatternKind::Standard(PBSOrder::KeyswitchBootstrap);
        let meta = Some(CompressedCiphertextListMeta {
            ciphertext_modulus,
            message_modulus,
            carry_modulus,
            atomic_pattern,
            lwe_per_glwe,
        });
        let packed_list = ShortintCompressedCiphertextList {
            modulus_switched_glwe_ciphertext_list,
            meta,
        };

        Ok(CompressedCiphertextList {
            packed_list,
            info: self.info.clone(),
        })
    }

    pub fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            packed_list: self.packed_list.duplicate(streams),
            info: self.info.clone(),
        }
    }
}

impl CudaPackedGlweCiphertextList<u64> {
    /// Copies a list compressed on CPU to the GPU. The GLWEs keep the CPU sizes, the last one is
    /// not padded.
    pub(crate) fn from_compressed_ciphertext_list(
        list: &ShortintCompressedCiphertextList,
        streams: &CudaStreams,
    ) -> Self {
        let flat_cpu_data = list
            .modulus_switched_glwe_ciphertext_list
            .iter()
            .flat_map(|ct| ct.packed_integers().packed_coeffs().to_vec())
            .collect_vec();

        let flat_gpu_data = unsafe {
            let v = CudaVec::from_cpu_async(flat_cpu_data.as_slice(), streams, 0);
            streams.synchronize();
            v
        };

        Self {
            data: flat_gpu_data,
            meta: Self::meta_of(list),
        }
    }

    /// Same as [Self::from_compressed_ciphertext_list], but returns an error when a GLWE of the
    /// list does not have the sizes its metadata describe
    pub(crate) fn try_from_compressed_ciphertext_list(
        list: &ShortintCompressedCiphertextList,
        streams: &CudaStreams,
    ) -> crate::Result<Self> {
        if let Some(meta) = Self::meta_of(list) {
            // The backend locates each GLWE from the metadata alone: every GLWE has the sizes of
            // the first one and holds lwe_per_glwe bodies, the last one may hold fewer
            let glwe_list = &list.modulus_switched_glwe_ciphertext_list;
            let lwe_per_glwe = meta.lwe_per_glwe.get();
            let last_glwe_index = glwe_list.len() - 1;
            let has_uniform_layout = (1..=u64::BITS as usize).contains(&meta.storage_log_modulus.0)
                && glwe_list.iter().enumerate().all(|(glwe_index, ct)| {
                    let bodies_count = ct.bodies_count().0;
                    let is_full = bodies_count == lwe_per_glwe;
                    let is_partial_last =
                        glwe_index == last_glwe_index && (1..lwe_per_glwe).contains(&bodies_count);

                    ct.glwe_dimension() == meta.glwe_dimension
                        && ct.polynomial_size() == meta.polynomial_size
                        && ct.packed_integers().log_modulus() == meta.storage_log_modulus
                        && (is_full || is_partial_last)
                        && meta.packed_glwe_len(bodies_count)
                            == Some(ct.packed_integers().packed_coeffs().len())
                });
            if !has_uniform_layout {
                return Err(crate::error!(
                    "Invalid CompressedCiphertextList: its GLWEs do not share the same layout, it \
                    cannot be copied to the GPU"
                ));
            }
        }

        Ok(Self::from_compressed_ciphertext_list(list, streams))
    }

    /// Metadata of the GPU list, None for a list without metadata or without GLWE, which stores
    /// no ciphertext
    fn meta_of(
        list: &ShortintCompressedCiphertextList,
    ) -> Option<CudaPackedGlweCiphertextListMeta<u64>> {
        let cpu_meta = list.meta.as_ref()?;
        let first_ct = list.modulus_switched_glwe_ciphertext_list.first()?;

        Some(CudaPackedGlweCiphertextListMeta {
            glwe_dimension: first_ct.glwe_dimension(),
            polynomial_size: first_ct.polynomial_size(),
            message_modulus: cpu_meta.message_modulus,
            carry_modulus: cpu_meta.carry_modulus,
            ciphertext_modulus: cpu_meta.ciphertext_modulus,
            storage_log_modulus: first_ct.packed_integers().log_modulus(),
            lwe_per_glwe: cpu_meta.lwe_per_glwe,
            total_lwe_bodies_count: list.len(),
            initial_len: list.len(),
        })
    }
}

impl CompressedCiphertextList {
    ///```rust
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::ciphertext::CompressedCiphertextListBuilder;
    /// use tfhe::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
    /// use tfhe::integer::gpu::ciphertext::{CudaSignedRadixCiphertext, CudaUnsignedRadixCiphertext};
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::{
    ///     COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    /// };
    ///
    /// let block_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// let compression_params = COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    /// let num_blocks = 32;
    /// let streams = CudaStreams::new_multi_gpu();
    ///
    /// let (radix_cks, _) = gen_keys_radix_gpu(block_params, num_blocks, &streams);
    /// let cks = radix_cks.as_ref();
    ///
    /// let private_compression_key = cks.new_compression_private_key(compression_params);
    ///
    /// let (compressed_compression_key, compressed_decompression_key) =
    ///     radix_cks.new_compressed_compression_decompression_keys(&private_compression_key);
    ///
    /// let cuda_decompression_key = compressed_decompression_key.decompress_to_cuda(
    ///     radix_cks.parameters().glwe_dimension(),
    ///     radix_cks.parameters().polynomial_size(),
    ///     radix_cks.parameters().message_modulus(),
    ///     radix_cks.parameters().carry_modulus(),
    ///     radix_cks.parameters().ciphertext_modulus(),
    ///     &streams,
    /// );
    ///
    /// let compression_key = compressed_compression_key.decompress();
    ///
    /// let ct1 = radix_cks.encrypt(3_u32);
    /// let ct2 = radix_cks.encrypt_signed(-2);
    /// let ct3 = radix_cks.encrypt_bool(true);
    ///
    /// let compressed = CompressedCiphertextListBuilder::new()
    ///     .push(ct1)
    ///     .push(ct2)
    ///     .push(ct3)
    ///     .build(&compression_key);
    ///
    /// let cuda_compressed = compressed.to_cuda_compressed_ciphertext_list(&streams);
    /// let recovered_cuda_compressed = cuda_compressed
    ///     .to_compressed_ciphertext_list(&streams)
    ///     .unwrap();
    ///
    /// assert_eq!(recovered_cuda_compressed, compressed);
    ///
    /// let d_decompressed1: CudaUnsignedRadixCiphertext = cuda_compressed
    ///     .get(0, &cuda_decompression_key, &streams)
    ///     .unwrap()
    ///     .unwrap();
    /// let decompressed1 = d_decompressed1.to_radix_ciphertext(&streams);
    /// let decrypted: u32 = radix_cks.decrypt(&decompressed1);
    /// assert_eq!(decrypted, 3_u32);
    ///
    /// let d_decompressed2: CudaSignedRadixCiphertext = cuda_compressed
    ///     .get(1, &cuda_decompression_key, &streams)
    ///     .unwrap()
    ///     .unwrap();
    /// let decompressed2 = d_decompressed2.to_signed_radix_ciphertext(&streams);
    /// let decrypted: i32 = radix_cks.decrypt_signed(&decompressed2);
    /// assert_eq!(decrypted, -2);
    ///
    /// let d_decompressed3: CudaBooleanBlock = cuda_compressed
    ///     .get(2, &cuda_decompression_key, &streams)
    ///     .unwrap()
    ///     .unwrap();
    /// let decompressed3 = d_decompressed3.to_boolean_block(&streams);
    /// let decrypted = radix_cks.decrypt_bool(&decompressed3);
    /// assert!(decrypted);
    /// ```
    pub fn to_cuda_compressed_ciphertext_list(
        &self,
        streams: &CudaStreams,
    ) -> CudaCompressedCiphertextList {
        CudaCompressedCiphertextList {
            packed_list: CudaPackedGlweCiphertextList::from_compressed_ciphertext_list(
                &self.packed_list,
                streams,
            ),
            info: self.info.clone(),
        }
    }
}

pub trait CudaCompressible {
    fn compress_into(
        self,
        messages: &mut Vec<CudaRadixCiphertext>,
        streams: &CudaStreams,
    ) -> Option<DataKind>;
}

impl CudaCompressible for CudaSignedRadixCiphertext {
    fn compress_into(
        self,
        messages: &mut Vec<CudaRadixCiphertext>,
        streams: &CudaStreams,
    ) -> Option<DataKind> {
        let x = self.ciphertext.duplicate(streams);
        let num_blocks = x.d_blocks.lwe_ciphertext_count().0;

        let num_blocks = NonZeroUsize::new(num_blocks);
        if num_blocks.is_some() {
            messages.push(x)
        }
        num_blocks.map(DataKind::Signed)
    }
}

impl CudaCompressible for CudaBooleanBlock {
    fn compress_into(
        self,
        messages: &mut Vec<CudaRadixCiphertext>,
        streams: &CudaStreams,
    ) -> Option<DataKind> {
        let x = self.0.ciphertext.duplicate(streams);

        messages.push(x);
        Some(DataKind::Boolean)
    }
}
impl CudaCompressible for CudaUnsignedRadixCiphertext {
    fn compress_into(
        self,
        messages: &mut Vec<CudaRadixCiphertext>,
        streams: &CudaStreams,
    ) -> Option<DataKind> {
        let x = self.ciphertext.duplicate(streams);
        let num_blocks = x.d_blocks.lwe_ciphertext_count().0;

        let num_blocks = NonZeroUsize::new(num_blocks);
        if num_blocks.is_some() {
            messages.push(x)
        }
        num_blocks.map(DataKind::Unsigned)
    }
}

pub struct CudaCompressedCiphertextListBuilder {
    pub(crate) ciphertexts: Vec<CudaRadixCiphertext>,
    pub(crate) info: Vec<DataKind>,
}

impl CudaCompressedCiphertextListBuilder {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        Self {
            ciphertexts: vec![],
            info: vec![],
        }
    }

    pub fn push<T: CudaCompressible>(&mut self, data: T, streams: &CudaStreams) -> &mut Self {
        if let Some(kind) = data.compress_into(&mut self.ciphertexts, streams) {
            self.info.push(kind);
        }
        self
    }

    pub fn extend<T>(&mut self, values: impl Iterator<Item = T>, streams: &CudaStreams) -> &mut Self
    where
        T: CudaCompressible,
    {
        for value in values {
            self.push(value, streams);
        }
        self
    }

    pub fn build(
        &self,
        comp_key: &CudaCompressionKey,
        streams: &CudaStreams,
    ) -> CudaCompressedCiphertextList {
        let packed_list = comp_key.compress_ciphertexts_into_list(&self.ciphertexts, streams);
        CudaCompressedCiphertextList {
            packed_list,
            info: self.info.clone(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::conformance::ParameterSetConformant;
    use crate::core_crypto::commons::parameters::NonZeroLweCiphertextCount;
    use crate::integer::ciphertext::CompressedCiphertextListBuilder;
    use crate::integer::gpu::{gen_keys_radix_gpu, CudaServerKey};
    use crate::integer::{ClientKey, RadixCiphertext, RadixClientKey};
    use crate::shortint::parameters::*;
    use crate::shortint::AtomicPatternParameters;
    use rand::Rng;

    const NB_TESTS: usize = 10;
    const NB_OPERATOR_TESTS: usize = 10;

    #[test]
    fn test_cpu_to_gpu_compressed_ciphertext_list() {
        const NUM_BLOCKS: usize = 32;
        let streams = CudaStreams::new_multi_gpu();

        let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let comp_params = COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let cks = ClientKey::new(params);

        let private_compression_key = cks.new_compression_private_key(comp_params);
        let (compressed_compression_key, compressed_decompression_key) =
            cks.new_compressed_compression_decompression_keys(&private_compression_key);
        let cuda_compression_key = compressed_compression_key.decompress_to_cuda(&streams);
        let cuda_decompression_key = compressed_decompression_key.decompress_to_cuda(
            cks.parameters().glwe_dimension(),
            cks.parameters().polynomial_size(),
            cks.parameters().message_modulus(),
            cks.parameters().carry_modulus(),
            cks.parameters().ciphertext_modulus(),
            &streams,
        );
        let cpu_compression_key = compressed_compression_key.decompress();
        let cpu_decompression_key = compressed_decompression_key.decompress();

        let radix_cks = RadixClientKey::from((cks, NUM_BLOCKS));

        // How many uints of NUM_BLOCKS we have to push in the list to ensure it
        // internally has more than one packed GLWE
        let max_nb_messages: usize = 1 + 2 * comp_params.lwe_per_glwe().0 / NUM_BLOCKS;

        let mut rng = rand::thread_rng();
        let message_modulus: u128 = radix_cks.parameters().message_modulus().0 as u128;
        let modulus = message_modulus.pow(NUM_BLOCKS as u32);
        let messages = (0..max_nb_messages)
            .map(|_| rng.gen::<u128>() % modulus)
            .collect::<Vec<_>>();

        let cpu_cts = messages
            .iter()
            .map(|message| radix_cks.encrypt(*message))
            .collect_vec();

        let cuda_cts = cpu_cts
            .iter()
            .map(|ct| CudaUnsignedRadixCiphertext::from_radix_ciphertext(ct, &streams))
            .collect_vec();

        let cpu_compressed_list = {
            let mut builder = CompressedCiphertextListBuilder::new();
            for d_ct in cpu_cts {
                builder.push(d_ct);
            }
            builder.build(&cpu_compression_key)
        };

        let cuda_compressed_list = {
            let mut builder = CudaCompressedCiphertextListBuilder::new();
            for d_ct in cuda_cts {
                builder.push(d_ct, &streams);
            }
            builder.build(&cuda_compression_key, &streams)
        };

        // Test Decompression on Gpu
        {
            // Roundtrip Gpu->Cpu->Gpu
            let cuda_compressed_list = cuda_compressed_list
                .to_compressed_ciphertext_list(&streams)
                .unwrap()
                .to_cuda_compressed_ciphertext_list(&streams);

            let cuda_compressed_list_2 =
                cpu_compressed_list.to_cuda_compressed_ciphertext_list(&streams);

            for (i, message) in messages.iter().enumerate() {
                let d_decompressed: CudaUnsignedRadixCiphertext = cuda_compressed_list
                    .get(i, &cuda_decompression_key, &streams)
                    .unwrap()
                    .unwrap();
                let decompressed = d_decompressed.to_radix_ciphertext(&streams);
                let decrypted: u128 = radix_cks.decrypt(&decompressed);
                assert_eq!(
                    decrypted, *message,
                    "Invalid decompression for cuda list that roundtripped Cuda->Cpu->Cuda"
                );

                let d_decompressed: CudaUnsignedRadixCiphertext = cuda_compressed_list_2
                    .get(i, &cuda_decompression_key, &streams)
                    .unwrap()
                    .unwrap();
                let decompressed = d_decompressed.to_radix_ciphertext(&streams);
                let decrypted: u128 = radix_cks.decrypt(&decompressed);
                assert_eq!(
                    decrypted, *message,
                    "Invalid decompression for cuda list that originated from Cpu"
                );
            }
        }

        // Test Decompression on CPU (to test conversions)
        {
            let expected_flat_len = cpu_compressed_list.packed_list.flat_len();
            let conformance_params =
                CompressedCiphertextListConformanceParams::from_params(params.into(), comp_params);

            // Roundtrip Cpu->Gpu->Cpu
            let cpu_compressed_list_roundtrip = cpu_compressed_list
                .to_cuda_compressed_ciphertext_list(&streams)
                .to_compressed_ciphertext_list(&streams)
                .unwrap();
            assert_eq!(
                cpu_compressed_list_roundtrip.packed_list.flat_len(),
                expected_flat_len,
                "Invalid flat len after Cpu->Gpu->Cpu"
            );
            assert_eq!(
                cpu_compressed_list_roundtrip.packed_list, cpu_compressed_list.packed_list,
                "Invalid packed list after Cpu->Gpu->Cpu"
            );
            assert_eq!(
                cpu_compressed_list_roundtrip.info, cpu_compressed_list.info,
                "Invalid info after Cpu->Gpu->Cpu"
            );
            assert!(
                cpu_compressed_list_roundtrip.is_conformant(&conformance_params),
                "Non conformant list after Cpu->Gpu->Cpu"
            );

            let cpu_compressed_list_2 = cuda_compressed_list
                .to_compressed_ciphertext_list(&streams)
                .unwrap();
            assert_eq!(
                cpu_compressed_list_2.packed_list.flat_len(),
                expected_flat_len,
                "Invalid flat len after Gpu->Cpu"
            );
            assert!(
                cpu_compressed_list_2.is_conformant(&conformance_params),
                "Non conformant list after Gpu->Cpu"
            );

            for (i, message) in messages.iter().enumerate() {
                let decompressed: RadixCiphertext = cpu_compressed_list_roundtrip
                    .get(i, &cpu_decompression_key)
                    .unwrap()
                    .unwrap();
                let decrypted: u128 = radix_cks.decrypt(&decompressed);
                assert_eq!(
                    decrypted, *message,
                    "Invalid decompression for cpu list that roundtripped Cpu->Gpu->Cpu"
                );

                let decompressed: RadixCiphertext = cpu_compressed_list_2
                    .get(i, &cpu_decompression_key)
                    .unwrap()
                    .unwrap();
                let decrypted: u128 = radix_cks.decrypt(&decompressed);
                assert_eq!(
                    decrypted, *message,
                    "Invalid decompression for cpu list that originated from Gpu"
                );
            }
        }

        // The checked copy accepts the list, and refuses it once its GLWEs do not have the sizes
        // of its metadata
        {
            let mut packed_list = cpu_compressed_list.packed_list;
            assert!(
                CudaPackedGlweCiphertextList::try_from_compressed_ciphertext_list(
                    &packed_list,
                    &streams
                )
                .is_ok()
            );

            packed_list.meta.as_mut().unwrap().lwe_per_glwe =
                NonZeroLweCiphertextCount::new(1).unwrap();
            assert!(
                CudaPackedGlweCiphertextList::try_from_compressed_ciphertext_list(
                    &packed_list,
                    &streams
                )
                .is_err()
            );
        }
    }

    #[test]
    fn test_gpu_ciphertext_compression() {
        const NUM_BLOCKS: usize = 32;
        let streams = CudaStreams::new_multi_gpu();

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
            let (radix_cks, sks) =
                gen_keys_radix_gpu::<AtomicPatternParameters>(params, NUM_BLOCKS, &streams);
            let cks = radix_cks.as_ref();

            let private_compression_key = cks.new_compression_private_key(comp_params);

            let (cuda_compression_key, cuda_decompression_key) = radix_cks
                .new_cuda_compression_decompression_keys(&private_compression_key, &streams);

            let max_nb_messages: usize = 2 * comp_params.lwe_per_glwe().0 / NUM_BLOCKS;

            let mut rng = rand::thread_rng();

            let message_modulus: u128 = cks.parameters().message_modulus().0 as u128;

            for _ in 0..NB_TESTS {
                // Unsigned
                let modulus = message_modulus.pow(NUM_BLOCKS as u32);
                for _ in 0..NB_OPERATOR_TESTS {
                    let nb_messages = rng.gen_range(1..=max_nb_messages as u64);
                    let messages = (0..nb_messages)
                        .map(|_| rng.gen::<u128>() % modulus)
                        .collect::<Vec<_>>();

                    let d_cts = messages
                        .iter()
                        .map(|message| {
                            let ct = radix_cks.encrypt(*message);
                            CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams)
                        })
                        .collect_vec();

                    let mut builder = CudaCompressedCiphertextListBuilder::new();

                    for d_ct in d_cts {
                        let d_and_ct = sks.bitand(&d_ct, &d_ct, &streams);
                        builder.push(d_and_ct, &streams);
                    }

                    let cuda_compressed = builder.build(&cuda_compression_key, &streams);

                    for (i, message) in messages.iter().enumerate() {
                        let d_decompressed: CudaUnsignedRadixCiphertext = cuda_compressed
                            .get(i, &cuda_decompression_key, &streams)
                            .unwrap()
                            .unwrap();
                        assert!(
                            d_decompressed.block_carries_are_empty(),
                            "Expected carries to be empty"
                        );
                        let decompressed = d_decompressed.to_radix_ciphertext(&streams);
                        let decrypted: u128 = radix_cks.decrypt(&decompressed);
                        assert_eq!(decrypted, *message);
                    }
                }

                // Signed
                let modulus = message_modulus.pow((NUM_BLOCKS - 1) as u32) as i128;
                for _ in 0..NB_OPERATOR_TESTS {
                    let nb_messages = rng.gen_range(1..=max_nb_messages as u64);
                    let messages = (0..nb_messages)
                        .map(|_| rng.gen::<i128>() % modulus)
                        .collect::<Vec<_>>();

                    let d_cts = messages
                        .iter()
                        .map(|message| {
                            let ct = radix_cks.encrypt_signed(*message);
                            CudaSignedRadixCiphertext::from_signed_radix_ciphertext(&ct, &streams)
                        })
                        .collect_vec();

                    let mut builder = CudaCompressedCiphertextListBuilder::new();

                    for d_ct in d_cts {
                        let d_and_ct = sks.bitand(&d_ct, &d_ct, &streams);
                        builder.push(d_and_ct, &streams);
                    }

                    let cuda_compressed = builder.build(&cuda_compression_key, &streams);

                    for (i, message) in messages.iter().enumerate() {
                        let d_decompressed: CudaSignedRadixCiphertext = cuda_compressed
                            .get(i, &cuda_decompression_key, &streams)
                            .unwrap()
                            .unwrap();
                        assert!(
                            d_decompressed.block_carries_are_empty(),
                            "Expected carries to be empty"
                        );
                        let decompressed = d_decompressed.to_signed_radix_ciphertext(&streams);
                        let decrypted: i128 = radix_cks.decrypt_signed(&decompressed);
                        assert_eq!(decrypted, *message);
                    }
                }

                // Boolean
                for _ in 0..NB_OPERATOR_TESTS {
                    let nb_messages = rng.gen_range(1..=max_nb_messages as u64);
                    let messages = (0..nb_messages)
                        .map(|_| rng.gen::<i64>() % 2 != 0)
                        .collect::<Vec<_>>();

                    let d_cts = messages
                        .iter()
                        .map(|message| {
                            let ct = radix_cks.encrypt_bool(*message);
                            CudaBooleanBlock::from_boolean_block(&ct, &streams)
                        })
                        .collect_vec();

                    let mut builder = CudaCompressedCiphertextListBuilder::new();

                    for d_boolean_ct in d_cts {
                        let d_ct = d_boolean_ct.0;
                        let d_and_ct = sks.bitand(&d_ct, &d_ct, &streams);
                        let d_and_boolean_ct =
                            CudaBooleanBlock::from_cuda_radix_ciphertext(d_and_ct.ciphertext);
                        builder.push(d_and_boolean_ct, &streams);
                    }

                    let cuda_compressed = builder.build(&cuda_compression_key, &streams);

                    for (i, message) in messages.iter().enumerate() {
                        let d_decompressed: CudaBooleanBlock = cuda_compressed
                            .get(i, &cuda_decompression_key, &streams)
                            .unwrap()
                            .unwrap();
                        assert!(
                            d_decompressed.0.holds_boolean_value(),
                            "Expected boolean block to have the degree of a boolean value"
                        );
                        let decompressed = d_decompressed.to_boolean_block(&streams);
                        let decrypted = radix_cks.decrypt_bool(&decompressed);
                        assert_eq!(decrypted, *message);
                    }
                }

                // Hybrid
                enum MessageType {
                    Unsigned(u128),
                    Signed(i128),
                    Boolean(bool),
                }
                for _ in 0..NB_OPERATOR_TESTS {
                    let mut builder = CudaCompressedCiphertextListBuilder::new();

                    let nb_messages = rng.gen_range(1..=max_nb_messages as u64);
                    let mut messages = vec![];
                    for _ in 0..nb_messages {
                        let case_selector = rng.gen_range(0..3);
                        match case_selector {
                            0 => {
                                // Unsigned
                                let modulus = message_modulus.pow(NUM_BLOCKS as u32);
                                let message = rng.gen::<u128>() % modulus;
                                let ct = radix_cks.encrypt(message);
                                let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(
                                    &ct, &streams,
                                );
                                let d_and_ct = sks.bitand(&d_ct, &d_ct, &streams);
                                builder.push(d_and_ct, &streams);
                                messages.push(MessageType::Unsigned(message));
                            }
                            1 => {
                                // Signed
                                let modulus = message_modulus.pow((NUM_BLOCKS - 1) as u32) as i128;
                                let message = rng.gen::<i128>() % modulus;
                                let ct = radix_cks.encrypt_signed(message);
                                let d_ct = CudaSignedRadixCiphertext::from_signed_radix_ciphertext(
                                    &ct, &streams,
                                );
                                let d_and_ct = sks.bitand(&d_ct, &d_ct, &streams);
                                builder.push(d_and_ct, &streams);
                                messages.push(MessageType::Signed(message));
                            }
                            _ => {
                                // Boolean
                                let message = rng.gen::<i64>() % 2 != 0;
                                let ct = radix_cks.encrypt_bool(message);
                                let d_boolean_ct =
                                    CudaBooleanBlock::from_boolean_block(&ct, &streams);
                                let d_ct = d_boolean_ct.0;
                                let d_and_ct = sks.bitand(&d_ct, &d_ct, &streams);
                                let d_and_boolean_ct = CudaBooleanBlock::from_cuda_radix_ciphertext(
                                    d_and_ct.ciphertext,
                                );
                                builder.push(d_and_boolean_ct, &streams);
                                messages.push(MessageType::Boolean(message));
                            }
                        }
                    }

                    let cuda_compressed = builder.build(&cuda_compression_key, &streams);

                    for (i, val) in messages.iter().enumerate() {
                        match val {
                            MessageType::Unsigned(message) => {
                                let d_decompressed: CudaUnsignedRadixCiphertext = cuda_compressed
                                    .get(i, &cuda_decompression_key, &streams)
                                    .unwrap()
                                    .unwrap();
                                let decompressed = d_decompressed.to_radix_ciphertext(&streams);
                                let decrypted: u128 = radix_cks.decrypt(&decompressed);
                                assert_eq!(decrypted, *message);
                            }
                            MessageType::Signed(message) => {
                                let d_decompressed: CudaSignedRadixCiphertext = cuda_compressed
                                    .get(i, &cuda_decompression_key, &streams)
                                    .unwrap()
                                    .unwrap();
                                let decompressed =
                                    d_decompressed.to_signed_radix_ciphertext(&streams);
                                let decrypted: i128 = radix_cks.decrypt_signed(&decompressed);
                                assert_eq!(decrypted, *message);
                            }
                            MessageType::Boolean(message) => {
                                let d_decompressed: CudaBooleanBlock = cuda_compressed
                                    .get(i, &cuda_decompression_key, &streams)
                                    .unwrap()
                                    .unwrap();
                                let decompressed = d_decompressed.to_boolean_block(&streams);
                                let decrypted = radix_cks.decrypt_bool(&decompressed);
                                assert_eq!(decrypted, *message);
                            }
                        }
                    }
                }
            }
        }
    }

    fn test_gpu_ciphertext_re_randomization_after_compression_impl(
        radix_cks: &RadixClientKey,
        cuda_compression_key: &crate::integer::gpu::list_compression::server_keys::CudaCompressionKey,
        cuda_decompression_key: &crate::integer::gpu::list_compression::server_keys::CudaDecompressionKey,
        re_randomization_key: crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey<'_>,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) {
        use crate::integer::ciphertext::test::assert_re_randomization_properties;
        use crate::integer::ciphertext::ReRandomizationContext;
        use crate::integer::encryption::create_clear_radix_block_iterator;

        const NUM_BLOCKS: usize = 32;
        let cks = radix_cks.as_ref();
        let rerand_domain_separator = *b"TFHE_Rrd";
        let compact_public_encryption_domain_separator = *b"TFHE_Enc";
        let metadata = b"lol".as_slice();

        let mut rng = rand::thread_rng();
        let message_modulus: u128 = cks.parameters().message_modulus().0 as u128;

        // Unsigned
        let modulus = message_modulus.pow(NUM_BLOCKS as u32);
        for _ in 0..NB_TESTS {
            let message = rng.gen::<u128>() % modulus;

            let ct = radix_cks.encrypt(message);
            let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, streams);

            let mut builder = CudaCompressedCiphertextListBuilder::new();
            builder.push(d_ct, streams);
            let compressed = builder.build(cuda_compression_key, streams);

            let d_decompressed: CudaUnsignedRadixCiphertext = compressed
                .get(0, cuda_decompression_key, streams)
                .unwrap()
                .unwrap();

            // Build the seed from the CPU representation of the decompressed ciphertext
            let decompressed = d_decompressed.to_radix_ciphertext(streams);
            let mut re_randomizer_context = ReRandomizationContext::new(
                rerand_domain_separator,
                [metadata],
                compact_public_encryption_domain_separator,
            );
            // The generator gives one seed per ciphertext of the context: two seeds are drawn below
            re_randomizer_context.add_ciphertext(&decompressed);
            re_randomizer_context.add_ciphertext(&decompressed);
            let mut seed_gen = re_randomizer_context.finalize();

            let mut d_re_randomized = d_decompressed.duplicate(streams);
            d_re_randomized
                .re_randomize(
                    re_randomization_key,
                    sks,
                    seed_gen.next_seed().unwrap(),
                    streams,
                )
                .unwrap();

            let re_randomized = d_re_randomized.to_radix_ciphertext(streams);
            let clears: Vec<u64> = create_clear_radix_block_iterator(
                message,
                cks.parameters().message_modulus(),
                NUM_BLOCKS,
            )
            .collect();
            assert_re_randomization_properties(cks, &decompressed, &re_randomized, &clears);

            let decrypted: u128 = radix_cks.decrypt(&re_randomized);
            assert_eq!(decrypted, message);

            // The output depends only on the seed: the same seed gives the same ciphertext, the
            // next seed of the generator gives another one
            let mut replay_context = ReRandomizationContext::new(
                rerand_domain_separator,
                [metadata],
                compact_public_encryption_domain_separator,
            );
            replay_context.add_ciphertext(&decompressed);
            replay_context.add_ciphertext(&decompressed);
            let mut replay_seed_gen = replay_context.finalize();

            let mut d_replayed = d_decompressed.duplicate(streams);
            d_replayed
                .re_randomize(
                    re_randomization_key,
                    sks,
                    replay_seed_gen.next_seed().unwrap(),
                    streams,
                )
                .unwrap();
            assert_eq!(d_replayed.to_radix_ciphertext(streams), re_randomized);

            let mut d_other_seed = d_decompressed.duplicate(streams);
            d_other_seed
                .re_randomize(
                    re_randomization_key,
                    sks,
                    seed_gen.next_seed().unwrap(),
                    streams,
                )
                .unwrap();
            let other_seed = d_other_seed.to_radix_ciphertext(streams);
            assert_re_randomization_properties(cks, &decompressed, &other_seed, &clears);
            assert_ne!(other_seed, re_randomized);
        }

        // Signed
        let modulus = message_modulus.pow((NUM_BLOCKS - 1) as u32) as i128;
        for _ in 0..NB_TESTS {
            let message = rng.gen::<i128>() % modulus;

            let ct = radix_cks.encrypt_signed(message);
            let d_ct = CudaSignedRadixCiphertext::from_signed_radix_ciphertext(&ct, streams);

            let mut builder = CudaCompressedCiphertextListBuilder::new();
            builder.push(d_ct, streams);
            let compressed = builder.build(cuda_compression_key, streams);

            let d_decompressed: CudaSignedRadixCiphertext = compressed
                .get(0, cuda_decompression_key, streams)
                .unwrap()
                .unwrap();

            let decompressed = d_decompressed.to_signed_radix_ciphertext(streams);
            let mut re_randomizer_context = ReRandomizationContext::new(
                rerand_domain_separator,
                [metadata],
                compact_public_encryption_domain_separator,
            );
            re_randomizer_context.add_ciphertext(&decompressed);
            let mut seed_gen = re_randomizer_context.finalize();

            let mut d_re_randomized = d_decompressed.duplicate(streams);
            d_re_randomized
                .re_randomize(
                    re_randomization_key,
                    sks,
                    seed_gen.next_seed().unwrap(),
                    streams,
                )
                .unwrap();

            let re_randomized = d_re_randomized.to_signed_radix_ciphertext(streams);
            let clears: Vec<u64> = create_clear_radix_block_iterator(
                message,
                cks.parameters().message_modulus(),
                NUM_BLOCKS,
            )
            .collect();
            assert_re_randomization_properties(cks, &decompressed, &re_randomized, &clears);

            let decrypted: i128 = radix_cks.decrypt_signed(&re_randomized);
            assert_eq!(decrypted, message);
        }

        // Boolean
        for _ in 0..NB_TESTS {
            let messages = [false, true];

            let d_cts = messages
                .iter()
                .map(|message| {
                    let ct = radix_cks.encrypt_bool(*message);
                    CudaBooleanBlock::from_boolean_block(&ct, streams)
                })
                .collect_vec();

            let mut builder = CudaCompressedCiphertextListBuilder::new();
            for d_ct in d_cts {
                builder.push(d_ct, streams);
            }
            let compressed = builder.build(cuda_compression_key, streams);

            for (i, message) in messages.iter().enumerate() {
                let d_decompressed: CudaBooleanBlock = compressed
                    .get(i, cuda_decompression_key, streams)
                    .unwrap()
                    .unwrap();

                let decompressed = d_decompressed.to_boolean_block(streams);
                let mut re_randomizer_context = ReRandomizationContext::new(
                    rerand_domain_separator,
                    [metadata],
                    compact_public_encryption_domain_separator,
                );
                re_randomizer_context.add_ciphertext(&decompressed);
                let mut seed_gen = re_randomizer_context.finalize();

                let mut d_re_randomized = d_decompressed.duplicate(streams);
                d_re_randomized
                    .re_randomize(
                        re_randomization_key,
                        sks,
                        seed_gen.next_seed().unwrap(),
                        streams,
                    )
                    .unwrap();

                let re_randomized = d_re_randomized.to_boolean_block(streams);
                assert_re_randomization_properties(
                    cks,
                    &decompressed,
                    &re_randomized,
                    &[u64::from(*message)],
                );

                let decrypted = radix_cks.decrypt_bool(&re_randomized);
                assert_eq!(decrypted, *message);
            }
        }
    }

    // Re-randomization with keyswitch (legacy dedicated CPK path)
    #[test]
    fn test_gpu_ciphertext_re_randomization_after_compression_with_dedicated_cpk() {
        use crate::shortint::parameters::test_params::{
            TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
        };

        test_gpu_ciphertext_re_randomization_after_compression_with_dedicated_cpk_impl(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
            TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        );
    }

    #[cfg(feature = "gpu-experimental-pbs")]
    #[test]
    fn test_gpu_ciphertext_re_randomization_after_compression_with_dedicated_cpk_multi_bit() {
        use crate::shortint::parameters::v1_5::meta::gpu::V1_5_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;

        let meta_params =
            V1_5_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
        let cpk_params = meta_params.dedicated_compact_public_key_parameters.unwrap();

        test_gpu_ciphertext_re_randomization_after_compression_with_dedicated_cpk_impl(
            meta_params.compute_parameters,
            meta_params.compression_parameters.unwrap(),
            cpk_params.pke_params,
            cpk_params.re_randomization_parameters.unwrap(),
        );
    }

    fn test_gpu_ciphertext_re_randomization_after_compression_with_dedicated_cpk_impl(
        params: AtomicPatternParameters,
        comp_params: CompressionParameters,
        cpk_params: CompactPublicKeyEncryptionParameters,
        rerand_ksk_params: ShortintKeySwitchingParameters,
    ) {
        use crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey;
        use crate::integer::gpu::key_switching_key::CudaKeySwitchingKeyMaterial;
        use crate::integer::key_switching_key::KeySwitchingKey;
        use crate::integer::{gen_keys_radix, CompactPrivateKey, CompactPublicKey};

        const NUM_BLOCKS: usize = 32;
        let streams = CudaStreams::new_multi_gpu();

        let (radix_cks, sks) = gen_keys_radix(params, NUM_BLOCKS);
        let cks = radix_cks.as_ref();

        let private_compression_key = cks.new_compression_private_key(comp_params);
        let (cuda_compression_key, cuda_decompression_key) =
            radix_cks.new_cuda_compression_decompression_keys(&private_compression_key, &streams);

        let compact_private_key = CompactPrivateKey::new(cpk_params);
        let cpk = CompactPublicKey::new(&compact_private_key);
        let ksk = KeySwitchingKey::new(
            (&compact_private_key, None),
            (&cks, &sks),
            rerand_ksk_params,
        );
        let d_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);

        let re_randomization_key = CudaReRandomizationKey::LegacyDedicatedCPK {
            cpk: &cpk,
            ksk: &d_ksk_material,
        };
        let d_sks = CudaServerKey::new(cks, &streams);

        test_gpu_ciphertext_re_randomization_after_compression_impl(
            &radix_cks,
            &cuda_compression_key,
            &cuda_decompression_key,
            re_randomization_key,
            &d_sks,
            &streams,
        );
    }

    // Re-randomization without keyswitch (derived CPK path)
    #[test]
    fn test_gpu_ciphertext_re_randomization_after_compression_with_derived_cpk() {
        test_gpu_ciphertext_re_randomization_after_compression_with_derived_cpk_impl(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        );
    }

    #[cfg(feature = "gpu-experimental-pbs")]
    #[test]
    fn test_gpu_ciphertext_re_randomization_after_compression_with_derived_cpk_multi_bit() {
        test_gpu_ciphertext_re_randomization_after_compression_with_derived_cpk_impl(
            PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        );
    }

    fn test_gpu_ciphertext_re_randomization_after_compression_with_derived_cpk_impl(
        params: AtomicPatternParameters,
        comp_params: CompressionParameters,
    ) {
        use crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey;
        use crate::integer::{gen_keys_radix, CompactPrivateKey, CompactPublicKey};

        const NUM_BLOCKS: usize = 32;
        let streams = CudaStreams::new_multi_gpu();

        let (radix_cks, _sks) = gen_keys_radix(params, NUM_BLOCKS);
        let cks = radix_cks.as_ref();

        let private_compression_key = cks.new_compression_private_key(comp_params);
        let (cuda_compression_key, cuda_decompression_key) =
            radix_cks.new_cuda_compression_decompression_keys(&private_compression_key, &streams);

        let derived_compact_private_key: CompactPrivateKey<&[u64]> = cks.try_into().unwrap();
        let cpk = CompactPublicKey::new(&derived_compact_private_key);

        let re_randomization_key = CudaReRandomizationKey::DerivedCPKWithoutKeySwitch { cpk: &cpk };
        let d_sks = CudaServerKey::new(cks, &streams);

        test_gpu_ciphertext_re_randomization_after_compression_impl(
            &radix_cks,
            &cuda_compression_key,
            &cuda_decompression_key,
            re_randomization_key,
            &d_sks,
            &streams,
        );
    }

    /// The bootstrap of the re-randomization must return any value of the plaintext space, carry
    /// included, and keep the degree of each block. A ciphertext that the server key cannot
    /// bootstrap to the same values must make the call fail without modifying it.
    #[test]
    fn test_gpu_ciphertext_re_randomize_keeps_degrees_and_rejects_invalid_inputs() {
        use crate::core_crypto::prelude::{CiphertextModulus, LweCiphertext, LweSize};
        use crate::integer::ciphertext::test::assert_re_randomization_properties;
        use crate::integer::ciphertext::ReRandomizationContext;
        use crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey;
        use crate::integer::{CompactPrivateKey, CompactPublicKey, CompressedServerKey};
        use crate::shortint::ciphertext::{Degree, MaxDegree, MaxNoiseLevel, NoiseLevel};
        use crate::shortint::parameters::test_params::TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128;
        use crate::shortint::{CarryModulus, Ciphertext};

        let streams = CudaStreams::new_multi_gpu();
        let params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let cks = ClientKey::new(params);
        let d_sks = CudaServerKey::new(&cks, &streams);

        let derived_compact_private_key: CompactPrivateKey<&[u64]> = (&cks).try_into().unwrap();
        let cpk = CompactPublicKey::new(&derived_compact_private_key);
        let re_randomization_key = CudaReRandomizationKey::DerivedCPKWithoutKeySwitch { cpk: &cpk };

        let message_modulus = cks.parameters().message_modulus();
        let max_degree =
            MaxDegree::from_msg_carry_modulus(message_modulus, cks.parameters().carry_modulus())
                .get();

        let seed_for = |ct: &RadixCiphertext| {
            let mut context =
                ReRandomizationContext::new(*b"TFHE_Rrd", [b"lol".as_slice()], *b"TFHE_Enc");
            context.add_ciphertext(ct);
            context.finalize().next_seed().unwrap()
        };

        {
            let mut clears = Vec::new();
            let mut blocks = Vec::new();
            for degree in [0, 1, message_modulus.0 - 1, max_degree] {
                for clear in 0..=degree {
                    let mut block = cks.key.unchecked_encrypt(clear);
                    block.degree = Degree::new(degree);

                    clears.push(clear);
                    blocks.push(block);
                }
            }
            let ct = RadixCiphertext::from(blocks);

            let mut d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
            d_ct.re_randomize(re_randomization_key, &d_sks, seed_for(&ct), &streams)
                .unwrap();

            assert_re_randomization_properties(
                &cks,
                &ct,
                &d_ct.to_radix_ciphertext(&streams),
                &clears,
            );
        }

        let valid = cks.key.encrypt(1);
        let lwe_size = valid.ct.lwe_size();
        let invalid = |update: &dyn Fn(&mut Ciphertext)| {
            let mut ct = valid.clone();
            update(&mut ct);
            ct
        };
        let other_ciphertext_modulus = CiphertextModulus::try_new_power_of_2(63).unwrap();

        // The metadata of each block is checked: the invalid block is between two valid ones
        let invalid_blocks = [
            (
                invalid(&|ct| ct.set_noise_level(NoiseLevel(2), MaxNoiseLevel::new(2))),
                "non-nominal NoiseLevel",
            ),
            (
                invalid(&|ct| ct.degree = Degree::new(max_degree + 1)),
                "Degree exceeds",
            ),
            (
                invalid(&|ct| ct.atomic_pattern = AtomicPatternKind::KeySwitch32),
                "Mismatched AtomicPatternKind",
            ),
            (
                invalid(&|ct| ct.message_modulus = MessageModulus(message_modulus.0 * 2)),
                "Mismatched MessageModulus or CarryModulus",
            ),
            (
                invalid(&|ct| ct.carry_modulus = CarryModulus(ct.carry_modulus.0 * 2)),
                "Mismatched MessageModulus or CarryModulus",
            ),
        ];
        // The LWE list of a GPU ciphertext has a single LweSize and CiphertextModulus
        let invalid_lists = [
            (
                invalid(&|ct| ct.ct = LweCiphertext::new(0, lwe_size, other_ciphertext_modulus)),
                "Mismatched CiphertextModulus",
            ),
            (
                invalid(&|ct| {
                    ct.ct =
                        LweCiphertext::new(0, LweSize(lwe_size.0 + 1), ct.ct.ciphertext_modulus())
                }),
                "Mismatched LweSize",
            ),
        ];
        let invalid_cts = invalid_blocks
            .into_iter()
            .map(|(block, expected_error)| {
                (vec![valid.clone(), block, valid.clone()], expected_error)
            })
            .chain(
                invalid_lists
                    .into_iter()
                    .map(|(block, expected_error)| (vec![block; 3], expected_error)),
            );

        let assert_rejected =
            |blocks: Vec<Ciphertext>, sks: &CudaServerKey, expected_error: &str| {
                let ct = RadixCiphertext::from(blocks);
                let mut d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);

                let error = d_ct
                    .re_randomize(re_randomization_key, sks, seed_for(&ct), &streams)
                    .unwrap_err();

                assert!(
                    error.to_string().contains(expected_error),
                    "expected an error containing {expected_error:?}, got {error}"
                );
                assert_eq!(d_ct.to_radix_ciphertext(&streams), ct);
            };

        for (blocks, expected_error) in invalid_cts {
            assert_rejected(blocks, &d_sks, expected_error);
        }

        // GPU integer operations only support the standard atomic pattern
        let ks32_cks = ClientKey::new(TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128);
        let ks32_d_sks = CudaServerKey::decompress_from_cpu(
            &CompressedServerKey::new_radix_compressed_server_key(&ks32_cks),
            &streams,
        );
        assert_rejected(
            vec![valid.clone()],
            &ks32_d_sks,
            "only the standard atomic pattern is supported",
        );
    }

    /// Re-randomization adds one encryption of zero to each block. The encryptions of zero are a
    /// compact list, which holds one mask for each group of `lwe_dimension` LWE ciphertexts. This
    /// test re-randomizes radix ciphertexts that use one mask and two masks.
    #[test]
    fn test_gpu_ciphertext_re_randomize_with_several_masks() {
        test_gpu_ciphertext_re_randomize_with_several_masks_impl(
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
        );
    }

    #[cfg(feature = "gpu-experimental-pbs")]
    #[test]
    fn test_gpu_ciphertext_re_randomize_with_several_masks_multi_bit() {
        test_gpu_ciphertext_re_randomize_with_several_masks_impl(
            PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
        );
    }

    fn test_gpu_ciphertext_re_randomize_with_several_masks_impl(params: AtomicPatternParameters) {
        use crate::core_crypto::prelude::{
            lwe_compact_ciphertext_list_mask_count, LweCiphertextCount, LweDimension,
        };
        use crate::integer::ciphertext::ReRandomizationContext;
        use crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey;
        use crate::integer::{CompactPrivateKey, CompactPublicKey};

        let streams = CudaStreams::new_multi_gpu();
        let cks = ClientKey::new(params);
        let message_modulus = cks.parameters().message_modulus().0;

        let derived_compact_private_key: CompactPrivateKey<&[u64]> = (&cks).try_into().unwrap();
        let cpk = CompactPublicKey::new(&derived_compact_private_key);
        let re_randomization_key = CudaReRandomizationKey::DerivedCPKWithoutKeySwitch { cpk: &cpk };
        let d_sks = CudaServerKey::new(&cks, &streams);
        let lwe_dimension = cpk.parameters().encryption_lwe_dimension.0;

        for (num_blocks, expected_mask_count) in [(lwe_dimension, 1), (lwe_dimension + 1, 2)] {
            println!("lwe_dimension: {lwe_dimension}, num_blocks: {num_blocks}");
            // One encryption of zero for each block
            assert_eq!(
                lwe_compact_ciphertext_list_mask_count(
                    LweDimension(lwe_dimension),
                    LweCiphertextCount(num_blocks)
                )
                .0,
                expected_mask_count
            );

            let messages = (0..num_blocks as u64)
                .map(|i| i % message_modulus)
                .collect_vec();
            let ct = RadixCiphertext::from(
                messages
                    .iter()
                    .map(|message| cks.encrypt_one_block(*message))
                    .collect_vec(),
            );

            let mut re_randomizer_context =
                ReRandomizationContext::new(*b"TFHE_Rrd", [b"lol".as_slice()], *b"TFHE_Enc");
            re_randomizer_context.add_ciphertext(&ct);
            let mut seed_gen = re_randomizer_context.finalize();

            let mut d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
            d_ct.re_randomize(
                re_randomization_key,
                &d_sks,
                seed_gen.next_seed().unwrap(),
                &streams,
            )
            .unwrap();
            let re_randomized = d_ct.to_radix_ciphertext(&streams);

            assert_eq!(re_randomized.blocks.len(), num_blocks);
            for (i, ((block, re_randomized_block), message)) in ct
                .blocks
                .iter()
                .zip(re_randomized.blocks.iter())
                .zip(messages.iter())
                .enumerate()
            {
                assert_ne!(block, re_randomized_block, "block {i} of {num_blocks}");
                assert_eq!(
                    cks.decrypt_one_block(re_randomized_block),
                    *message,
                    "block {i} of {num_blocks}"
                );
            }
        }
    }
}
