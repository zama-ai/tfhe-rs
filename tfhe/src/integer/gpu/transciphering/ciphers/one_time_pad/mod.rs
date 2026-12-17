//! Server side of the one time pad on GPU. The client side stays on CPU.
//!
//! ```text
//!   entity    status      held by
//!   ------------------------------------------------------------
//!   seed      clear       server
//!   mask      encrypted   server, the client has it in clear
//!   message   clear       client, never sent
//!   input     clear       client, message XOR mask
//!   output    encrypted   server, the message
//!
//!   seed --OPRF--> mask (CudaOneTimePadFheSecretMask)
//!                    |
//!                    | CudaOneTimePadState::next_keystream_bits,
//!                    | a copy of the next mask blocks
//!                    v
//!   input --apply_keystream--> output
//! ```

#[cfg(test)]
mod test;

use std::num::NonZeroUsize;
use std::slice;

use crate::core_crypto::gpu::lwe_ciphertext_list::CudaLweCiphertextList;
use crate::core_crypto::gpu::vec::GpuIndex;
use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::{CiphertextModulus, LweCiphertextCount, LweDimension};
use crate::integer::ciphertext::DataKind;
use crate::integer::gpu::ciphertext::compressed_ciphertext_list::CudaCompressedCiphertextList;
use crate::integer::gpu::ciphertext::info::CudaRadixCiphertextInfo;
use crate::integer::gpu::ciphertext::squashed_noise::CudaSquashedNoiseRadixCiphertext;
use crate::integer::gpu::ciphertext::{
    CudaCompressedSquashedNoiseCiphertextList, CudaIntegerRadixCiphertext, CudaRadixShape,
    CudaUnsignedRadixCiphertext,
};
use crate::integer::gpu::list_compression::server_keys::{
    CudaCompressionKey, CudaDecompressionKey, CudaNoiseSquashingCompressionKey,
    CudaPackedGlweCiphertextList,
};
use crate::integer::gpu::noise_squashing::keys::CudaNoiseSquashingKey;
use crate::integer::gpu::transciphering::{
    get_apply_keystream_size_on_gpu, CudaFheKeyStream, CudaIntegerTranscipherer,
    CudaTranscipheringServerKey,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::RadixCiphertext;
use crate::shortint::oprf::OprfSeed;
use crate::shortint::{CarryModulus, Ciphertext, MessageModulus};
use crate::transciphering::{
    packed_squashed_layout, CompressedOneTimePadFheSecretMask,
    CompressedSquashedNoiseOneTimePadFheSecretMask, FheKeyStreamError, InsufficientKeystream,
    KeyStreamLayout, MaskGenerationError, OneTimePadFheSecretMask,
    SquashedNoiseOneTimePadFheSecretMask, StreamCipherKind, StreamCiphertext, TranscipherError,
    TranscipheringOutputLayout,
};

/// GPU counterpart of [OneTimePadFheSecretMask]. The radix is only a container, its blocks are the
/// mask ciphertexts with [KeyStreamLayout::bits_per_ct] bits each.
pub struct CudaOneTimePadFheSecretMask {
    secret_mask: CudaUnsignedRadixCiphertext,
    layout: KeyStreamLayout,
}

impl CudaOneTimePadFheSecretMask {
    /// Same checks as [OneTimePadFheSecretMask::try_new], on the degree and noise level of each
    /// block
    pub fn try_new(
        secret_mask: CudaUnsignedRadixCiphertext,
        layout: KeyStreamLayout,
    ) -> crate::Result<Self> {
        OneTimePadFheSecretMask::check_ciphertexts(
            secret_mask
                .as_ref()
                .info
                .blocks
                .iter()
                .map(|block| (block.degree, block.noise_level)),
            &layout,
        )?;

        Ok(Self {
            secret_mask,
            layout,
        })
    }

    /// Same bits as [OneTimePadFheSecretMask::new_random] for the same seed and key material. The
    /// mask sent to the KMS and the one used for transciphering may come from different
    /// devices.
    pub fn new_random(
        seed: impl OprfSeed,
        transciphering_key: &CudaTranscipheringServerKey,
        sks: &CudaServerKey,
        n_bits: u64,
        streams: &CudaStreams,
    ) -> Result<Self, MaskGenerationError> {
        let layout = KeyStreamLayout::message_space(sks.message_modulus)
            .ok_or(MaskGenerationError::IncompatibleParameters)?;

        Self::new_random_with_layout(seed, transciphering_key, sks, n_bits, layout, streams)
    }

    /// [Self::new_random] with a chosen layout, same bits as
    /// [OneTimePadFheSecretMask::new_random_with_layout].
    pub fn new_random_with_layout(
        seed: impl OprfSeed,
        transciphering_key: &CudaTranscipheringServerKey,
        sks: &CudaServerKey,
        n_bits: u64,
        layout: KeyStreamLayout,
        streams: &CudaStreams,
    ) -> Result<Self, MaskGenerationError> {
        let ct_count = OneTimePadFheSecretMask::ciphertext_count(
            n_bits,
            &layout,
            sks.message_modulus,
            sks.carry_modulus,
        )?;
        let seed = seed.into_versioned_vec();

        let secret_mask = transciphering_key
            .oprf_key()
            .generate_oblivious_pseudo_random_blocks(
                ct_count,
                |ct_index| OneTimePadFheSecretMask::block_seed(&seed, ct_index),
                u32::from(layout.bits_per_ct().get()),
                sks,
                streams,
            );

        Ok(Self {
            secret_mask,
            layout,
        })
    }

    /// GPU memory [Self::new_random] allocates, the mask included
    pub fn get_new_random_size_on_gpu(
        transciphering_key: &CudaTranscipheringServerKey,
        sks: &CudaServerKey,
        n_bits: u64,
        streams: &CudaStreams,
    ) -> Result<u64, MaskGenerationError> {
        let layout = KeyStreamLayout::message_space(sks.message_modulus)
            .ok_or(MaskGenerationError::IncompatibleParameters)?;

        Self::get_new_random_with_layout_size_on_gpu(
            transciphering_key,
            sks,
            n_bits,
            &layout,
            streams,
        )
    }

    /// GPU memory [Self::new_random_with_layout] allocates: the mask, the seeded LWEs and the
    /// workspace of the backend
    pub fn get_new_random_with_layout_size_on_gpu(
        transciphering_key: &CudaTranscipheringServerKey,
        sks: &CudaServerKey,
        n_bits: u64,
        layout: &KeyStreamLayout,
        streams: &CudaStreams,
    ) -> Result<u64, MaskGenerationError> {
        let ct_count = OneTimePadFheSecretMask::ciphertext_count(
            n_bits,
            layout,
            sks.message_modulus,
            sks.carry_modulus,
        )?;

        Ok(transciphering_key.oprf_key().get_oprf_size_on_gpu(
            u64::from(ct_count),
            n_bits,
            u32::from(layout.bits_per_ct().get()),
            sks,
            streams,
        ))
    }

    /// For decryption and serialization, which only exist on CPU.
    pub fn to_cpu(&self, streams: &CudaStreams) -> OneTimePadFheSecretMask {
        let blocks = self.secret_mask.to_radix_ciphertext(streams).blocks;
        OneTimePadFheSecretMask::new(blocks, self.layout.clone())
    }

    /// For a mask encrypted by a client or deserialized, both on CPU
    pub fn from_cpu(
        mask: &OneTimePadFheSecretMask,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> Self {
        Self {
            secret_mask: ciphertexts_to_gpu(mask.ciphertexts().to_vec(), sks, streams),
            layout: mask.layout().clone(),
        }
    }

    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        self.secret_mask.gpu_indexes()
    }

    pub fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            secret_mask: self.secret_mask.duplicate(streams),
            layout: self.layout.clone(),
        }
    }

    pub(crate) fn shape(&self) -> CudaRadixShape {
        CudaRadixShape::of_gpu(&self.secret_mask)
    }

    /// Same list as [OneTimePadFheSecretMask::compress], built on GPU. The result is the CPU type,
    /// since it is what gets stored. A mask compressed on one device can then be decompressed on
    /// the other.
    pub fn compress(
        &self,
        comp_key: &CudaCompressionKey,
        streams: &CudaStreams,
    ) -> crate::Result<CompressedOneTimePadFheSecretMask> {
        let blocks = self.secret_mask.as_ref();
        // As on CPU, an empty mask is compressed into an empty list without any check
        let ciphertexts = match blocks.info.blocks.first() {
            Some(first) => {
                OneTimePadFheSecretMask::check_compressible(
                    &self.layout,
                    first.message_modulus,
                    first.carry_modulus,
                )?;
                slice::from_ref(blocks)
            }
            None => &[],
        };

        let packed_list = comp_key.compress_ciphertexts_into_list(ciphertexts, streams);
        let list = CudaCompressedCiphertextList {
            packed_list,
            info: Vec::new(),
        }
        .to_compressed_ciphertext_list(streams)?
        .packed_list;

        Ok(CompressedOneTimePadFheSecretMask::from_compressed_list(
            list,
            self.layout.clone(),
        ))
    }

    /// GPU memory used by [Self::compress], in bytes
    pub fn get_compress_size_on_gpu(
        &self,
        comp_key: &CudaCompressionKey,
        streams: &CudaStreams,
    ) -> u64 {
        let blocks = self.secret_mask.as_ref();
        let Some(first) = blocks.info.blocks.first() else {
            return 0;
        };
        comp_key.get_compression_size_on_gpu(
            blocks.d_blocks.lwe_ciphertext_count().0 as u32,
            blocks.d_blocks.lwe_dimension(),
            first.message_modulus,
            first.carry_modulus,
            streams,
        )
    }

    /// GPU memory used by [Self::compress] on the copy of `mask` made by [Self::from_cpu], in
    /// bytes, the copy excluded
    pub fn get_compress_from_cpu_size_on_gpu(
        mask: &OneTimePadFheSecretMask,
        comp_key: &CudaCompressionKey,
        streams: &CudaStreams,
    ) -> u64 {
        let ciphertexts = mask.ciphertexts();
        let Some(first) = ciphertexts.first() else {
            return 0;
        };
        comp_key.get_compression_size_on_gpu(
            ciphertexts.len() as u32,
            first.ct.lwe_size().to_lwe_dimension(),
            first.message_modulus,
            first.carry_modulus,
            streams,
        )
    }

    /// GPU counterpart of [CompressedOneTimePadFheSecretMask::decompress]. All the mask
    /// ciphertexts are decompressed in one call to the backend.
    pub fn decompress(
        compressed: &CompressedOneTimePadFheSecretMask,
        decomp_key: &CudaDecompressionKey,
        streams: &CudaStreams,
    ) -> crate::Result<Self> {
        let packed_list = CudaPackedGlweCiphertextList::try_from_compressed_ciphertext_list(
            compressed.compressed_list(),
            streams,
        )?;

        let secret_mask = match NonZeroUsize::new(packed_list.bodies_count()) {
            Some(ct_count) => CudaUnsignedRadixCiphertext {
                ciphertext: decomp_key.unpack(
                    &packed_list,
                    DataKind::Unsigned(ct_count),
                    0,
                    ct_count.get() - 1,
                    streams,
                )?,
            },
            // The backend cannot decompress an empty list
            None => CudaUnsignedRadixCiphertext::new(
                CudaLweCiphertextList::new(
                    decomp_key.blind_rotate_key.output_lwe_dimension(),
                    LweCiphertextCount(0),
                    decomp_key.ciphertext_modulus,
                    streams,
                ),
                CudaRadixCiphertextInfo { blocks: Vec::new() },
            ),
        };

        Self::try_new(secret_mask, compressed.layout().clone())
    }

    /// GPU memory used by [Self::decompress], in bytes. The compressed list is copied to the GPU
    /// and stays there while its ciphertexts are decompressed.
    pub fn get_decompress_size_on_gpu(
        compressed: &CompressedOneTimePadFheSecretMask,
        decomp_key: &CudaDecompressionKey,
        streams: &CudaStreams,
    ) -> u64 {
        let list = compressed.compressed_list();
        let copy_len: usize = list
            .modulus_switched_glwe_ciphertext_list
            .iter()
            .map(|glwe| glwe.packed_integers().packed_coeffs().len())
            .sum();

        (copy_len * std::mem::size_of::<u64>()) as u64
            + decomp_key.get_cpu_list_unpack_size_on_gpu(list, 0..list.len(), streams)
    }

    /// GPU counterpart of [OneTimePadFheSecretMask::squash_noise], first step towards the KMS.
    /// Same choice as on CPU, a mask that uses the message space is packed by pairs when the
    /// parameters allow it, any other mask is squashed block by block.
    pub fn squash_noise(
        &self,
        nsk: &CudaNoiseSquashingKey,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> crate::Result<CudaSquashedNoiseOneTimePadFheSecretMask> {
        let blocks = self.secret_mask.as_ref();
        let ct_count = blocks.d_blocks.lwe_ciphertext_count().0;
        let packed_layout = self.packed_squashed_layout(sks);

        if let Some(layout) = &packed_layout {
            if !ct_count.is_multiple_of(2) {
                return Err(crate::error!(
                    "This mask is squashed by pairs of ciphertexts, so it must hold a multiple of \
                    {} bits (got {})",
                    layout.bits_per_ct(),
                    self.bit_count(),
                ));
            }
        }

        let secret_mask = if ct_count == 0 {
            empty_squashed_blocks(streams)
        } else if packed_layout.is_some() {
            nsk.checked_squash_ciphertext_noise(blocks, sks, streams)?
        } else {
            nsk.checked_squash_ciphertext_noise_without_packing(blocks, sks, streams)?
        };

        Ok(CudaSquashedNoiseOneTimePadFheSecretMask {
            secret_mask,
            layout: packed_layout.unwrap_or_else(|| self.layout.clone()),
        })
    }

    /// GPU memory used by [Self::squash_noise], in bytes
    pub fn get_squash_noise_size_on_gpu(
        &self,
        nsk: &CudaNoiseSquashingKey,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> u64 {
        squash_noise_size_on_gpu(self.ciphertext_count(), &self.layout, nsk, sks, streams)
    }

    /// GPU memory used by [Self::squash_noise] on the copy of `mask` made by [Self::from_cpu], in
    /// bytes, the copy excluded
    pub fn get_squash_noise_from_cpu_size_on_gpu(
        mask: &OneTimePadFheSecretMask,
        nsk: &CudaNoiseSquashingKey,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> u64 {
        squash_noise_size_on_gpu(mask.ciphertexts().len(), mask.layout(), nsk, sks, streams)
    }

    /// Layout of the squashed mask when its ciphertexts are packed by pairs, None when they are
    /// squashed one by one
    fn packed_squashed_layout(&self, sks: &CudaServerKey) -> Option<KeyStreamLayout> {
        packed_squashed_layout(
            &self.layout,
            sks.message_modulus,
            sks.carry_modulus,
            sks.max_noise_level,
        )
    }

    pub(crate) fn layout(&self) -> &KeyStreamLayout {
        &self.layout
    }

    fn ciphertext_count(&self) -> usize {
        self.secret_mask.as_ref().d_blocks.lwe_ciphertext_count().0
    }

    /// Number of input bits this mask can encrypt
    fn bit_count(&self) -> u64 {
        u64::try_from(self.ciphertext_count()).unwrap() * u64::from(self.layout.bits_per_ct().get())
    }
}

/// Mask or keystream ciphertexts of the CPU, as the blocks of a radix on GPU. The copy to the GPU
/// reads the LWE size in the first ciphertext, so the radix of an empty list comes from sks.
/// GPU memory used to squash the noise of a mask of `ct_count` ciphertexts with `layout`, packed
/// by pairs when the parameters allow it, as in [CudaOneTimePadFheSecretMask::squash_noise]
fn squash_noise_size_on_gpu(
    ct_count: usize,
    layout: &KeyStreamLayout,
    nsk: &CudaNoiseSquashingKey,
    sks: &CudaServerKey,
    streams: &CudaStreams,
) -> u64 {
    let packed = packed_squashed_layout(
        layout,
        sks.message_modulus,
        sks.carry_modulus,
        sks.max_noise_level,
    )
    .is_some();
    if ct_count == 0 {
        0
    } else if packed {
        nsk.get_squash_ciphertext_noise_size_on_gpu(sks, ct_count, streams)
    } else {
        nsk.get_squash_ciphertext_noise_without_packing_size_on_gpu(sks, ct_count, streams)
    }
}

fn ciphertexts_to_gpu(
    ciphertexts: Vec<Ciphertext>,
    sks: &CudaServerKey,
    streams: &CudaStreams,
) -> CudaUnsignedRadixCiphertext {
    if ciphertexts.is_empty() {
        sks.create_trivial_zero_radix(0, streams)
    } else {
        let radix = RadixCiphertext::from(ciphertexts);
        CudaUnsignedRadixCiphertext::from_radix_ciphertext(&radix, streams)
    }
}

/// Mask a [CudaOneTimePadState] draws its keystream from. Whatever device holds the mask, a draw
/// brings only the ciphertexts of the keystream to the GPUs of the server key.
///
/// ```text
///   mask held by         a draw of n ciphertexts
///   -------------------------------------------------------------
///   the same GPU         copies n ciphertexts on the GPU
///   another GPU          copies n ciphertexts from GPU to GPU
///   the CPU              uploads n ciphertexts
/// ```
pub trait OneTimePadKeystreamSource {
    fn layout(&self) -> &KeyStreamLayout;

    /// Number of input bits the mask can encrypt
    fn bit_count(&self) -> u64;

    /// The n_bits bits of keystream starting at the bit position counter of the mask, on the GPUs
    /// of streams. An invalid draw gets the same error on every device.
    fn keystream_at(
        &self,
        counter: u64,
        n_bits: usize,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> Result<CudaFheKeyStream, FheKeyStreamError>;
}

impl OneTimePadKeystreamSource for CudaOneTimePadFheSecretMask {
    fn layout(&self) -> &KeyStreamLayout {
        self.layout()
    }

    fn bit_count(&self) -> u64 {
        self.bit_count()
    }

    /// A copy of the mask ciphertexts, made by the GPUs of streams. Checked in the CPU order, so
    /// that an invalid draw gets the CPU error.
    fn keystream_at(
        &self,
        counter: u64,
        n_bits: usize,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> Result<CudaFheKeyStream, FheKeyStreamError> {
        let layout = self.layout.clone();
        let bits_per_ct = u64::from(layout.bits_per_ct().get());
        if !counter.is_multiple_of(bits_per_ct) {
            return Err(FheKeyStreamError::UnalignedCounter);
        }

        if n_bits == 0 {
            let empty = sks.create_trivial_zero_radix(0, streams);
            return CudaFheKeyStream::try_new(empty, layout);
        }

        let n_bits = u64::try_from(n_bits).unwrap();
        if self.bit_count().saturating_sub(counter) < n_bits {
            return Err(InsufficientKeystream.into());
        }

        // The counter is aligned, so the keystream starts with a whole mask ciphertext
        let start = usize::try_from(counter / bits_per_ct).unwrap();
        let n_cts = usize::try_from(n_bits.div_ceil(bits_per_ct)).unwrap();
        let ct_range = start..start + n_cts;

        let mask = self.secret_mask.as_ref();
        let keystream = CudaUnsignedRadixCiphertext::new(
            mask.d_blocks.get(streams, ct_range.clone()),
            CudaRadixCiphertextInfo {
                blocks: mask.info.blocks[ct_range].to_vec(),
            },
        );

        CudaFheKeyStream::try_new(keystream, layout)
    }
}

impl OneTimePadKeystreamSource for OneTimePadFheSecretMask {
    fn layout(&self) -> &KeyStreamLayout {
        self.layout()
    }

    fn bit_count(&self) -> u64 {
        u64::try_from(self.ciphertexts().len()).unwrap()
            * u64::from(self.layout().bits_per_ct().get())
    }

    fn keystream_at(
        &self,
        counter: u64,
        n_bits: usize,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> Result<CudaFheKeyStream, FheKeyStreamError> {
        let (ciphertexts, layout) = self.keystream_at(counter, n_bits)?.into_raw_parts();
        CudaFheKeyStream::try_new(ciphertexts_to_gpu(ciphertexts, sks, streams), layout)
    }
}

impl<S: OneTimePadKeystreamSource> OneTimePadKeystreamSource for &S {
    fn layout(&self) -> &KeyStreamLayout {
        S::layout(self)
    }

    fn bit_count(&self) -> u64 {
        S::bit_count(self)
    }

    fn keystream_at(
        &self,
        counter: u64,
        n_bits: usize,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> Result<CudaFheKeyStream, FheKeyStreamError> {
        S::keystream_at(self, counter, n_bits, sks, streams)
    }
}

/// Squashed blocks of a mask without ciphertext. The backend cannot squash an empty list, and a
/// mask squashed on CPU has no ciphertext to take the LWE size from. Nothing reads this size nor
/// these moduli in an empty list.
fn empty_squashed_blocks(streams: &CudaStreams) -> CudaSquashedNoiseRadixCiphertext {
    CudaSquashedNoiseRadixCiphertext {
        packed_d_blocks: CudaLweCiphertextList::new(
            LweDimension(0),
            LweCiphertextCount(0),
            CiphertextModulus::new_native(),
            streams,
        ),
        message_modulus: MessageModulus(0),
        carry_modulus: CarryModulus(0),
        original_block_count: 0,
    }
}

/// GPU counterpart of [SquashedNoiseOneTimePadFheSecretMask]. The radix is only a container, its
/// blocks are the squashed mask ciphertexts, with the layout chosen by
/// [CudaOneTimePadFheSecretMask::squash_noise].
pub struct CudaSquashedNoiseOneTimePadFheSecretMask {
    secret_mask: CudaSquashedNoiseRadixCiphertext,
    layout: KeyStreamLayout,
}

impl CudaSquashedNoiseOneTimePadFheSecretMask {
    /// For a mask squashed on CPU and compressed with a key on GPU
    pub fn from_cpu(mask: &SquashedNoiseOneTimePadFheSecretMask, streams: &CudaStreams) -> Self {
        let blocks = mask.ciphertexts();
        let secret_mask = if blocks.is_empty() {
            empty_squashed_blocks(streams)
        } else {
            CudaSquashedNoiseRadixCiphertext::from_cpu_blocks(blocks, streams)
        };

        Self {
            secret_mask,
            layout: mask.layout().clone(),
        }
    }

    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        self.secret_mask.gpu_indexes()
    }

    pub fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            secret_mask: self.secret_mask.duplicate(streams),
            layout: self.layout.clone(),
        }
    }

    /// GPU memory used by [Self::from_cpu] for `mask`, in bytes
    pub fn get_from_cpu_size_on_gpu(mask: &SquashedNoiseOneTimePadFheSecretMask) -> u64 {
        let ciphertexts = mask.ciphertexts();
        ciphertexts.first().map_or(0, |first| {
            (ciphertexts.len() * first.lwe_ciphertext().lwe_size().0 * size_of::<u128>()) as u64
        })
    }

    /// Size in bytes of the blocks of the mask on the GPU
    pub(crate) fn get_size_on_gpu(&self) -> u64 {
        let blocks = &self.secret_mask.packed_d_blocks;
        (blocks.lwe_ciphertext_count().0
            * blocks.lwe_dimension().to_lwe_size().0
            * size_of::<u128>()) as u64
    }

    /// For decryption, which only exists on CPU
    pub fn to_cpu(&self, streams: &CudaStreams) -> SquashedNoiseOneTimePadFheSecretMask {
        let blocks = self
            .secret_mask
            .to_squashed_noise_radix_ciphertext(streams)
            .packed_blocks;
        SquashedNoiseOneTimePadFheSecretMask::from_squashed_ciphertexts(blocks, self.layout.clone())
    }

    /// Same list as [SquashedNoiseOneTimePadFheSecretMask::compress], built on GPU. The result is
    /// the CPU type, since it is what the KMS receives.
    pub fn compress(
        &self,
        comp_key: &CudaNoiseSquashingCompressionKey,
        streams: &CudaStreams,
    ) -> crate::Result<CompressedSquashedNoiseOneTimePadFheSecretMask> {
        // As on CPU, an empty mask is compressed into an empty list
        let ciphertexts = if self.is_empty() {
            &[]
        } else {
            slice::from_ref(&self.secret_mask)
        };
        let packed_list =
            comp_key.compress_noise_squashed_ciphertexts_into_list(ciphertexts, streams);
        let list = CudaCompressedSquashedNoiseCiphertextList {
            packed_list,
            info: Vec::new(),
        }
        .to_compressed_squashed_noise_ciphertext_list(streams)?
        .list;

        Ok(
            CompressedSquashedNoiseOneTimePadFheSecretMask::from_compressed_list(
                list,
                self.layout.clone(),
            ),
        )
    }

    /// GPU memory used by [Self::compress], in bytes
    pub fn get_compress_size_on_gpu(
        &self,
        comp_key: &CudaNoiseSquashingCompressionKey,
        streams: &CudaStreams,
    ) -> u64 {
        if self.is_empty() {
            return 0;
        }
        let blocks = &self.secret_mask;
        comp_key.get_compression_size_on_gpu(
            blocks.packed_d_blocks.lwe_ciphertext_count().0 as u32,
            blocks.packed_d_blocks.ciphertext_modulus(),
            blocks.message_modulus,
            blocks.carry_modulus,
            streams,
        )
    }

    /// GPU memory used by [Self::compress] on the copy of `mask` made by [Self::from_cpu], in
    /// bytes, the copy excluded
    pub fn get_compress_from_cpu_size_on_gpu(
        mask: &SquashedNoiseOneTimePadFheSecretMask,
        comp_key: &CudaNoiseSquashingCompressionKey,
        streams: &CudaStreams,
    ) -> u64 {
        let ciphertexts = mask.ciphertexts();
        let Some(first) = ciphertexts.first() else {
            return 0;
        };
        comp_key.get_compression_size_on_gpu(
            ciphertexts.len() as u32,
            first.lwe_ciphertext().ciphertext_modulus(),
            first.message_modulus(),
            first.carry_modulus(),
            streams,
        )
    }

    fn is_empty(&self) -> bool {
        self.secret_mask.packed_d_blocks.lwe_ciphertext_count().0 == 0
    }
}

/// GPU counterpart of [OneTimePadFheState](crate::transciphering::OneTimePadFheState). Drawing
/// keystream is a copy without PBS, the cost of the one time pad is in apply_keystream.
///
/// M is the mask or a reference to it. A session owns its mask. Inputs encrypted with different
/// parts of one mask each take a state that borrows it, set at their own position with
/// [Self::new_at]. The borrowed mask may be on another GPU or on the CPU, see
/// [OneTimePadKeystreamSource].
pub struct CudaOneTimePadState<M = CudaOneTimePadFheSecretMask> {
    secret_mask: M,
    /// In bits. May go past the end of the mask.
    current_counter: u64,
}

impl<M: OneTimePadKeystreamSource> CudaOneTimePadState<M> {
    pub fn new(secret_mask: M) -> Self {
        Self::new_at(secret_mask, 0)
    }

    /// State at the bit position counter of the mask, which may be past its end
    pub fn new_at(secret_mask: M, counter: u64) -> Self {
        Self {
            secret_mask,
            current_counter: counter,
        }
    }

    pub fn remaining_bits(&self) -> u64 {
        self.secret_mask
            .bit_count()
            .saturating_sub(self.current_counter)
    }

    /// GPU memory [CudaIntegerTranscipherer::transcipher] allocates: the copy of the mask
    /// ciphertexts, then what apply_keystream allocates. The counter of the input and the bits
    /// left in the mask are not checked.
    ///
    /// # Errors
    ///
    /// Those of [get_apply_keystream_size_on_gpu]
    pub fn get_transcipher_size_on_gpu(
        &self,
        sks: &CudaServerKey,
        input: &StreamCiphertext,
        output_layout: &TranscipheringOutputLayout,
        streams: &CudaStreams,
    ) -> Result<u64, TranscipherError> {
        get_one_time_pad_transcipher_size_on_gpu(
            sks,
            self.secret_mask.layout(),
            input,
            output_layout,
            streams,
        )
    }
}

/// GPU memory that transciphering input with a mask of this layout allocates, the mask being on
/// the GPU already: the copy of the mask ciphertexts, then what apply_keystream allocates. Shared
/// by the session and the stateless transcipher of the high level API, whose mask may be on the
/// CPU.
///
/// # Errors
///
/// Those of [get_apply_keystream_size_on_gpu]
pub(crate) fn get_one_time_pad_transcipher_size_on_gpu(
    sks: &CudaServerKey,
    layout: &KeyStreamLayout,
    input: &StreamCiphertext,
    output_layout: &TranscipheringOutputLayout,
    streams: &CudaStreams,
) -> Result<u64, TranscipherError> {
    let apply_keystream_size =
        get_apply_keystream_size_on_gpu(sks, layout, input, output_layout, streams)?;

    let bits_per_ct = usize::from(layout.bits_per_ct().get());
    let keystream_size = sks.get_radix_size_on_gpu(input.n_bits().div_ceil(bits_per_ct));

    Ok(keystream_size + apply_keystream_size)
}

impl<M: OneTimePadKeystreamSource> CudaIntegerTranscipherer for CudaOneTimePadState<M> {
    fn kind(&self) -> StreamCipherKind {
        StreamCipherKind::OneTimePad
    }

    fn next_keystream_bits(
        &mut self,
        sks: &CudaServerKey,
        n_bits: usize,
        streams: &CudaStreams,
    ) -> Result<CudaFheKeyStream, FheKeyStreamError> {
        let keystream =
            self.secret_mask
                .keystream_at(self.current_counter, n_bits, sks, streams)?;

        self.current_counter = self
            .current_counter
            .checked_add(u64::try_from(n_bits).unwrap())
            .unwrap();

        Ok(keystream)
    }

    fn skip(
        &mut self,
        _sks: &CudaServerKey,
        n_bits: usize,
        _streams: &CudaStreams,
    ) -> Result<(), FheKeyStreamError> {
        self.current_counter = self
            .current_counter
            .saturating_add(u64::try_from(n_bits).unwrap());
        Ok(())
    }

    /// The mask stays whole on its device, so going backward costs nothing and gives the same
    /// bits again. A counter past the end of the mask is only an error when drawing keystream.
    fn seek(
        &mut self,
        _sks: &CudaServerKey,
        target_counter: u64,
        _streams: &CudaStreams,
    ) -> Result<(), FheKeyStreamError> {
        self.current_counter = target_counter;
        Ok(())
    }

    fn current_counter(&self) -> u64 {
        self.current_counter
    }
}
