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

use crate::core_crypto::gpu::vec::GpuIndex;
use crate::core_crypto::gpu::CudaStreams;
use crate::integer::gpu::ciphertext::info::CudaRadixCiphertextInfo;
use crate::integer::gpu::ciphertext::{CudaIntegerRadixCiphertext, CudaUnsignedRadixCiphertext};
use crate::integer::gpu::transciphering::{CudaFheKeyStream, CudaIntegerTranscipherer};
use crate::integer::gpu::{CudaOprfServerKey, CudaServerKey};
use crate::integer::RadixCiphertext;
use crate::shortint::oprf::OprfSeed;
use crate::transciphering::{
    FheKeyStreamError, InsufficientKeystream, KeyStreamLayout, MaskGenerationError,
    OneTimePadFheSecretMask, StreamCipherKind,
};

/// GPU counterpart of [OneTimePadFheSecretMask]. The radix is only a container, its blocks are the
/// mask ciphertexts with [KeyStreamLayout::bits_per_ct] bits each.
pub struct CudaOneTimePadFheSecretMask {
    secret_mask: CudaUnsignedRadixCiphertext,
    layout: KeyStreamLayout,
}

impl CudaOneTimePadFheSecretMask {
    /// Same bits as [OneTimePadFheSecretMask::new_random] for the same seed and OPRF key. The mask
    /// sent to the KMS and the one used for transciphering may come from different devices.
    pub fn new_random(
        seed: impl OprfSeed,
        oprf_key: &CudaOprfServerKey,
        sks: &CudaServerKey,
        n_bits: u64,
        streams: &CudaStreams,
    ) -> Result<Self, MaskGenerationError> {
        let layout = KeyStreamLayout::message_space(sks.message_modulus)
            .ok_or(MaskGenerationError::IncompatibleParameters)?;

        Self::new_random_with_layout(seed, oprf_key, sks, n_bits, layout, streams)
    }

    /// [Self::new_random] with a chosen layout, same bits as
    /// [OneTimePadFheSecretMask::new_random_with_layout].
    pub fn new_random_with_layout(
        seed: impl OprfSeed,
        oprf_key: &CudaOprfServerKey,
        sks: &CudaServerKey,
        n_bits: u64,
        layout: KeyStreamLayout,
        streams: &CudaStreams,
    ) -> Result<Self, MaskGenerationError> {
        // The backend counts the bits of a call on 32 bits. Checked first, block_seeds allocates
        // a seed per mask ciphertext.
        if u32::try_from(n_bits).is_err() {
            return Err(MaskGenerationError::InvalidMaskSize);
        }

        let block_seeds = OneTimePadFheSecretMask::block_seeds(
            seed,
            n_bits,
            &layout,
            sks.message_modulus,
            sks.carry_modulus,
        )?;

        let secret_mask = oprf_key.generate_oblivious_pseudo_random_blocks(
            &block_seeds,
            u32::from(layout.bits_per_ct().get()),
            sks,
            streams,
        );

        Ok(Self {
            secret_mask,
            layout,
        })
    }

    /// For decryption and serialization, which only exist on CPU.
    pub fn to_cpu(&self, streams: &CudaStreams) -> OneTimePadFheSecretMask {
        let blocks = self.secret_mask.to_radix_ciphertext(streams).blocks;
        OneTimePadFheSecretMask::new(blocks, self.layout.clone())
    }

    /// For a mask encrypted by a client or deserialized, both on CPU. The copy to the GPU reads
    /// the LWE size in the first ciphertext, so the radix of an empty mask comes from sks.
    pub fn from_cpu(
        mask: &OneTimePadFheSecretMask,
        sks: &CudaServerKey,
        streams: &CudaStreams,
    ) -> Self {
        let secret_mask = if mask.ciphertexts().is_empty() {
            sks.create_trivial_zero_radix(0, streams)
        } else {
            let radix = RadixCiphertext::from(mask.ciphertexts().to_vec());
            CudaUnsignedRadixCiphertext::from_radix_ciphertext(&radix, streams)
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

    /// Number of input bits this mask can encrypt
    fn bit_count(&self) -> u64 {
        let ct_count = self.secret_mask.as_ref().d_blocks.lwe_ciphertext_count().0;
        u64::try_from(ct_count).unwrap() * u64::from(self.layout.bits_per_ct().get())
    }
}

/// GPU counterpart of [OneTimePadFheState](crate::transciphering::OneTimePadFheState). Drawing
/// keystream is a copy without PBS, the cost of the one time pad is in apply_keystream.
pub struct CudaOneTimePadState {
    secret_mask: CudaOneTimePadFheSecretMask,
    /// In bits. May go past the end of the mask.
    current_counter: u64,
}

impl CudaOneTimePadState {
    pub fn new(secret_mask: CudaOneTimePadFheSecretMask) -> Self {
        Self {
            secret_mask,
            current_counter: 0,
        }
    }

    pub fn remaining_bits(&self) -> u64 {
        self.secret_mask
            .bit_count()
            .saturating_sub(self.current_counter)
    }

    /// The mask stays whole on the GPU, so going backward costs nothing and gives the same bits
    /// again. A counter past the end of the mask is only an error when drawing keystream. Same
    /// behavior as [Transcipherer::seek](crate::transciphering::Transcipherer::seek) on CPU.
    pub fn seek(&mut self, target_counter: u64) {
        self.current_counter = target_counter;
    }
}

impl CudaIntegerTranscipherer for CudaOneTimePadState {
    fn kind(&self) -> StreamCipherKind {
        StreamCipherKind::OneTimePad
    }

    /// Checked in the CPU order, so that an invalid draw gets the CPU error.
    fn next_keystream_bits(
        &mut self,
        sks: &CudaServerKey,
        n_bits: usize,
        streams: &CudaStreams,
    ) -> Result<CudaFheKeyStream, FheKeyStreamError> {
        let layout = self.secret_mask.layout.clone();
        let bits_per_ct = u64::from(layout.bits_per_ct().get());
        if !self.current_counter.is_multiple_of(bits_per_ct) {
            return Err(FheKeyStreamError::UnalignedCounter);
        }

        if n_bits == 0 {
            let empty = sks.create_trivial_zero_radix(0, streams);
            return CudaFheKeyStream::try_new(empty, layout);
        }

        let n_bits = u64::try_from(n_bits).unwrap();
        if self.remaining_bits() < n_bits {
            return Err(InsufficientKeystream.into());
        }

        // The counter is aligned, so the keystream starts with a whole mask ciphertext
        let start = usize::try_from(self.current_counter / bits_per_ct).unwrap();
        let n_cts = usize::try_from(n_bits.div_ceil(bits_per_ct)).unwrap();
        let ct_range = start..start + n_cts;

        let mask = self.secret_mask.secret_mask.as_ref();
        let keystream = CudaUnsignedRadixCiphertext::new(
            mask.d_blocks.get(streams, ct_range.clone()),
            CudaRadixCiphertextInfo {
                blocks: mask.info.blocks[ct_range].to_vec(),
            },
        );

        let keystream = CudaFheKeyStream::try_new(keystream, layout)?;

        self.current_counter = self.current_counter.checked_add(n_bits).unwrap();

        Ok(keystream)
    }

    fn skip(&mut self, _sks: &CudaServerKey, n_bits: usize, _streams: &CudaStreams) {
        self.seek(
            self.current_counter
                .saturating_add(u64::try_from(n_bits).unwrap()),
        );
    }

    fn current_counter(&self) -> u64 {
        self.current_counter
    }
}
