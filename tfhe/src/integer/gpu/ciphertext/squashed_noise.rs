use crate::core_crypto::gpu::lwe_ciphertext_list::CudaLweCiphertextList;
use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::{
    LweCiphertextCount, LweCiphertextList, LweCiphertextOwned, LweSize,
};
use crate::integer::ciphertext::{
    SquashedNoiseBooleanBlock, SquashedNoiseRadixCiphertext, SquashedNoiseSignedRadixCiphertext,
};
use crate::shortint::ciphertext::SquashedNoiseCiphertext;
use crate::shortint::parameters::CoreCiphertextModulus;
use crate::shortint::{CarryModulus, MessageModulus};
use crate::GpuIndex;

/// No computation is done on squashed noise ciphertexts, so their blocks track no degree nor noise
/// level, only the moduli needed to decode them, which all the blocks share
pub struct CudaSquashedNoiseRadixCiphertext {
    pub packed_d_blocks: CudaLweCiphertextList<u128>,
    pub message_modulus: MessageModulus,
    pub carry_modulus: CarryModulus,
    pub original_block_count: usize,
}

pub struct CudaSquashedNoiseUnsignedRadixCiphertext {
    pub ciphertext: CudaSquashedNoiseRadixCiphertext,
}

pub struct CudaSquashedNoiseSignedRadixCiphertext {
    pub ciphertext: CudaSquashedNoiseRadixCiphertext,
}

pub struct CudaSquashedNoiseBooleanBlock {
    pub ciphertext: CudaSquashedNoiseRadixCiphertext,
}

impl CudaSquashedNoiseRadixCiphertext {
    pub(crate) fn new_zero(
        lwe_size: LweSize,
        lwe_ciphertext_count: LweCiphertextCount,
        ciphertext_modulus: CoreCiphertextModulus<u128>,
        message_modulus: MessageModulus,
        carry_modulus: CarryModulus,
        original_block_count: usize,
        streams: &CudaStreams,
    ) -> Self {
        Self {
            packed_d_blocks: CudaLweCiphertextList::<u128>::new(
                lwe_size.to_lwe_dimension(),
                lwe_ciphertext_count,
                ciphertext_modulus,
                streams,
            ),
            message_modulus,
            carry_modulus,
            original_block_count,
        }
    }

    pub fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            packed_d_blocks: self.packed_d_blocks.duplicate(streams),
            message_modulus: self.message_modulus,
            carry_modulus: self.carry_modulus,
            original_block_count: self.original_block_count,
        }
    }

    pub(crate) fn to_squashed_noise_radix_ciphertext(
        &self,
        streams: &CudaStreams,
    ) -> SquashedNoiseRadixCiphertext {
        let num_blocks = self.packed_d_blocks.lwe_ciphertext_count().0;
        let lwe_size = self.packed_d_blocks.lwe_dimension().to_lwe_size();
        let ct_modulus = self.packed_d_blocks.ciphertext_modulus();

        let lwe_ct_list_cpu = self.packed_d_blocks.to_lwe_ciphertext_list(streams);
        let mut packed_blocks = Vec::<SquashedNoiseCiphertext>::with_capacity(num_blocks);
        lwe_ct_list_cpu
            .as_ref()
            .chunks(lwe_size.0)
            .for_each(|block| {
                let block = LweCiphertextOwned::from_container(block.to_vec(), ct_modulus);
                packed_blocks.push(SquashedNoiseCiphertext::new(
                    block,
                    self.message_modulus,
                    self.carry_modulus,
                ));
            });
        SquashedNoiseRadixCiphertext {
            packed_blocks,
            original_block_count: self.original_block_count,
        }
    }

    /// The blocks are expected to share their moduli, the ones of the first block are kept
    pub(crate) fn from_cpu_blocks(
        blocks: &[SquashedNoiseCiphertext],
        streams: &CudaStreams,
    ) -> Self {
        let mut h_radix_ciphertext = blocks
            .iter()
            .flat_map(|block| block.lwe_ciphertext().clone().into_container())
            .collect::<Vec<_>>();

        let lwe_size = blocks.first().unwrap().lwe_ciphertext().lwe_size();
        let ciphertext_modulus = blocks
            .first()
            .unwrap()
            .lwe_ciphertext()
            .ciphertext_modulus();

        let h_ct = LweCiphertextList::from_container(
            h_radix_ciphertext.as_mut_slice(),
            lwe_size,
            ciphertext_modulus,
        );
        let packed_d_blocks = CudaLweCiphertextList::from_lwe_ciphertext_list(&h_ct, streams);

        let first_block = blocks.first().unwrap();

        Self {
            packed_d_blocks,
            message_modulus: first_block.message_modulus(),
            carry_modulus: first_block.carry_modulus(),
            original_block_count: blocks.len(),
        }
    }

    pub(crate) fn from_squashed_noise_ciphertext(
        ct: &SquashedNoiseCiphertext,
        streams: &CudaStreams,
    ) -> Self {
        Self {
            packed_d_blocks: CudaLweCiphertextList::from_lwe_ciphertext(
                ct.lwe_ciphertext(),
                streams,
            ),
            message_modulus: ct.message_modulus(),
            carry_modulus: ct.carry_modulus(),
            original_block_count: 1,
        }
    }

    pub(crate) fn from_squashed_noise_radix_ciphertext(
        ct: &SquashedNoiseRadixCiphertext,
        streams: &CudaStreams,
    ) -> Self {
        let blocks = Self::from_cpu_blocks(&ct.packed_blocks, streams);
        Self {
            packed_d_blocks: blocks.packed_d_blocks,
            message_modulus: blocks.message_modulus,
            carry_modulus: blocks.carry_modulus,
            original_block_count: ct.original_block_count,
        }
    }

    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        self.packed_d_blocks.0.d_vec.gpu_indexes.as_slice()
    }
}

impl CudaSquashedNoiseSignedRadixCiphertext {
    pub fn to_squashed_noise_signed_radix_ciphertext(
        &self,
        streams: &CudaStreams,
    ) -> SquashedNoiseSignedRadixCiphertext {
        SquashedNoiseSignedRadixCiphertext {
            packed_blocks: self
                .ciphertext
                .to_squashed_noise_radix_ciphertext(streams)
                .packed_blocks,
            original_block_count: self.ciphertext.original_block_count,
        }
    }

    pub(crate) fn from_squashed_noise_signed_radix_ciphertext(
        ct: &SquashedNoiseSignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> Self {
        let blocks = CudaSquashedNoiseRadixCiphertext::from_cpu_blocks(&ct.packed_blocks, streams);
        Self {
            ciphertext: CudaSquashedNoiseRadixCiphertext {
                packed_d_blocks: blocks.packed_d_blocks,
                message_modulus: blocks.message_modulus,
                carry_modulus: blocks.carry_modulus,
                original_block_count: ct.original_block_count,
            },
        }
    }

    pub(crate) fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            ciphertext: self.ciphertext.duplicate(streams),
        }
    }

    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        self.ciphertext.gpu_indexes()
    }
}

impl CudaSquashedNoiseBooleanBlock {
    pub fn to_squashed_noise_boolean_block(
        &self,
        streams: &CudaStreams,
    ) -> SquashedNoiseBooleanBlock {
        SquashedNoiseBooleanBlock {
            ciphertext: self
                .ciphertext
                .to_squashed_noise_radix_ciphertext(streams)
                .packed_blocks[0]
                .clone(),
        }
    }

    pub(crate) fn from_squashed_noise_boolean_block(
        ct: &SquashedNoiseBooleanBlock,
        streams: &CudaStreams,
    ) -> Self {
        Self {
            ciphertext: CudaSquashedNoiseRadixCiphertext::from_squashed_noise_ciphertext(
                &ct.ciphertext,
                streams,
            ),
        }
    }

    pub(crate) fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            ciphertext: self.ciphertext.duplicate(streams),
        }
    }

    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        self.ciphertext.gpu_indexes()
    }
}
