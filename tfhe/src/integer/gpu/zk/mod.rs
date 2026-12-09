use crate::core_crypto::algorithms::verify_lwe_compact_ciphertext_list;
use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::{CiphertextModulus, LweCiphertextCount};
use crate::integer::ciphertext::ReRandomizationSeed;
use crate::integer::gpu::ciphertext::compact_list::{
    CudaCompactCiphertextListExpander, CudaCompactCiphertextListExpansionKey,
    CudaFlattenedVecCompactCiphertextList,
};
use crate::integer::gpu::key_switching_key::CudaKeySwitchingKey;
use crate::integer::parameters::LweDimension;
use crate::integer::{CompactPublicKey, ProvenCompactCiphertextList};
use crate::zk::CompactPkeCrs;
use crate::GpuIndex;
use itertools::Itertools;
use rayon::iter::{IntoParallelRefIterator, ParallelIterator};

pub struct CudaProvenCompactCiphertextList {
    pub(crate) h_proved_lists: ProvenCompactCiphertextList,
    pub(crate) d_flattened_compact_lists: CudaFlattenedVecCompactCiphertextList,
}

impl CudaProvenCompactCiphertextList {
    pub fn duplicate(&self, streams: &CudaStreams) -> Self {
        Self {
            h_proved_lists: self.h_proved_lists.clone(),
            d_flattened_compact_lists: self.d_flattened_compact_lists.duplicate(streams),
        }
    }

    pub fn gpu_indexes(&self) -> &[GpuIndex] {
        self.d_flattened_compact_lists.gpu_indexes()
    }

    pub fn verify_and_expand(
        &self,
        crs: &CompactPkeCrs,
        public_key: &CompactPublicKey,
        metadata: &[u8],
        key: &CudaKeySwitchingKey,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        self.maybe_verify_maybe_re_randomize_and_expand(
            Some((crs, public_key, metadata)),
            None,
            &CudaCompactCiphertextListExpansionKey::CastAndUnpack(key),
            streams,
        )
    }

    pub fn verify_re_randomize_and_expand(
        &self,
        crs: &CompactPkeCrs,
        public_key: &CompactPublicKey,
        metadata: &[u8],
        key: &CudaKeySwitchingKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        self.maybe_verify_maybe_re_randomize_and_expand(
            Some((crs, public_key, metadata)),
            Some((public_key, seed)),
            &CudaCompactCiphertextListExpansionKey::CastAndUnpack(key),
            streams,
        )
    }

    /// # Safety
    ///
    /// - [CudaStreams::synchronize] __must__ be called after this function as soon as
    ///   synchronization is required
    pub fn expand_without_verification(
        &self,
        key: &CudaKeySwitchingKey,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        self.maybe_verify_maybe_re_randomize_and_expand(
            None,
            None,
            &CudaCompactCiphertextListExpansionKey::CastAndUnpack(key),
            streams,
        )
    }

    /// # Safety
    ///
    /// - [CudaStreams::synchronize] __must__ be called after this function as soon as
    ///   synchronization is required
    pub fn re_randomize_and_expand_without_verification(
        &self,
        key: &CudaKeySwitchingKey,
        public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        self.maybe_verify_maybe_re_randomize_and_expand(
            None,
            Some((public_key, seed)),
            &CudaCompactCiphertextListExpansionKey::CastAndUnpack(key),
            streams,
        )
    }

    /// Verifies the proofs if `verification` is given, re-randomizes the lists if
    /// `re_randomization` is given, and expands them with `key`.
    ///
    /// The verification runs in parallel with the expansion. The expansion result is only
    /// returned if all the proofs are valid.
    pub(crate) fn maybe_verify_maybe_re_randomize_and_expand(
        &self,
        verification: Option<(&CompactPkeCrs, &CompactPublicKey, &[u8])>,
        re_randomization: Option<(&CompactPublicKey, ReRandomizationSeed)>,
        key: &CudaCompactCiphertextListExpansionKey<'_>,
        streams: &CudaStreams,
    ) -> crate::Result<CudaCompactCiphertextListExpander> {
        let expand = move || match re_randomization {
            Some((public_key, seed)) => {
                let mut rerandomized = self.duplicate(streams);
                rerandomized.re_randomize(public_key, seed, streams)?;
                rerandomized
                    .d_flattened_compact_lists
                    .expand_with_key(key, streams)
            }
            None => self.d_flattened_compact_lists.expand_with_key(key, streams),
        };

        let Some((crs, public_key, metadata)) = verification else {
            return expand();
        };

        let (all_valid, r) = rayon::join(
            || {
                self.h_proved_lists
                    .ct_list
                    .proved_lists
                    .par_iter()
                    .all(|(ct_list, proof)| {
                        verify_lwe_compact_ciphertext_list(
                            &ct_list.ct_list,
                            &public_key.key.key,
                            proof,
                            crs,
                            metadata,
                        )
                        .is_valid()
                    })
            },
            expand,
        );

        if all_valid {
            return r;
        }

        Err(crate::ErrorKind::InvalidZkProof.into())
    }

    pub fn re_randomize(
        &mut self,
        public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        self.h_proved_lists.re_randomize(public_key, seed)?;
        let cpu_lists = self
            .h_proved_lists
            .ct_list
            .proved_lists
            .iter()
            .map(|(list, _)| list.clone())
            .collect_vec();
        self.d_flattened_compact_lists =
            CudaFlattenedVecCompactCiphertextList::from_vec_shortint_compact_ciphertext_list(
                &cpu_lists,
                self.h_proved_lists.info.clone(),
                streams,
            )?;
        Ok(())
    }

    /// Moves a proven compact ciphertext list to the GPU.
    ///
    /// The list is user provided data, which may have been crafted to only pass conformance
    /// checks, so every rejection is an error rather than a panic. In particular an empty list is
    /// conformant but cannot be represented on the GPU: it is rejected here and handled by the HL
    /// API, which expands it to an empty expander as the CPU does.
    pub fn from_proven_compact_ciphertext_list(
        h_proved_lists: &ProvenCompactCiphertextList,
        streams: &CudaStreams,
    ) -> crate::Result<Self> {
        // `is_empty` reads the `info` metadata while `is_packed` reads `proved_lists`: a malformed
        // list can have only one of them empty, so check both
        if h_proved_lists.is_empty() || h_proved_lists.ct_list.proved_lists.is_empty() {
            return Err(crate::error!(
                "Cannot move an empty compact ciphertext list to the GPU"
            ));
        }
        if !h_proved_lists.is_packed() {
            return Err(crate::error!(
                "Only packed lists are supported on GPUs (built with build_with_proof_packed)"
            ));
        }
        let h_vec_compact_lists = h_proved_lists
            .ct_list
            .proved_lists
            .iter()
            .map(|(list, _)| list.clone())
            .collect_vec();
        let d_compact_lists =
            CudaFlattenedVecCompactCiphertextList::from_vec_shortint_compact_ciphertext_list(
                &h_vec_compact_lists,
                h_proved_lists.info.clone(),
                streams,
            )?;

        Ok(Self {
            h_proved_lists: h_proved_lists.clone(),
            d_flattened_compact_lists: d_compact_lists,
        })
    }

    pub fn lwe_dimension(&self) -> LweDimension {
        self.d_flattened_compact_lists.lwe_dimension
    }

    pub fn lwe_ciphertext_count(&self) -> LweCiphertextCount {
        self.d_flattened_compact_lists.lwe_ciphertext_count
    }

    pub fn ciphertext_modulus(&self) -> CiphertextModulus<u64> {
        self.d_flattened_compact_lists.ciphertext_modulus
    }
}

#[cfg(feature = "zk-pok")]
#[cfg(test)]
mod tests {
    // Test utils for tests here
    impl ProvenCompactCiphertextList {
        /// For testing and creating potentially invalid lists
        fn infos_mut_gpu(&mut self) -> &mut Vec<DataKind> {
            &mut self.info
        }
    }

    use crate::conformance::ParameterSetConformant;
    use crate::core_crypto::gpu::CudaStreams;
    use crate::core_crypto::prelude::LweCiphertextCount;
    use crate::integer::ciphertext::{
        CompactCiphertextList, DataKind, IntegerProvenCompactCiphertextListConformanceParams,
    };
    use crate::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
    use crate::integer::gpu::ciphertext::compact_list::CudaCompactCiphertextListInfo;
    use crate::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
    use crate::integer::gpu::key_switching_key::{
        CudaKeySwitchingKey, CudaKeySwitchingKeyMaterial,
    };
    use crate::integer::gpu::zk::CudaProvenCompactCiphertextList;
    use crate::integer::gpu::CudaServerKey;
    use crate::integer::key_switching_key::KeySwitchingKey;
    use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
    use crate::integer::{
        BooleanBlock, ClientKey, CompactPrivateKey, CompactPublicKey, CompressedServerKey,
        ProvenCompactCiphertextList, RadixCiphertext,
    };
    use crate::shortint::parameters::test_params::TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2;
    #[cfg(feature = "gpu-experimental-pbs")]
    use crate::shortint::parameters::PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    use crate::shortint::parameters::{
        CompactPublicKeyEncryptionParameters, ShortintKeySwitchingParameters,
        PARAM_KEYSWITCH_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };
    use crate::shortint::{PBSOrder, PBSParameters};
    use crate::zk::{CompactPkeCrs, ZkComputeLoad};
    use rand::random;
    use std::num::NonZero;

    #[test]
    fn test_zk_compact_ciphertext_list_encryption() {
        let params: &[(
            ShortintKeySwitchingParameters,
            CompactPublicKeyEncryptionParameters,
            PBSParameters,
        )] = &[
            (
                PARAM_KEYSWITCH_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
            #[cfg(feature = "gpu-experimental-pbs")]
            (
                PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
            (
                PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
        ];

        for (ksk_params, pke_params, fhe_params) in params.iter().copied() {
            let metadata = b"integer";

            let num_blocks = 4usize;
            let modulus = pke_params
                .message_modulus
                .0
                .checked_pow(num_blocks as u32)
                .unwrap();

            let crs =
                CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(512)).unwrap();
            let cks = ClientKey::new(fhe_params);
            let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);

            let streams = CudaStreams::new_multi_gpu();
            let sk = compressed_server_key.decompress();
            let gpu_sk = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

            let compact_private_key = CompactPrivateKey::new(pke_params);
            let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
            let d_ksk_material =
                CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
            let d_ksk =
                CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sk);

            let pk = CompactPublicKey::new(&compact_private_key);

            let msgs = (0..512)
                .map(|_| random::<u64>() % modulus)
                .collect::<Vec<_>>();

            let proven_ct = CompactCiphertextList::builder(&pk)
                .extend_with_num_blocks(msgs.iter().copied(), num_blocks)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();
            let gpu_proven_ct =
                CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
                    &proven_ct, &streams,
                )
                .unwrap();

            let gpu_expander = gpu_proven_ct
                .verify_and_expand(&crs, &pk, metadata, &d_ksk, &streams)
                .unwrap();

            for (idx, msg) in msgs.iter().copied().enumerate() {
                let gpu_expanded: CudaUnsignedRadixCiphertext =
                    gpu_expander.get(idx, &streams).unwrap().unwrap();
                let expanded = gpu_expanded.to_radix_ciphertext(&streams);
                let decrypted = cks.decrypt_radix::<u64>(&expanded);
                assert_eq!(msg, decrypted);
            }

            let unverified_expander = gpu_proven_ct
                .expand_without_verification(&d_ksk, &streams)
                .unwrap();

            for (idx, msg) in msgs.iter().copied().enumerate() {
                let gpu_expanded: CudaUnsignedRadixCiphertext =
                    unverified_expander.get(idx, &streams).unwrap().unwrap();
                let expanded = gpu_expanded.to_radix_ciphertext(&streams);
                let decrypted = cks.decrypt_radix::<u64>(&expanded);
                assert_eq!(msg, decrypted);
            }
        }
    }

    #[test]
    fn test_several_proven_lists() {
        let params: &[(
            ShortintKeySwitchingParameters,
            CompactPublicKeyEncryptionParameters,
            PBSParameters,
        )] = &[
            (
                PARAM_KEYSWITCH_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
            #[cfg(feature = "gpu-experimental-pbs")]
            (
                PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
            (
                PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
        ];

        for (ksk_params, pke_params, fhe_params) in params.iter().copied() {
            let metadata = b"integer";

            let crs_blocks_for_64_bits =
                64 / ((pke_params.message_modulus.0 * pke_params.carry_modulus.0).ilog2() as usize);
            let encryption_num_blocks = 64 / (pke_params.message_modulus.0.ilog2() as usize);

            let crs = CompactPkeCrs::from_shortint_params(
                pke_params,
                LweCiphertextCount(crs_blocks_for_64_bits),
            )
            .unwrap();
            let cks = ClientKey::new(fhe_params);
            let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
            let sk = compressed_server_key.decompress();
            let streams = CudaStreams::new_multi_gpu();
            let gpu_sk = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

            let compact_private_key = CompactPrivateKey::new(pke_params);
            let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
            let d_ksk_material =
                CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
            let d_ksk =
                CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sk);

            let pk = CompactPublicKey::new(&compact_private_key);

            let msgs = (0..2).map(|_| random::<u64>()).collect::<Vec<_>>();

            let proven_ct = CompactCiphertextList::builder(&pk)
                .extend_with_num_blocks(msgs.iter().copied(), encryption_num_blocks)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();
            let gpu_proven_ct =
                CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
                    &proven_ct, &streams,
                )
                .unwrap();

            let gpu_expander = gpu_proven_ct
                .verify_and_expand(&crs, &pk, metadata, &d_ksk, &streams)
                .unwrap();

            for (idx, msg) in msgs.iter().copied().enumerate() {
                let gpu_expanded: CudaUnsignedRadixCiphertext =
                    gpu_expander.get(idx, &streams).unwrap().unwrap();
                let expanded = gpu_expanded.to_radix_ciphertext(&streams);
                let decrypted = cks.decrypt_radix::<u64>(&expanded);
                assert_eq!(msg, decrypted);
            }

            let unverified_expander = gpu_proven_ct
                .expand_without_verification(&d_ksk, &streams)
                .unwrap();

            for (idx, msg) in msgs.iter().copied().enumerate() {
                let gpu_expanded: CudaUnsignedRadixCiphertext =
                    unverified_expander.get(idx, &streams).unwrap().unwrap();
                let expanded = gpu_expanded.to_radix_ciphertext(&streams);
                let decrypted = cks.decrypt_radix::<u64>(&expanded);
                assert_eq!(msg, decrypted);
            }
        }
    }

    /// The GPU receives several compact lists in one buffer. Each list holds one mask for each
    /// group of `lwe_dimension` LWE ciphertexts, then its bodies, so the position of a list
    /// depends on the mask count of the lists before it. This test expands a list with two masks
    /// followed by a list with one mask.
    #[test]
    fn test_several_compact_lists_with_several_masks() {
        use crate::integer::gpu::ciphertext::compact_list::CudaFlattenedVecCompactCiphertextList;
        use crate::integer::gpu::ZKType;

        // A 64-bit value has 32 blocks of 2 bits, packed into 16 LWE ciphertexts
        const NUM_BLOCKS: usize = 32;
        const LWES_PER_VALUE: usize = NUM_BLOCKS / 2;

        let ksk_params = PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let cks = ClientKey::new(fhe_params);
        let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
        let sk = compressed_server_key.decompress();
        let streams = CudaStreams::new_multi_gpu();
        let gpu_sk = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let d_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
        let d_ksk =
            CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sk);

        let pk = CompactPublicKey::new(&compact_private_key);
        let lwe_dimension = pke_params.encryption_lwe_dimension.0;

        // The first list has one LWE ciphertext more than one mask holds, the second list is small
        let value_counts = [lwe_dimension / LWES_PER_VALUE + 1, 3];
        let expected_mask_counts = [2, 1];
        println!("lwe_dimension: {lwe_dimension}, value counts: {value_counts:?}");

        let msgs = value_counts
            .iter()
            .map(|count| (0..*count).map(|_| random::<u64>()).collect::<Vec<_>>())
            .collect::<Vec<_>>();
        let lists = msgs
            .iter()
            .map(|list_msgs| {
                CompactCiphertextList::builder(&pk)
                    .extend_with_num_blocks(list_msgs.iter().copied(), NUM_BLOCKS)
                    .build_packed()
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for (list, expected_mask_count) in lists.iter().zip(expected_mask_counts) {
            assert_eq!(list.ct_list.ct_list.lwe_mask_count().0, expected_mask_count);
        }

        let shortint_lists = lists
            .iter()
            .map(|list| list.ct_list.clone())
            .collect::<Vec<_>>();
        let infos = lists
            .iter()
            .flat_map(|list| list.info.iter().copied())
            .collect::<Vec<_>>();
        let d_lists =
            CudaFlattenedVecCompactCiphertextList::from_vec_shortint_compact_ciphertext_list(
                &shortint_lists,
                infos,
                &streams,
            )
            .unwrap();

        let expander = d_lists.expand(&d_ksk, ZKType::Casting, &streams).unwrap();

        for (idx, msg) in msgs.iter().flatten().copied().enumerate() {
            let gpu_expanded: CudaUnsignedRadixCiphertext =
                expander.get(idx, &streams).unwrap().unwrap();
            let expanded = gpu_expanded.to_radix_ciphertext(&streams);
            let decrypted = cks.decrypt_radix::<u64>(&expanded);
            assert_eq!(msg, decrypted, "value {idx}");
        }
    }

    /// A proven list can hold an inner list with no LWE ciphertext between two other inner lists.
    /// Such a list is not conformant, but it can be deserialized without the conformance check. An
    /// inner list with no LWE ciphertext has no mask and no body. Thus the next inner list starts
    /// at the position where the empty inner list starts. This test expands a list with inner
    /// lists of 4, 0 and 4 LWE ciphertexts and compares the GPU result with the CPU result.
    #[test]
    fn test_proven_list_with_empty_inner_list() {
        use crate::core_crypto::prelude::LweCompactCiphertextList;
        use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
        use crate::integer::RadixCiphertext;

        // A 16-bit value has 8 blocks of 2 bits, packed into 4 LWE ciphertexts
        const NUM_BLOCKS: usize = 8;
        const LWES_PER_VALUE: usize = NUM_BLOCKS / 2;
        let msgs = [0x1234u64, 0xBEEFu64];

        let ksk_params = PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let metadata = b"integer";

        let crs_blocks_for_64_bits =
            64 / ((pke_params.message_modulus.0 * pke_params.carry_modulus.0).ilog2() as usize);
        let crs = CompactPkeCrs::from_shortint_params(
            pke_params,
            LweCiphertextCount(crs_blocks_for_64_bits),
        )
        .unwrap();

        let cks = ClientKey::new(fhe_params);
        let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
        let sk = compressed_server_key.decompress();
        let streams = CudaStreams::new_multi_gpu();
        let gpu_sk = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let d_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
        let d_ksk =
            CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sk);

        let pk = CompactPublicKey::new(&compact_private_key);

        // Two proven lists of one value each, each with one inner list
        let lists = msgs
            .iter()
            .map(|msg| {
                CompactCiphertextList::builder(&pk)
                    .extend_with_num_blocks(std::iter::once(*msg), NUM_BLOCKS)
                    .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                    .unwrap()
            })
            .collect::<Vec<_>>();
        for list in &lists {
            assert_eq!(list.ct_list.proved_lists.len(), 1);
            assert_eq!(
                list.ct_list.proved_lists[0]
                    .0
                    .ct_list
                    .lwe_ciphertext_count(),
                LweCiphertextCount(LWES_PER_VALUE)
            );
        }

        // Make one proven list with the inner list of the first list, an empty inner list and the
        // inner list of the second list. The empty inner list gets a copy of the first proof.
        let mut proven_ct = lists[0].clone();
        let (mut empty_inner_list, first_proof) = proven_ct.ct_list.proved_lists[0].clone();
        empty_inner_list.ct_list = LweCompactCiphertextList::new(
            0u64,
            empty_inner_list.ct_list.lwe_size(),
            LweCiphertextCount(0),
            empty_inner_list.ct_list.ciphertext_modulus(),
        );
        proven_ct
            .ct_list
            .proved_lists
            .push((empty_inner_list, first_proof));
        proven_ct
            .ct_list
            .proved_lists
            .extend(lists[1].ct_list.proved_lists.iter().cloned());
        proven_ct
            .infos_mut_gpu()
            .extend(lists[1].info.iter().copied());

        let inner_lwe_counts = proven_ct
            .ct_list
            .proved_lists
            .iter()
            .map(|(list, _)| list.ct_list.lwe_ciphertext_count().0)
            .collect::<Vec<_>>();
        assert_eq!(inner_lwe_counts, [LWES_PER_VALUE, 0, LWES_PER_VALUE]);
        let conformance_params =
            IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                pke_params, &crs,
            );
        assert!(!proven_ct.is_conformant(&conformance_params));

        // The CPU result is the reference
        let cpu_expander = proven_ct
            .expand_without_verification(
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();
        let cpu_values = (0..msgs.len())
            .map(|idx| cpu_expander.get::<RadixCiphertext>(idx).unwrap().unwrap())
            .collect::<Vec<_>>();
        for (idx, (msg, cpu_value)) in msgs.iter().zip(cpu_values.iter()).enumerate() {
            assert_eq!(cks.decrypt_radix::<u64>(cpu_value), *msg, "CPU value {idx}");
        }

        let gpu_proven_ct = CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
            &proven_ct, &streams,
        )
        .unwrap();

        let gpu_expander = gpu_proven_ct
            .expand_without_verification(&d_ksk, &streams)
            .unwrap();

        let message_modulus = fhe_params.message_modulus.0;
        for (idx, (msg, cpu_value)) in msgs.iter().zip(cpu_values.iter()).enumerate() {
            let gpu_expanded: CudaUnsignedRadixCiphertext =
                gpu_expander.get(idx, &streams).unwrap().unwrap();
            let gpu_value = gpu_expanded.to_radix_ciphertext(&streams);
            assert_eq!(
                cks.decrypt_radix::<u64>(&gpu_value),
                *msg,
                "GPU value {idx}"
            );

            assert_eq!(gpu_value.blocks.len(), cpu_value.blocks.len());
            for (block_idx, (gpu_block, cpu_block)) in gpu_value
                .blocks
                .iter()
                .zip(cpu_value.blocks.iter())
                .enumerate()
            {
                assert_eq!(
                    gpu_block.degree, cpu_block.degree,
                    "degree of value {idx}, block {block_idx}"
                );
                assert_eq!(
                    gpu_block.noise_level(),
                    cpu_block.noise_level(),
                    "noise level of value {idx}, block {block_idx}"
                );
                let message_and_carry = cks.key.decrypt_message_and_carry(gpu_block);
                assert!(
                    message_and_carry < message_modulus,
                    "carry of value {idx}, block {block_idx}: {message_and_carry}"
                );
            }
        }

        // The proof of the empty inner list does not match it, so the CPU and the GPU must refuse
        // the list
        let cpu_err = proven_ct
            .verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .err()
            .expect("the CPU must refuse a proof that does not match its list");
        assert_eq!(*cpu_err.kind(), crate::ErrorKind::InvalidZkProof);

        let gpu_err = gpu_proven_ct
            .verify_and_expand(&crs, &pk, metadata, &d_ksk, &streams)
            .err()
            .expect("the GPU must refuse a proof that does not match its list");
        assert_eq!(*gpu_err.kind(), crate::ErrorKind::InvalidZkProof);
    }

    /// A proven list can give the boolean kind to any of its blocks. For each block labelled
    /// boolean the expansion gives 1 if the message of the block is not 0, else 0. The blocks of
    /// the integers keep their messages. The GPU result must be the same as the CPU result.
    #[test]
    fn test_proven_list_with_boolean_kinds_on_integer_blocks() {
        use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
        use crate::integer::{BooleanBlock, RadixCiphertext};
        use crate::shortint::ciphertext::Degree;

        let params: &[(
            ShortintKeySwitchingParameters,
            CompactPublicKeyEncryptionParameters,
            PBSParameters,
        )] = &[
            (
                PARAM_KEYSWITCH_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
            #[cfg(feature = "gpu-experimental-pbs")]
            (
                PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
            (
                PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
            ),
        ];

        for (ksk_params, pke_params, fhe_params) in params.iter().copied() {
            let metadata = b"integer";

            let crs_blocks_for_64_bits =
                64 / ((pke_params.message_modulus.0 * pke_params.carry_modulus.0).ilog2() as usize);
            let encryption_num_blocks = 64 / (pke_params.message_modulus.0.ilog2() as usize);

            let crs = CompactPkeCrs::from_shortint_params(
                pke_params,
                LweCiphertextCount(crs_blocks_for_64_bits),
            )
            .unwrap();
            let cks = ClientKey::new(fhe_params);
            let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
            let sk = compressed_server_key.decompress();
            let streams = CudaStreams::new_multi_gpu();
            let gpu_sk = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

            let compact_private_key = CompactPrivateKey::new(pke_params);
            let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
            let d_ksk_material =
                CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
            let d_ksk =
                CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sk);

            let pk = CompactPublicKey::new(&compact_private_key);

            let (msgs, labellings) =
                DataKind::boolean_relabellings(encryption_num_blocks, pke_params.message_modulus);
            println!("msgs: {msgs:x?}");

            let proven_ct = CompactCiphertextList::builder(&pk)
                .extend_with_num_blocks(msgs.iter().copied(), encryption_num_blocks)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            for (new_infos, expected_values) in labellings {
                println!("infos: {new_infos:?}");
                assert_eq!(
                    DataKind::total_block_count(&new_infos, pke_params.message_modulus).unwrap(),
                    DataKind::total_block_count(&proven_ct.info, pke_params.message_modulus)
                        .unwrap()
                );

                let mut proven_ct = proven_ct.clone();
                *proven_ct.infos_mut_gpu() = new_infos.clone();

                let cpu_expander = proven_ct
                    .verify_and_expand(
                        &crs,
                        &pk,
                        metadata,
                        IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(
                            ksk.as_view(),
                        ),
                    )
                    .unwrap();

                let gpu_proven_ct =
                    CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
                        &proven_ct, &streams,
                    )
                    .unwrap();
                let gpu_expanders = [
                    gpu_proven_ct
                        .verify_and_expand(&crs, &pk, metadata, &d_ksk, &streams)
                        .unwrap(),
                    gpu_proven_ct
                        .expand_without_verification(&d_ksk, &streams)
                        .unwrap(),
                ];

                for (idx, (kind, expected)) in new_infos.iter().zip(expected_values).enumerate() {
                    if *kind == DataKind::Boolean {
                        let cpu_block = cpu_expander.get::<BooleanBlock>(idx).unwrap().unwrap();
                        let cpu_value = u128::from(cks.key.decrypt_message_and_carry(&cpu_block.0));
                        assert_eq!(cpu_value, expected, "CPU boolean {idx}");

                        for gpu_expander in &gpu_expanders {
                            let gpu_block: CudaBooleanBlock =
                                gpu_expander.get(idx, &streams).unwrap().unwrap();
                            let gpu_block = gpu_block.to_boolean_block(&streams);
                            // The carry must be empty too, so this reads message and carry
                            let gpu_value =
                                u128::from(cks.key.decrypt_message_and_carry(&gpu_block.0));
                            assert_eq!(gpu_value, expected, "GPU boolean {idx}");
                            assert_eq!(gpu_block.0.degree, Degree::new(1), "GPU boolean {idx}");
                            assert_eq!(gpu_block.0.degree, cpu_block.0.degree, "GPU boolean {idx}");
                            assert_eq!(
                                gpu_block.0.noise_level(),
                                cpu_block.0.noise_level(),
                                "GPU boolean {idx}"
                            );
                        }
                    } else {
                        let cpu_radix = cpu_expander.get::<RadixCiphertext>(idx).unwrap().unwrap();
                        assert_eq!(
                            cks.decrypt_radix::<u128>(&cpu_radix),
                            expected,
                            "CPU integer {idx}"
                        );

                        for gpu_expander in &gpu_expanders {
                            let gpu_radix: CudaUnsignedRadixCiphertext =
                                gpu_expander.get(idx, &streams).unwrap().unwrap();
                            let gpu_radix = gpu_radix.to_radix_ciphertext(&streams);
                            assert_eq!(
                                cks.decrypt_radix::<u128>(&gpu_radix),
                                expected,
                                "GPU integer {idx}"
                            );
                            let max_degree = Degree::new(pke_params.message_modulus.0 - 1);
                            assert_eq!(
                                gpu_radix.blocks.len(),
                                cpu_radix.blocks.len(),
                                "GPU integer {idx}"
                            );
                            for (block_idx, (block, cpu_block)) in
                                gpu_radix.blocks.iter().zip(&cpu_radix.blocks).enumerate()
                            {
                                let context = format!("GPU integer {idx}, block {block_idx}");
                                assert_eq!(block.degree, max_degree, "{context}");
                                assert_eq!(block.degree, cpu_block.degree, "{context}");
                                assert_eq!(
                                    block.noise_level(),
                                    cpu_block.noise_level(),
                                    "{context}"
                                );
                            }
                        }
                    }
                }
            }
        }
    }

    /// Keys and crs shared by the tests checking that malformed lists are rejected with an error
    /// instead of a panic
    struct MalformedListTestContext {
        streams: CudaStreams,
        crs: CompactPkeCrs,
        pk: CompactPublicKey,
        pke_params: CompactPublicKeyEncryptionParameters,
        d_ksk_material: CudaKeySwitchingKeyMaterial,
        gpu_sk: CudaServerKey,
    }

    impl MalformedListTestContext {
        const METADATA: &'static [u8] = b"integer";

        fn new() -> Self {
            let ksk_params = PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
            let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
            let fhe_params: PBSParameters = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into();

            // Small enough for the lists to be split in several proven lists
            let crs_blocks_for_64_bits =
                64 / ((pke_params.message_modulus.0 * pke_params.carry_modulus.0).ilog2() as usize);
            let crs = CompactPkeCrs::from_shortint_params(
                pke_params,
                LweCiphertextCount(crs_blocks_for_64_bits),
            )
            .unwrap();

            let cks = ClientKey::new(fhe_params);
            let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
            let sk = compressed_server_key.decompress();
            let streams = CudaStreams::new_multi_gpu();
            let gpu_sk = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

            let compact_private_key = CompactPrivateKey::new(pke_params);
            let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
            let d_ksk_material =
                CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
            let pk = CompactPublicKey::new(&compact_private_key);

            Self {
                streams,
                crs,
                pk,
                pke_params,
                d_ksk_material,
                gpu_sk,
            }
        }

        fn cuda_ksk(&self) -> CudaKeySwitchingKey<'_> {
            CudaKeySwitchingKey::from_cuda_key_switching_key_material(
                &self.d_ksk_material,
                &self.gpu_sk,
            )
        }

        fn conformance_params(&self) -> IntegerProvenCompactCiphertextListConformanceParams {
            IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                self.pke_params,
                &self.crs,
            )
        }

        /// A valid packed list of two 64 bits integers
        fn proven_list(&self) -> ProvenCompactCiphertextList {
            let num_blocks = 64 / (self.pke_params.message_modulus.0.ilog2() as usize);

            CompactCiphertextList::builder(&self.pk)
                .extend_with_num_blocks([random::<u64>(), random::<u64>()].into_iter(), num_blocks)
                .build_with_proof_packed(&self.crs, Self::METADATA, ZkComputeLoad::Proof)
                .unwrap()
        }

        fn block_count(&self, list: &ProvenCompactCiphertextList) -> usize {
            DataKind::total_block_count(&list.info, self.pke_params.message_modulus).unwrap()
        }

        fn move_to_gpu(
            &self,
            list: &ProvenCompactCiphertextList,
        ) -> crate::Result<CudaProvenCompactCiphertextList> {
            CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
                list,
                &self.streams,
            )
        }
    }

    /// Strings are not supported on GPUs, but a list holding one is conformant: moving it to the
    /// GPU, or expanding it there, must fail with an error and not panic.
    #[test]
    fn test_malicious_string_proven_list() {
        let ctx = MalformedListTestContext::new();
        let mut proven_ct = ctx.proven_list();

        // Describe the very same blocks as a string, which keeps the list conformant
        let block_count = ctx.block_count(&proven_ct);
        let blocks_per_char = ctx
            .pke_params
            .message_modulus
            .num_blocks_per_ascii_char()
            .unwrap()
            .get();
        assert_eq!(block_count % blocks_per_char, 0);
        let string_kind = DataKind::String {
            n_chars: (block_count / blocks_per_char).try_into().unwrap(),
            padded: false,
        };
        let valid_infos = std::mem::replace(proven_ct.infos_mut_gpu(), vec![string_kind]);
        assert!(proven_ct.is_conformant(&ctx.conformance_params()));

        let err = ctx
            .move_to_gpu(&proven_ct)
            .err()
            .expect("a list holding a string must be rejected");
        assert!(
            err.to_string().contains("not supported on GPUs"),
            "unexpected error: {err}"
        );

        // `data_info` can still change once the list is on the GPU, expand() checks it again
        *proven_ct.infos_mut_gpu() = valid_infos;
        let mut gpu_proven_ct = ctx.move_to_gpu(&proven_ct).unwrap();
        gpu_proven_ct.d_flattened_compact_lists.data_info = vec![string_kind];

        let err = gpu_proven_ct
            .expand_without_verification(&ctx.cuda_ksk(), &ctx.streams)
            .err()
            .expect("a list holding a string must not be expanded");
        assert!(
            err.to_string().contains("not supported on GPUs"),
            "unexpected error: {err}"
        );
    }

    /// An empty list is conformant but cannot be represented on the GPU, so it is rejected with an
    /// error. The HL API handles it on its own, see its GPU empty list tests.
    #[test]
    fn test_empty_proven_list_on_gpu() {
        let ctx = MalformedListTestContext::new();

        let proven_ct = CompactCiphertextList::builder(&ctx.pk)
            .build_with_proof_packed(
                &ctx.crs,
                MalformedListTestContext::METADATA,
                ZkComputeLoad::Proof,
            )
            .unwrap();
        assert!(proven_ct.is_empty());
        assert!(proven_ct.is_conformant(&ctx.conformance_params()));

        let err = ctx
            .move_to_gpu(&proven_ct)
            .err()
            .expect("an empty list must be rejected");
        assert!(
            err.to_string()
                .contains("Cannot move an empty compact ciphertext list to the GPU"),
            "unexpected error: {err}"
        );
    }

    /// Lists where only one of the metadata or the ciphertexts is empty are not conformant, and
    /// must be rejected with an error.
    #[test]
    fn test_half_empty_proven_lists_on_gpu() {
        let ctx = MalformedListTestContext::new();

        let mut without_ciphertexts = ctx.proven_list();
        without_ciphertexts.ct_list.proved_lists.clear();

        let mut without_metadata = ctx.proven_list();
        without_metadata.infos_mut_gpu().clear();

        for proven_ct in [without_ciphertexts, without_metadata] {
            assert!(!proven_ct.is_conformant(&ctx.conformance_params()));

            let err = ctx
                .move_to_gpu(&proven_ct)
                .err()
                .expect("a half empty list must be rejected");
            assert!(
                err.to_string()
                    .contains("Cannot move an empty compact ciphertext list to the GPU"),
                "unexpected error: {err}"
            );
        }
    }

    /// The GPU expands all the compact lists of a proven list with the parameters of the first
    /// one, so lists with different parameters must be rejected.
    #[test]
    fn test_proven_lists_with_different_parameters_on_gpu() {
        use crate::core_crypto::prelude::{
            lwe_compact_ciphertext_list_size, CiphertextModulus, LweCompactCiphertextList, LweSize,
        };
        use crate::shortint::parameters::{
            AtomicPatternKind, CarryModulus, CompactCiphertextListExpansionKind, Degree,
            MessageModulus, PBSOrder,
        };

        let ctx = MalformedListTestContext::new();
        let proven_ct = ctx.proven_list();
        assert!(proven_ct.ct_list.proved_lists.len() > 1);
        assert!(ctx.move_to_gpu(&proven_ct).is_ok());

        type CompactList = crate::shortint::ciphertext::CompactCiphertextList;
        let change_ciphertext_modulus = |list: &mut CompactList| {
            list.ct_list = LweCompactCiphertextList::from_container(
                list.ct_list.as_ref().to_vec(),
                list.ct_list.lwe_size(),
                list.ct_list.lwe_ciphertext_count(),
                CiphertextModulus::try_new_power_of_2(63).unwrap(),
            );
        };
        let changes: [fn(&mut CompactList); 6] = [
            change_ciphertext_modulus,
            |list| {
                let lwe_size = list.ct_list.lwe_size().0 + 1;
                let container_len = lwe_compact_ciphertext_list_size(
                    LweSize(lwe_size).to_lwe_dimension(),
                    list.ct_list.lwe_ciphertext_count(),
                );
                list.ct_list = LweCompactCiphertextList::from_container(
                    vec![0u64; container_len],
                    LweSize(lwe_size),
                    list.ct_list.lwe_ciphertext_count(),
                    list.ct_list.ciphertext_modulus(),
                );
            },
            |list| list.degree = Degree::new(list.degree.get() - 1),
            |list| list.message_modulus = MessageModulus(2 * list.message_modulus.0),
            |list| list.carry_modulus = CarryModulus(2 * list.carry_modulus.0),
            |list| {
                list.expansion_kind = CompactCiphertextListExpansionKind::NoCasting(
                    AtomicPatternKind::Standard(PBSOrder::KeyswitchBootstrap),
                );
            },
        ];

        for (index, change) in changes.into_iter().enumerate() {
            let mut changed_ct = proven_ct.clone();
            change(&mut changed_ct.ct_list.proved_lists[1].0);

            let err = ctx
                .move_to_gpu(&changed_ct)
                .err()
                .unwrap_or_else(|| panic!("change {index} must be rejected"));
            assert!(
                err.to_string()
                    .contains("do not all have the same parameters"),
                "change {index}: unexpected error: {err}"
            );
        }

        // The same ciphertext modulus on all the lists passes the move to the GPU, but it must be
        // the modulus of the server key for the expansion
        let num_blocks = 64 / (ctx.pke_params.message_modulus.0.ilog2() as usize);
        let single_list_ct = CompactCiphertextList::builder(&ctx.pk)
            .extend_with_num_blocks(std::iter::once(random::<u64>()), num_blocks)
            .build_with_proof_packed(
                &ctx.crs,
                MalformedListTestContext::METADATA,
                ZkComputeLoad::Proof,
            )
            .unwrap();
        assert_eq!(single_list_ct.ct_list.proved_lists.len(), 1);

        for mut changed_ct in [proven_ct, single_list_ct] {
            for (list, _) in changed_ct.ct_list.proved_lists.iter_mut() {
                change_ciphertext_modulus(list);
            }

            let err = ctx
                .move_to_gpu(&changed_ct)
                .unwrap()
                .expand_without_verification(&ctx.cuda_ksk(), &ctx.streams)
                .err()
                .expect("a list with another ciphertext modulus must not be expanded");
            assert!(
                err.to_string().contains("ciphertext modulus"),
                "unexpected error: {err}"
            );
        }
    }

    /// Metadata describing another number of blocks than the list holds is not conformant. As on
    /// the CPU, the GPU expansion returns an error for it. An expander built with
    /// `CudaCompactCiphertextListExpander::new` and such metadata can still be converted to a CPU
    /// expander, with no panic and no allocation sized after the metadata.
    #[test]
    fn test_proven_list_with_inconsistent_metadata_on_gpu() {
        let ctx = MalformedListTestContext::new();
        let mut proven_ct = ctx.proven_list();
        let block_count = ctx.block_count(&proven_ct);
        let unsigned = |count: usize| DataKind::Unsigned(NonZero::new(count).unwrap());

        let mut gpu_expander = ctx
            .move_to_gpu(&proven_ct)
            .unwrap()
            .expand_without_verification(&ctx.cuda_ksk(), &ctx.streams)
            .unwrap();
        let valid_item_info = gpu_expander.blocks_info[0].clone();

        let inconsistent_infos = [
            // Fewer blocks than the list holds
            vec![unsigned(block_count / 2)],
            vec![unsigned(block_count / 2), DataKind::Boolean],
            // More blocks than the list holds
            vec![unsigned(block_count + 1)],
            vec![
                unsigned(block_count - 1),
                DataKind::Boolean,
                DataKind::Boolean,
            ],
            vec![DataKind::Boolean; 3 * block_count],
            vec![unsigned(usize::MAX)],
        ];

        for infos in inconsistent_infos {
            *proven_ct.infos_mut_gpu() = infos.clone();
            assert!(!proven_ct.is_conformant(&ctx.conformance_params()));

            let gpu_proven_ct = ctx.move_to_gpu(&proven_ct).unwrap();
            let err = gpu_proven_ct
                .expand_without_verification(&ctx.cuda_ksk(), &ctx.streams)
                .err()
                .expect("a list with inconsistent metadata must not be expanded");
            assert!(
                err.to_string().contains("its metadata describes"),
                "unexpected error: {err}"
            );

            gpu_expander.blocks_info = infos
                .iter()
                .map(|&data_kind| CudaCompactCiphertextListInfo {
                    data_kind,
                    ..valid_item_info.clone()
                })
                .collect();
            let cpu_expander = gpu_expander.to_compact_ciphertext_list_expander(&ctx.streams);
            assert_eq!(cpu_expander.len(), infos.len());
            // An item whose blocks are not all in the list must give an error. The other items
            // can give meaningless values, but no panic.
            let expanded_block_count = gpu_expander.expanded_blocks.lwe_ciphertext_count().0;
            for (index, kind) in infos.iter().enumerate() {
                let is_out_of_range =
                    DataKind::total_block_count(&infos[..=index], ctx.pke_params.message_modulus)
                        .map_or(true, |end| end > expanded_block_count);
                let is_err = if *kind == DataKind::Boolean {
                    cpu_expander.get::<BooleanBlock>(index).is_err()
                } else {
                    cpu_expander.get::<RadixCiphertext>(index).is_err()
                };
                assert!(
                    is_err || !is_out_of_range,
                    "item {index} of {infos:?} is out of range but gives no error"
                );
            }
        }
    }

    /// The GPU expansion with a casting key supports only server keys with the keyswitch then PBS
    /// order
    #[test]
    fn test_expand_with_casting_key_rejects_pbs_ks_order_on_gpu() {
        let mut ctx = MalformedListTestContext::new();
        let proven_ct = ctx.proven_list();
        let gpu_proven_ct = ctx.move_to_gpu(&proven_ct).unwrap();

        ctx.gpu_sk.pbs_order = PBSOrder::BootstrapKeyswitch;
        let ksk = ctx.cuda_ksk();

        let results = [
            gpu_proven_ct.verify_and_expand(
                &ctx.crs,
                &ctx.pk,
                MalformedListTestContext::METADATA,
                &ksk,
                &ctx.streams,
            ),
            gpu_proven_ct.expand_without_verification(&ksk, &ctx.streams),
        ];
        for result in results {
            let Err(err) = result else {
                panic!("a server key with the PBS then keyswitch order must be rejected");
            };
            assert!(
                err.to_string().contains("PBS order"),
                "unexpected error: {err}"
            );
        }
    }

    /// The CPU expander converted from a GPU expander holds every block of every item, with the
    /// info of the item it belongs to, as the CPU expander of the same list does
    #[test]
    fn test_gpu_expander_to_cpu_expander_matches_cpu_expander() {
        let ksk_params = PARAM_KEYSWITCH_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params: PBSParameters = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into();
        let metadata = b"integer";

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(64)).unwrap();
        let cks = ClientKey::new(fhe_params);
        let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
        let sk = compressed_server_key.decompress();
        let streams = CudaStreams::new_multi_gpu();
        let gpu_sk = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let d_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
        let d_ksk =
            CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sk);
        let pk = CompactPublicKey::new(&compact_private_key);

        let clear_integer = random::<u8>();
        let clear_booleans = [false, random::<bool>(), random::<bool>()];
        println!("clear_integer: {clear_integer}, clear_booleans: {clear_booleans:?}");

        // An item of several blocks followed by items of one block. The block count is odd, so
        // the packed list holds one more block than the items use.
        let proven_ct = CompactCiphertextList::builder(&pk)
            .push(clear_integer)
            .push(clear_booleans[0])
            .push(clear_booleans[1])
            .push(clear_booleans[2])
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        let cpu_expander = proven_ct
            .expand_without_verification(
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();
        let converted_expander =
            CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
                &proven_ct, &streams,
            )
            .unwrap()
            .expand_without_verification(&d_ksk, &streams)
            .unwrap()
            .to_compact_ciphertext_list_expander(&streams);

        let info_of = |block: &crate::shortint::Ciphertext| {
            (
                block.degree,
                block.noise_level(),
                block.message_modulus,
                block.carry_modulus,
                block.atomic_pattern,
            )
        };

        assert_eq!(converted_expander.len(), cpu_expander.len());
        // The unused block of the odd packed list is not kept, as on the CPU
        assert_eq!(
            converted_expander.expanded_blocks.len(),
            cpu_expander.expanded_blocks.len()
        );

        let cpu_integer: RadixCiphertext = cpu_expander.get(0).unwrap().unwrap();
        let converted_integer: RadixCiphertext = converted_expander.get(0).unwrap().unwrap();
        assert_eq!(
            converted_integer
                .blocks
                .iter()
                .map(info_of)
                .collect::<Vec<_>>(),
            cpu_integer.blocks.iter().map(info_of).collect::<Vec<_>>(),
        );
        assert_eq!(cks.decrypt_radix::<u8>(&converted_integer), clear_integer);

        for index in 1..4 {
            let cpu_boolean: BooleanBlock = cpu_expander.get(index).unwrap().unwrap();
            let converted_boolean: BooleanBlock = converted_expander.get(index).unwrap().unwrap();
            assert_eq!(info_of(&converted_boolean.0), info_of(&cpu_boolean.0));
            assert_eq!(
                cks.decrypt_bool(&converted_boolean),
                clear_booleans[index - 1]
            );
        }

        assert!(converted_expander.get::<BooleanBlock>(4).unwrap().is_none());
    }

    /// The GPU only expands packed lists, and a proven list is packed when its first inner list is
    /// packed. A first inner list with a degree of 0 is not packed, so the list is not conformant
    /// and the move to the GPU must give an error. The CPU model is
    /// `test_attack_proven_list_metadata`.
    #[test]
    fn test_proven_list_with_unpacked_first_inner_list_on_gpu() {
        use crate::shortint::ciphertext::Degree;

        let ctx = MalformedListTestContext::new();
        let mut proven_ct = ctx.proven_list();
        assert!(proven_ct.is_packed());
        assert!(proven_ct.ct_list.proved_lists.len() > 1);
        assert!(proven_ct.is_conformant(&ctx.conformance_params()));

        proven_ct.ct_list.proved_lists[0].0.degree = Degree::new(0);
        assert!(!proven_ct.is_packed());
        assert!(!proven_ct.ct_list.proved_lists[0].0.is_packed());
        assert!(proven_ct.ct_list.proved_lists[1].0.is_packed());
        assert!(!proven_ct.is_conformant(&ctx.conformance_params()));

        let err = ctx
            .move_to_gpu(&proven_ct)
            .err()
            .expect("a list whose first inner list is not packed must be rejected");
        assert!(
            err.to_string().contains("Only packed lists"),
            "unexpected error: {err}"
        );
    }

    #[test]
    #[cfg(feature = "gpu-experimental-pbs")]
    fn test_expander_length_matches_data_items() {
        // This test ensures len() returns the number of data items, not the total number of blocks.
        use crate::high_level_api::prelude::*;
        use crate::high_level_api::set_server_key;
        use crate::zk::ZkComputeLoad;

        let params = crate::shortint::parameters::PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let cpk_params =
            crate::shortint::parameters::PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let casting_params =
            crate::shortint::parameters::PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let config = crate::ConfigBuilder::with_custom_parameters(params)
            .use_dedicated_compact_public_key_parameters((cpk_params, casting_params))
            .build();

        let client_key = crate::ClientKey::generate(config);
        let compressed_server_key = crate::CompressedServerKey::new(&client_key);
        let gpu_server_key = compressed_server_key.decompress_to_gpu();

        let crs = CompactPkeCrs::from_config(config, 64).unwrap();
        let public_key = crate::CompactPublicKey::try_new(&client_key).unwrap();
        let metadata = b"TFHE-rs";

        // Create a proven compact list with 6 items (matching user's scenario)
        let m0 = true;
        let m1 = 42u8;
        let m2 = 42u8;
        let m3 = 12345u16;
        let m4 = 67890u32;
        let m5 = 1234567890u64;
        let proven_compact_list = crate::ProvenCompactCiphertextList::builder(&public_key)
            .push(m0)
            .push(m1)
            .push(m2)
            .push(m3)
            .push(m4)
            .push(m5)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Verify)
            .unwrap();

        // Set GPU server key
        set_server_key(gpu_server_key);

        // Verify and expand on GPU
        let expander = proven_compact_list
            .verify_and_expand(&crs, &public_key, metadata)
            .unwrap();

        // The expander should have length 6 (number of data items), not 66 (total blocks)
        assert_eq!(
            expander.len(),
            6,
            "Expander length should be 6 (number of data items), not the total number of blocks"
        );

        // Verify we can get the kind for all 6 items
        assert!(
            expander.get_kind_of(0).is_some(),
            "Should be able to get kind at index 0"
        );
        assert!(
            expander.get_kind_of(1).is_some(),
            "Should be able to get kind at index 1"
        );
        assert!(
            expander.get_kind_of(2).is_some(),
            "Should be able to get kind at index 2"
        );
        assert!(
            expander.get_kind_of(3).is_some(),
            "Should be able to get kind at index 3"
        );
        assert!(
            expander.get_kind_of(4).is_some(),
            "Should be able to get kind at index 4"
        );
        assert!(
            expander.get_kind_of(5).is_some(),
            "Should be able to get kind at index 5"
        );

        // Verify indices beyond the data item count return None
        assert!(
            expander.get_kind_of(6).is_none(),
            "Index 6 should return None (beyond data item count)"
        );
        assert!(
            expander.get_kind_of(65).is_none(),
            "Index 65 should return None (beyond data item count)"
        );

        // Verify we can actually retrieve the values
        let bool_val: crate::FheBool = expander.get(0).unwrap().unwrap();
        let u8_val_1: crate::FheUint8 = expander.get(1).unwrap().unwrap();
        let u8_val_2: crate::FheUint8 = expander.get(2).unwrap().unwrap();
        let u16_val: crate::FheUint16 = expander.get(3).unwrap().unwrap();
        let u32_val: crate::FheUint32 = expander.get(4).unwrap().unwrap();
        let u64_val: crate::FheUint64 = expander.get(5).unwrap().unwrap();

        // Check if we retrieve the original values after decryption
        let decrypted_m0: bool = bool_val.decrypt(&client_key);
        assert_eq!(decrypted_m0, m0);
        let decrypted_m1: u8 = u8_val_1.decrypt(&client_key);
        assert_eq!(decrypted_m1, m1);
        let decrypted_m2: u8 = u8_val_2.decrypt(&client_key);
        assert_eq!(decrypted_m2, m2);
        let decrypted_m3: u16 = u16_val.decrypt(&client_key);
        assert_eq!(decrypted_m3, m3);
        let decrypted_m4: u32 = u32_val.decrypt(&client_key);
        assert_eq!(decrypted_m4, m4);
        let decrypted_m5: u64 = u64_val.decrypt(&client_key);
        assert_eq!(decrypted_m5, m5);
    }
}
