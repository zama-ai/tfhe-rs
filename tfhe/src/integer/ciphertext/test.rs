use crate::integer::ciphertext::compressed_ciphertext_list::*;
use crate::integer::ciphertext::{
    AsShortintCiphertextSlice, ReRandomizationContext, ReRandomizationKey,
};
use crate::integer::client_key::ClientKey;
use crate::integer::encryption::create_clear_radix_block_iterator;
use crate::integer::key_switching_key::{KeySwitchingKeyBuildHelper, KeySwitchingKeyMaterial};
use crate::integer::{
    gen_keys, BooleanBlock, CompactPrivateKey, CompactPublicKey, RadixCiphertext,
    SignedRadixCiphertext,
};
use crate::shortint::parameters::test_params::{
    TEST_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
};
use crate::shortint::parameters::{
    CompactPublicKeyEncryptionParameters, CompressionParameters, ReRandomizationParameters,
};
use crate::shortint::AtomicPatternParameters;
use itertools::Itertools;
use rand::Rng;

const NB_TESTS: usize = 10;
const NUM_BLOCKS: usize = 32;

/// Checks that every block of `re_randomized` is a re-randomization of the matching one of `input`.
#[track_caller]
pub(crate) fn assert_re_randomization_properties<T: AsShortintCiphertextSlice>(
    client_key: &ClientKey,
    input: &T,
    re_randomized: &T,
    clears: &[u64],
) {
    let re_randomized_blocks = re_randomized.as_ciphertext_slice();
    let input_blocks = input.as_ciphertext_slice();

    assert_eq!(re_randomized_blocks.len(), input_blocks.len());
    for ((re_randomized_block, input_block), &clear) in
        re_randomized_blocks.iter().zip(input_blocks).zip(clears)
    {
        crate::shortint::ciphertext::test::assert_re_randomization_properties(
            &client_key.key,
            input_block,
            re_randomized_block,
            clear,
        );
    }
}

#[test]
fn test_ciphertext_re_randomization_after_compression_with_dedicated_cpk() {
    let params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    let comp_params = TEST_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    let cpk_params = TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2;
    let rerand_ksk_params = TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

    let rerand_params =
        ReRandomizationParameters::LegacyDedicatedCPKWithKeySwitch { rerand_ksk_params };

    test_ciphertext_re_randomization_after_compression_impl(
        params.into(),
        comp_params,
        Some(cpk_params),
        rerand_params,
    );
}

#[test]
fn test_ciphertext_re_randomization_after_compression_with_derived_cpk() {
    let params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    let comp_params = TEST_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    let rerand_params = ReRandomizationParameters::DerivedCPKWithoutKeySwitch;

    test_ciphertext_re_randomization_after_compression_impl(
        params.into(),
        comp_params,
        None,
        rerand_params,
    );
}

fn test_ciphertext_re_randomization_after_compression_impl(
    params: AtomicPatternParameters,
    comp_params: CompressionParameters,
    cpk_params: Option<CompactPublicKeyEncryptionParameters>,
    rerand_params: ReRandomizationParameters,
) {
    let (cks, sks) = gen_keys::<AtomicPatternParameters>(params);

    let private_compression_key = cks.new_compression_private_key(comp_params);

    let (compression_key, decompression_key) =
        cks.new_compression_decompression_keys(&private_compression_key);

    let cpk;
    let rerand_ksk: KeySwitchingKeyMaterial;
    let re_randomization_key = match (cpk_params, rerand_params) {
        (
            Some(cpk_params),
            ReRandomizationParameters::LegacyDedicatedCPKWithKeySwitch { rerand_ksk_params },
        ) => {
            let dedicated_compact_private_key = CompactPrivateKey::new(cpk_params);
            cpk = CompactPublicKey::new(&dedicated_compact_private_key);
            rerand_ksk = KeySwitchingKeyBuildHelper::new(
                (&dedicated_compact_private_key, None),
                (&cks, &sks),
                rerand_ksk_params,
            )
            .into();
            ReRandomizationKey::LegacyDedicatedCPK {
                cpk: &cpk,
                ksk: rerand_ksk.as_view(),
            }
        }
        // For this test we use the cks directly which is instantiated from the compute
        // params, we need the secret key to be the same otherwise we would have
        // inconsistencies in the encryptions being used
        (None, ReRandomizationParameters::DerivedCPKWithoutKeySwitch) => {
            let derived_compact_private_key: CompactPrivateKey<&[u64]> = (&cks).try_into().unwrap();
            cpk = CompactPublicKey::new(&derived_compact_private_key);
            ReRandomizationKey::DerivedCPKWithoutKeySwitch { cpk: &cpk }
        }
        _ => panic!("Inconsistent rerand test setup"),
    };

    let rerand_domain_separator = *b"TFHE_Rrd";
    let compact_public_encryption_domain_separator = *b"TFHE_Enc";
    let metadata = b"lol".as_slice();

    let mut rng = rand::thread_rng();

    let message_modulus = cks.parameters().message_modulus();
    let message_modulus_u128: u128 = message_modulus.0.into();

    // Unsigned
    let modulus = message_modulus_u128.pow(NUM_BLOCKS as u32);
    for _ in 0..NB_TESTS {
        let message = rng.gen::<u128>() % modulus;

        let clear_radix_blocks: Vec<_> =
            create_clear_radix_block_iterator(message, message_modulus, NUM_BLOCKS).collect();

        let ct = cks.encrypt_radix(message, NUM_BLOCKS);

        let mut builder = CompressedCiphertextListBuilder::new();

        builder.push(ct);

        let compressed = builder.build(&compression_key);

        let decompressed: RadixCiphertext = compressed.get(0, &decompression_key).unwrap().unwrap();

        let mut re_randomizer_context = ReRandomizationContext::new(
            rerand_domain_separator,
            [metadata],
            compact_public_encryption_domain_separator,
        );

        re_randomizer_context.add_ciphertext(&decompressed);

        let mut seed_gen = re_randomizer_context.finalize();

        let mut re_randomized = decompressed.clone();
        re_randomized
            .re_randomize(re_randomization_key, &sks, seed_gen.next_seed().unwrap())
            .unwrap();

        assert_re_randomization_properties(
            &cks,
            &decompressed,
            &re_randomized,
            &clear_radix_blocks,
        );

        let decrypted: u128 = cks.decrypt_radix(&re_randomized);
        assert_eq!(decrypted, message);
    }

    // Signed
    let modulus = message_modulus_u128.pow((NUM_BLOCKS - 1) as u32) as i128;
    for _ in 0..NB_TESTS {
        let message = rng.gen::<i128>() % modulus;

        let clear_radix_blocks: Vec<_> =
            create_clear_radix_block_iterator(message, message_modulus, NUM_BLOCKS).collect();

        let ct = cks.encrypt_signed_radix(message, NUM_BLOCKS);

        let mut builder = CompressedCiphertextListBuilder::new();

        builder.push(ct);

        let compressed = builder.build(&compression_key);

        let decompressed: SignedRadixCiphertext =
            compressed.get(0, &decompression_key).unwrap().unwrap();

        let mut re_randomizer_context = ReRandomizationContext::new(
            rerand_domain_separator,
            [metadata],
            compact_public_encryption_domain_separator,
        );

        re_randomizer_context.add_ciphertext(&decompressed);

        let mut seed_gen = re_randomizer_context.finalize();

        let mut re_randomized = decompressed.clone();
        re_randomized
            .re_randomize(re_randomization_key, &sks, seed_gen.next_seed().unwrap())
            .unwrap();

        assert_re_randomization_properties(
            &cks,
            &decompressed,
            &re_randomized,
            &clear_radix_blocks,
        );

        let decrypted: i128 = cks.decrypt_signed_radix(&re_randomized);
        assert_eq!(decrypted, message);
    }

    // Boolean
    for _ in 0..NB_TESTS {
        let messages = [false, true];

        let cts = messages
            .iter()
            .map(|message| cks.encrypt_bool(*message))
            .collect_vec();

        let mut builder = CompressedCiphertextListBuilder::new();

        builder.extend(cts.into_iter());

        let compressed = builder.build(&compression_key);

        for (i, message) in messages.iter().enumerate() {
            let decompressed: BooleanBlock =
                compressed.get(i, &decompression_key).unwrap().unwrap();

            let clear = u64::from(*message);

            let mut re_randomizer_context = ReRandomizationContext::new(
                rerand_domain_separator,
                [metadata],
                compact_public_encryption_domain_separator,
            );

            re_randomizer_context.add_ciphertext(&decompressed);

            let mut seed_gen = re_randomizer_context.finalize();

            let mut re_randomized = decompressed.clone();
            re_randomized
                .re_randomize(re_randomization_key, &sks, seed_gen.next_seed().unwrap())
                .unwrap();

            assert_re_randomization_properties(
                &cks,
                &decompressed,
                &re_randomized,
                core::slice::from_ref(&clear),
            );

            let decrypted = cks.decrypt_bool(&re_randomized);
            assert_eq!(decrypted, *message);
        }
    }
}

#[cfg(feature = "zk-pok")]
mod zk {
    use crate::core_crypto::prelude::LweCiphertextCount;
    use crate::integer::ciphertext::{ProvenCompactCiphertextList, ReRandomizationContext};
    use crate::integer::key_switching_key::KeySwitchingKey;
    use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
    use crate::integer::{
        BooleanBlock, ClientKey, CompactPrivateKey, CompactPublicKey, RadixCiphertext, ServerKey,
        SignedRadixCiphertext,
    };
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
    };
    use crate::zk::{CompactPkeCrs, ZkComputeLoad};
    use rand::Rng;

    #[test]
    fn test_proven_compact_ciphertext_list_re_randomization() {
        let pke_params = TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2;
        let ksk_params = TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let num_blocks = 4usize;
        let metadata = *b"test";
        let rerand_domain_separator = *b"TFHE_Rrd";
        let compact_public_encryption_domain_separator = *b"TFHE_Enc";

        let cks = ClientKey::new(fhe_params);
        let sks = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sks), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(512)).unwrap();

        let mut rng = rand::thread_rng();
        let message_modulus = pke_params.message_modulus.0 as u128;

        // Unsigned
        {
            let modulus = message_modulus.pow(num_blocks as u32);
            let message = rng.gen::<u128>() % modulus;

            let mut builder = ProvenCompactCiphertextList::builder(&pk);
            builder.push_with_num_blocks(message, num_blocks);

            let proven_ct = builder
                .build_with_proof_packed(&crs, &metadata, ZkComputeLoad::Proof)
                .unwrap();

            let mut re_rand_context = ReRandomizationContext::new(
                rerand_domain_separator,
                [metadata.as_slice()],
                compact_public_encryption_domain_separator,
            );

            re_rand_context.add_proven_ciphertext_list(&proven_ct);

            let mut seed_gen = re_rand_context.finalize();

            let mut re_randomized = proven_ct.clone();
            re_randomized
                .re_randomize(&pk, seed_gen.next_seed().unwrap())
                .unwrap();

            assert!(proven_ct != re_randomized);

            let expander = re_randomized
                .expand_without_verification(
                    IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(
                        ksk.as_view(),
                    ),
                )
                .unwrap();

            let expanded: RadixCiphertext = expander.get(0).unwrap().unwrap();
            let decrypted: u128 = cks.decrypt_radix(&expanded);
            assert_eq!(decrypted, message);
        }

        // Signed
        {
            let modulus = message_modulus.pow((num_blocks - 1) as u32) as i128;
            let message = rng.gen::<i128>() % modulus;

            let mut builder = ProvenCompactCiphertextList::builder(&pk);
            builder.push_with_num_blocks(message, num_blocks);

            let proven_ct = builder
                .build_with_proof_packed(&crs, &metadata, ZkComputeLoad::Proof)
                .unwrap();

            let mut re_rand_context = ReRandomizationContext::new(
                rerand_domain_separator,
                [metadata.as_slice()],
                compact_public_encryption_domain_separator,
            );

            re_rand_context.add_proven_ciphertext_list(&proven_ct);

            let mut seed_gen = re_rand_context.finalize();

            let mut re_randomized = proven_ct.clone();
            re_randomized
                .re_randomize(&pk, seed_gen.next_seed().unwrap())
                .unwrap();

            assert!(proven_ct != re_randomized);

            let expander = re_randomized
                .expand_without_verification(
                    IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(
                        ksk.as_view(),
                    ),
                )
                .unwrap();

            let expanded: SignedRadixCiphertext = expander.get(0).unwrap().unwrap();
            let decrypted: i128 = cks.decrypt_signed_radix(&expanded);
            assert_eq!(decrypted, message);
        }

        // Boolean
        {
            for message in [false, true] {
                let mut builder = ProvenCompactCiphertextList::builder(&pk);
                builder.push(message);

                let proven_ct = builder
                    .build_with_proof_packed(&crs, &metadata, ZkComputeLoad::Proof)
                    .unwrap();

                let mut re_rand_context = ReRandomizationContext::new(
                    rerand_domain_separator,
                    [metadata.as_slice()],
                    compact_public_encryption_domain_separator,
                );

                re_rand_context.add_proven_ciphertext_list(&proven_ct);

                let mut seed_gen = re_rand_context.finalize();

                let mut re_randomized = proven_ct.clone();
                re_randomized
                    .re_randomize(&pk, seed_gen.next_seed().unwrap())
                    .unwrap();

                assert!(proven_ct != re_randomized);

                let expander = re_randomized
                    .expand_without_verification(
                        IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(
                            ksk.as_view(),
                        ),
                    )
                    .unwrap();

                let expanded: BooleanBlock = expander.get(0).unwrap().unwrap();
                let decrypted = cks.decrypt_bool(&expanded);
                assert_eq!(decrypted, message);
            }
        }
    }

    /// This test runs with a casting key to the small key and with a casting key to the big key.
    #[cfg(feature = "gpu")]
    #[test]
    fn test_proven_compact_ciphertext_list_re_rand_cpu_gpu_compatibility() {
        use crate::shortint::parameters::test_params::{
            TEST_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            TEST_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
        };

        for (pke_params, ksk_params) in [
            (
                TEST_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
                TEST_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
            (
                TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2,
                TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
        ] {
            proven_compact_ciphertext_list_re_rand_cpu_gpu_compatibility(pke_params, ksk_params);
        }
    }

    /// A proven list re-randomized on the CPU and on the GPU with the same seed gives the same
    /// list. On the GPU, the expansions without re-randomization, with re-randomization, and
    /// with verification and re-randomization decrypt to the input values and give blocks with
    /// the degree of a fresh encryption and the nominal noise level.
    #[cfg(feature = "gpu")]
    fn proven_compact_ciphertext_list_re_rand_cpu_gpu_compatibility(
        pke_params: crate::shortint::parameters::CompactPublicKeyEncryptionParameters,
        ksk_params: crate::shortint::parameters::ShortintKeySwitchingParameters,
    ) {
        use crate::core_crypto::gpu::CudaStreams;
        use crate::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
        use crate::integer::gpu::ciphertext::{
            CudaSignedRadixCiphertext, CudaUnsignedRadixCiphertext,
        };
        use crate::integer::gpu::key_switching_key::{
            CudaKeySwitchingKey, CudaKeySwitchingKeyMaterial,
        };
        use crate::integer::gpu::zk::CudaProvenCompactCiphertextList;
        use crate::integer::gpu::CudaServerKey;
        use crate::integer::CompressedServerKey;
        use crate::shortint::ciphertext::{Degree, NoiseLevel};

        let fhe_params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let compact_private_key = CompactPrivateKey::new(pke_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let compact_public_encryption_domain_separator = *b"TFHE_Enc";
        let rerand_domain_separator = *b"TFHE_Rrd";

        // Intentionally low so that we test when multiple lists and proofs are needed
        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(8)).unwrap();
        let metadata = b"rerand";

        let clear_a = rand::random::<u64>();
        let clear_b = rand::random::<i8>();

        let proven_ct = ProvenCompactCiphertextList::builder(&pk)
            .push(clear_a)
            .push(clear_b)
            .push(false)
            .push(true)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        // Clone the list so both CPU and GPU start from the same state
        let mut cpu_list = proven_ct.clone();

        // Simulate a 256 bits nonce
        let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());

        // A seed can only be used once, so each call makes a new one from the same context inputs
        let seed = || {
            let mut ctx = ReRandomizationContext::new(
                rerand_domain_separator,
                [b"expand".as_slice(), nonce.as_slice()],
                compact_public_encryption_domain_separator,
            );
            ctx.add_proven_ciphertext_list(&proven_ct);
            ctx.finalize().next_seed().unwrap()
        };

        // Re-randomize on CPU
        cpu_list.re_randomize(&pk, seed()).unwrap();

        // Re-randomize on GPU
        let streams = CudaStreams::new_multi_gpu();
        let gpu_input = CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list(
            &proven_ct, &streams,
        )
        .unwrap();
        let mut gpu_list = gpu_input.duplicate(&streams);
        gpu_list.re_randomize(&pk, seed(), &streams).unwrap();

        // Read ciphertext data back from GPU and reconstruct an integer proven list
        let gpu_compact_lists = gpu_list
            .d_flattened_compact_lists
            .to_vec_shortint_compact_ciphertext_list(&streams)
            .unwrap();

        let gpu_proved_lists: Vec<_> = gpu_compact_lists
            .into_iter()
            .zip(gpu_list.h_proved_lists.ct_list.proved_lists.iter())
            .map(|(ct, (_, proof))| (ct, proof.clone()))
            .collect();

        let gpu_on_cpu = ProvenCompactCiphertextList {
            ct_list: crate::shortint::ciphertext::ProvenCompactCiphertextList {
                proved_lists: gpu_proved_lists,
            },
            info: gpu_list.h_proved_lists.info.clone(),
        };

        assert!(cpu_list == gpu_on_cpu);

        // Expand the two re-randomized lists and decrypt them
        let cks = ClientKey::new(fhe_params);
        let compressed_sks = CompressedServerKey::new_radix_compressed_server_key(&cks);
        let sks = compressed_sks.decompress();
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sks), ksk_params);
        let gpu_sks = CudaServerKey::decompress_from_cpu(&compressed_sks, &streams);
        let d_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
        let d_ksk =
            CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sks);

        let cpu_expander = cpu_list
            .expand_without_verification(
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();
        let a: RadixCiphertext = cpu_expander.get(0).unwrap().unwrap();
        let b: SignedRadixCiphertext = cpu_expander.get(1).unwrap().unwrap();
        let c: BooleanBlock = cpu_expander.get(2).unwrap().unwrap();
        let d: BooleanBlock = cpu_expander.get(3).unwrap().unwrap();
        assert_eq!(cks.decrypt_radix::<u64>(&a), clear_a, "CPU");
        assert_eq!(cks.decrypt_signed_radix::<i8>(&b), clear_b, "CPU");
        assert!(!cks.decrypt_bool(&c), "CPU");
        assert!(cks.decrypt_bool(&d), "CPU");
        assert!(cpu_expander.get::<BooleanBlock>(4).unwrap().is_none());

        let gpu_expanders = [
            gpu_input
                .expand_without_verification(&d_ksk, &streams)
                .unwrap(),
            gpu_input
                .re_randomize_and_expand_without_verification(&d_ksk, &pk, seed(), &streams)
                .unwrap(),
            gpu_input
                .verify_re_randomize_and_expand(&crs, &pk, metadata, &d_ksk, seed(), &streams)
                .unwrap(),
            gpu_list
                .expand_without_verification(&d_ksk, &streams)
                .unwrap(),
        ];

        // For each GPU expansion, the blocks of each item with the degree of a fresh encryption
        let integer_degree = Degree::new(fhe_params.message_modulus.0 - 1);
        let expanded_blocks = gpu_expanders.map(|expander| {
            assert_eq!(expander.len(), 4);
            let a: CudaUnsignedRadixCiphertext = expander.get(0, &streams).unwrap().unwrap();
            let b: CudaSignedRadixCiphertext = expander.get(1, &streams).unwrap().unwrap();
            let c: CudaBooleanBlock = expander.get(2, &streams).unwrap().unwrap();
            let d: CudaBooleanBlock = expander.get(3, &streams).unwrap().unwrap();
            assert!(expander
                .get::<CudaBooleanBlock>(4, &streams)
                .unwrap()
                .is_none());
            let a = a.to_radix_ciphertext(&streams);
            let b = b.to_signed_radix_ciphertext(&streams);
            let c = c.to_boolean_block(&streams);
            let d = d.to_boolean_block(&streams);
            assert_eq!(cks.decrypt_radix::<u64>(&a), clear_a, "GPU");
            assert_eq!(cks.decrypt_signed_radix::<i8>(&b), clear_b, "GPU");
            assert!(!cks.decrypt_bool(&c), "GPU");
            assert!(cks.decrypt_bool(&d), "GPU");
            [
                (a.blocks, integer_degree),
                (b.blocks, integer_degree),
                (vec![c.0], Degree::new(1)),
                (vec![d.0], Degree::new(1)),
            ]
        });

        for (expansion_idx, items) in expanded_blocks.iter().enumerate() {
            for (item_idx, (blocks, expected_degree)) in items.iter().enumerate() {
                for (block_idx, block) in blocks.iter().enumerate() {
                    let context =
                        format!("expansion {expansion_idx}, item {item_idx}, block {block_idx}");
                    assert_eq!(block.degree, *expected_degree, "degree, {context}");
                    assert_eq!(
                        block.noise_level(),
                        NoiseLevel::NOMINAL,
                        "noise level, {context}"
                    );
                }
            }
        }

        // The re-randomized expansions use the same seed, so they are equal, and each of their
        // blocks is different from the block of the expansion without re-randomization
        let [not_re_randomized, re_randomized, verified_re_randomized, re_randomized_before_expand] =
            expanded_blocks.map(|items| {
                items
                    .into_iter()
                    .flat_map(|(blocks, _)| blocks.into_iter().map(|block| block.ct))
                    .collect::<Vec<_>>()
            });
        assert_eq!(re_randomized, verified_re_randomized);
        assert_eq!(re_randomized, re_randomized_before_expand);
        assert_eq!(re_randomized.len(), not_re_randomized.len());
        for (block_idx, (block, other)) in re_randomized.iter().zip(&not_re_randomized).enumerate()
        {
            assert_ne!(block, other, "block {block_idx}");
        }
    }
}
