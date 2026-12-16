use crate::high_level_api::prelude::*;
use crate::high_level_api::{
    CompactPublicKey, CompressedCiphertextListBuilder, FheBool, FheInt8, FheUint64,
    ReRandomizationContext,
};
use crate::integer::block_decomposition::DecomposableInto;
use crate::integer::ciphertext::test::assert_re_randomization_properties;
use crate::integer::ciphertext::AsShortintCiphertextSlice;
use crate::integer::encryption::create_clear_radix_block_iterator;
use crate::shortint::parameters::v1_5::meta::cpu::V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
use crate::shortint::parameters::v1_6::meta::cpu::V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
use crate::shortint::parameters::MetaParameters;
use crate::{
    set_server_key, ClientKey, CompressedServerKey, ReRandomizationMode, ReRandomizationSupport,
    ServerKey,
};

/// Checks that every block of `re_randomized` is a re-randomization of the matching one of `input`,
/// which encrypts `clear`.
#[track_caller]
fn assert_radix_re_randomized<T, Clear>(cks: &ClientKey, input: &T, re_randomized: &T, clear: Clear)
where
    T: AsShortintCiphertextSlice,
    Clear: DecomposableInto<u64>,
{
    let integer_cks = &cks.key.key;
    let clears: Vec<u64> = create_clear_radix_block_iterator(
        clear,
        integer_cks.parameters().message_modulus(),
        input.as_ciphertext_slice().len(),
    )
    .collect();
    assert_re_randomization_properties(integer_cks, input, re_randomized, &clears);
}

fn execute_re_rand_test(cks: &ClientKey, cpk: &CompactPublicKey) {
    let compact_public_encryption_domain_separator = *b"TFHE_Enc";
    let rerand_domain_separator = *b"TFHE_Rrd";
    // Case where we want to compute FheUint64 + FheUint64 and re-randomize those inputs
    {
        let clear_a = rand::random::<u64>();
        let clear_b = rand::random::<u64>();
        let mut a = FheUint64::encrypt(clear_a, cks);
        let mut b = FheUint64::encrypt(clear_b, cks);

        // Simulate a 256 bits hash added as metadata
        let rand_a: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
        let rand_b: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
        a.re_randomization_metadata_mut().set_data(&rand_a);
        b.re_randomization_metadata_mut().set_data(&rand_b);

        let mut builder = CompressedCiphertextListBuilder::new();
        builder.push(a);
        builder.push(b);
        let list = builder.build().unwrap();

        let mut a: FheUint64 = list.get(0).unwrap().unwrap();
        let mut b: FheUint64 = list.get(1).unwrap().unwrap();

        assert_eq!(a.re_randomization_metadata().data(), &rand_a);
        assert_eq!(b.re_randomization_metadata().data(), &rand_b);

        // Simulate a 256 bits nonce
        let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());

        let mut re_rand_context = ReRandomizationContext::new(
            rerand_domain_separator,
            // First is the function description, second is a nonce
            [b"FheUint64+FheUint64".as_slice(), nonce.as_slice()],
            compact_public_encryption_domain_separator,
        );

        // Add ciphertexts to the context

        re_rand_context.add_ciphertext(&a);
        re_rand_context.add_ciphertext(&b);

        let mut seed_gen = re_rand_context.finalize();

        let (a_before, b_before) = (a.clone(), b.clone());

        match ServerKey::current_server_key_re_randomization_support().unwrap() {
            ReRandomizationSupport::NoSupport => {
                panic!("This test runs rerand, the current ServerKey does not support it")
            }
            ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch => {
                a.re_randomize(
                    ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
                b.re_randomize(
                    ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
            }
            ReRandomizationSupport::DerivedCPKWithoutKeySwitch => {
                a.re_randomize(
                    ReRandomizationMode::UseAvailableMode,
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
                b.re_randomize(
                    ReRandomizationMode::UseAvailableMode,
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
            }
        }

        assert!(a.re_randomization_metadata().data().is_empty());
        assert!(b.re_randomization_metadata().data().is_empty());

        assert_radix_re_randomized(
            cks,
            &a_before.into_raw_parts().0,
            &a.clone().into_raw_parts().0,
            clear_a,
        );
        assert_radix_re_randomized(
            cks,
            &b_before.into_raw_parts().0,
            &b.clone().into_raw_parts().0,
            clear_b,
        );

        let c = a + b;
        let dec: u64 = c.decrypt(cks);

        assert_eq!(clear_a.wrapping_add(clear_b), dec);
    }

    // Case where we want to compute FheInt8 + FheInt8 and re-randomize those inputs
    {
        let clear_a = rand::random::<i8>();
        let clear_b = rand::random::<i8>();
        let mut a = FheInt8::encrypt(clear_a, cks);
        let mut b = FheInt8::encrypt(clear_b, cks);

        // Simulate a 256 bits hash added as metadata
        let rand_a: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
        let rand_b: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
        a.re_randomization_metadata_mut().set_data(&rand_a);
        b.re_randomization_metadata_mut().set_data(&rand_b);

        let mut builder = CompressedCiphertextListBuilder::new();
        builder.push(a);
        builder.push(b);
        let list = builder.build().unwrap();

        let mut a: FheInt8 = list.get(0).unwrap().unwrap();
        let mut b: FheInt8 = list.get(1).unwrap().unwrap();

        assert_eq!(a.re_randomization_metadata().data(), &rand_a);
        assert_eq!(b.re_randomization_metadata().data(), &rand_b);

        // Simulate a 256 bits nonce
        let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
        let compact_public_encryption_domain_separator = *b"TFHE_Enc";

        let mut re_rand_context = ReRandomizationContext::new(
            rerand_domain_separator,
            // First is the function description, second is a nonce
            [b"FheInt8+FheInt8".as_slice(), nonce.as_slice()],
            compact_public_encryption_domain_separator,
        );

        // Add ciphertexts to the context

        re_rand_context.add_ciphertext(&a);
        re_rand_context.add_ciphertext(&b);

        let mut seed_gen = re_rand_context.finalize();

        let (a_before, b_before) = (a.clone(), b.clone());

        match ServerKey::current_server_key_re_randomization_support().unwrap() {
            ReRandomizationSupport::NoSupport => {
                panic!("This test runs rerand, the current ServerKey does not support it")
            }
            ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch => {
                a.re_randomize(
                    ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
                b.re_randomize(
                    ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
            }
            ReRandomizationSupport::DerivedCPKWithoutKeySwitch => {
                a.re_randomize(
                    ReRandomizationMode::UseAvailableMode,
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
                b.re_randomize(
                    ReRandomizationMode::UseAvailableMode,
                    seed_gen.next_seed().unwrap(),
                )
                .unwrap();
            }
        }

        assert!(a.re_randomization_metadata().data().is_empty());
        assert!(b.re_randomization_metadata().data().is_empty());

        assert_radix_re_randomized(
            cks,
            &a_before.into_raw_parts().0,
            &a.clone().into_raw_parts().0,
            clear_a,
        );
        assert_radix_re_randomized(
            cks,
            &b_before.into_raw_parts().0,
            &b.clone().into_raw_parts().0,
            clear_b,
        );

        let c = a + b;
        let dec: i8 = c.decrypt(cks);

        assert_eq!(clear_a.wrapping_add(clear_b), dec);
    }

    // Case where we want to compute FheBool && FheBool and re-randomize those inputs
    {
        for clear_a in [false, true] {
            for clear_b in [false, true] {
                let mut a = FheBool::encrypt(clear_a, cks);
                let mut b = FheBool::encrypt(clear_b, cks);

                // Simulate a 256 bits hash added as metadata
                let rand_a: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
                let rand_b: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
                a.re_randomization_metadata_mut().set_data(&rand_a);
                b.re_randomization_metadata_mut().set_data(&rand_b);

                let mut builder = CompressedCiphertextListBuilder::new();
                builder.push(a);
                builder.push(b);
                let list = builder.build().unwrap();

                let mut a: FheBool = list.get(0).unwrap().unwrap();
                let mut b: FheBool = list.get(1).unwrap().unwrap();

                assert_eq!(a.re_randomization_metadata().data(), &rand_a);
                assert_eq!(b.re_randomization_metadata().data(), &rand_b);

                // Simulate a 256 bits nonce
                let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
                let compact_public_encryption_domain_separator = *b"TFHE_Enc";

                let mut re_rand_context = ReRandomizationContext::new(
                    rerand_domain_separator,
                    // First is the function description, second is a nonce
                    [b"FheBool&FheBool".as_slice(), nonce.as_slice()],
                    compact_public_encryption_domain_separator,
                );

                // Add ciphertexts to the context
                re_rand_context.add_ciphertext(&a);
                re_rand_context.add_ciphertext(&b);

                let mut seed_gen = re_rand_context.finalize();

                let (a_before, b_before) = (a.clone(), b.clone());

                match ServerKey::current_server_key_re_randomization_support().unwrap() {
                    ReRandomizationSupport::NoSupport => {
                        panic!("This test runs rerand, the current ServerKey does not support it")
                    }
                    ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch => {
                        a.re_randomize(
                            ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                            seed_gen.next_seed().unwrap(),
                        )
                        .unwrap();
                        b.re_randomize(
                            ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                            seed_gen.next_seed().unwrap(),
                        )
                        .unwrap();
                    }
                    ReRandomizationSupport::DerivedCPKWithoutKeySwitch => {
                        a.re_randomize(
                            ReRandomizationMode::UseAvailableMode,
                            seed_gen.next_seed().unwrap(),
                        )
                        .unwrap();
                        b.re_randomize(
                            ReRandomizationMode::UseAvailableMode,
                            seed_gen.next_seed().unwrap(),
                        )
                        .unwrap();
                    }
                }

                assert!(a.re_randomization_metadata().data().is_empty());
                assert!(b.re_randomization_metadata().data().is_empty());

                crate::shortint::ciphertext::test::assert_re_randomization_properties(
                    &cks.key.key.key,
                    &a_before.into_raw_parts(),
                    &a.clone().into_raw_parts(),
                    u64::from(clear_a),
                );
                crate::shortint::ciphertext::test::assert_re_randomization_properties(
                    &cks.key.key.key,
                    &b_before.into_raw_parts(),
                    &b.clone().into_raw_parts(),
                    u64::from(clear_b),
                );

                let c = a & b;
                let dec: bool = c.decrypt(cks);

                assert_eq!(clear_a && clear_b, dec);
            }
        }
    }
}

#[cfg(feature = "zk-pok")]
mod zk {
    use super::*;
    use crate::high_level_api::keys::InternalServerKey;
    use crate::high_level_api::{FheInt64, FheUint, FheUint32, FheUintId};
    use crate::shortint::parameters::test_params::TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
    use crate::zk::{CompactPkeCrs, ZkComputeLoad, ZkVerificationOutcome};
    use crate::{Config, Device, ProvenCompactCiphertextList};

    #[test]
    fn test_compact_list_re_rand() {
        let params = TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
        let (cks, sks, cpk) = setup_re_rand_test(params);
        let cpu_sks = sks.decompress();

        execute_compact_list_re_rand(&cks, &cpk, Config::from(params), &cpu_sks, Device::Cpu);
    }

    #[cfg(feature = "gpu")]
    #[test]
    fn test_gpu_compact_list_re_rand() {
        let params = TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
        let (cks, sks, cpk) = setup_re_rand_test(params);
        let gpu_sks = sks.decompress_to_gpu();

        execute_compact_list_re_rand(&cks, &cpk, Config::from(params), &gpu_sks, Device::CudaGpu);
    }

    /// Tests the re-randomization and expansion of proven lists with `expansion_key` set:
    /// - `verify_re_randomize_and_expand`, the entry point that does the three steps.
    /// - `verify`, then `re_randomize_and_expand_without_verification` with `expansion_key` set.
    fn execute_compact_list_re_rand<K>(
        cks: &ClientKey,
        cpk: &CompactPublicKey,
        config: Config,
        expansion_key: &K,
        expected_device: Device,
    ) where
        K: Into<InternalServerKey> + Clone,
    {
        let compact_public_encryption_domain_separator = *b"TFHE_Enc";
        let rerand_domain_separator = *b"TFHE_Rrd";

        // Intentionally low so that we test when multiple lists and proofs are needed
        let crs = CompactPkeCrs::from_config(config, 32).unwrap();
        let metadata = b"rerand";

        let new_seed_gen = |compact_list: &ProvenCompactCiphertextList| {
            // Simulate a 256 bits nonce
            let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());

            let mut re_rand_context = ReRandomizationContext::new(
                rerand_domain_separator,
                [b"expand".as_slice(), nonce.as_slice()],
                compact_public_encryption_domain_separator,
            );

            // Add the compact list to the context
            re_rand_context.add_ciphertext(compact_list);

            re_rand_context.finalize()
        };

        // Case where we want to re-randomize a CompactCiphertextList containing
        // FheUint64, FheInt8, and FheBool
        {
            let clear_a = rand::random::<u64>();
            let clear_b = rand::random::<i8>();
            let clear_c = rand::random::<bool>();
            println!("verify_re_randomize_and_expand: {clear_a}, {clear_b}, {clear_c}");

            let compact_list = ProvenCompactCiphertextList::builder(cpk)
                .push(clear_a)
                .push(clear_b)
                .push(clear_c)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            let mut seed_gen = new_seed_gen(&compact_list);

            // Verify, re_randomize and expand
            set_server_key(expansion_key.clone());
            let expander = compact_list
                .verify_re_randomize_and_expand(&crs, cpk, metadata, seed_gen.next_seed().unwrap())
                .unwrap();

            let a: FheUint64 = expander.get(0).unwrap().unwrap();
            let b: FheInt8 = expander.get(1).unwrap().unwrap();
            let c: FheBool = expander.get(2).unwrap().unwrap();

            // The expansion must run on the backend of `expansion_key`
            assert_eq!(a.current_device(), expected_device);
            assert_eq!(b.current_device(), expected_device);
            assert_eq!(c.current_device(), expected_device);

            let dec_a: u64 = a.decrypt(cks);
            assert_eq!(dec_a, clear_a);
            let dec_b: i8 = b.decrypt(cks);
            assert_eq!(dec_b, clear_b);
            let dec_c: bool = c.decrypt(cks);
            assert_eq!(dec_c, clear_c);

            let not_re_randomized: FheUint64 = compact_list
                .expand_without_verification()
                .unwrap()
                .get(0)
                .unwrap()
                .unwrap();
            assert_re_randomized(&a, &not_re_randomized, cks);
        }

        // Also test verify, then re_randomize_and_expand_without_verification
        {
            let clear_a = rand::random::<u32>();
            let clear_b = rand::random::<i64>();
            let clear_c = rand::random::<bool>();
            println!(
                "verify, then re_randomize_and_expand_without_verification: \
                 {clear_a}, {clear_b}, {clear_c}"
            );

            let compact_list = ProvenCompactCiphertextList::builder(cpk)
                .push(clear_a)
                .push(clear_b)
                .push(clear_c)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Verify)
                .unwrap();

            let mut seed_gen = new_seed_gen(&compact_list);

            assert_eq!(
                compact_list.verify(&crs, cpk, metadata),
                ZkVerificationOutcome::Valid
            );

            set_server_key(expansion_key.clone());
            let expander = compact_list
                .re_randomize_and_expand_without_verification(cpk, seed_gen.next_seed().unwrap())
                .unwrap();

            let a: FheUint32 = expander.get(0).unwrap().unwrap();
            let b: FheInt64 = expander.get(1).unwrap().unwrap();
            let c: FheBool = expander.get(2).unwrap().unwrap();

            // The expansion must run on the backend of `expansion_key`
            assert_eq!(a.current_device(), expected_device);
            assert_eq!(b.current_device(), expected_device);
            assert_eq!(c.current_device(), expected_device);

            let dec_a: u32 = a.decrypt(cks);
            assert_eq!(dec_a, clear_a);
            let dec_b: i64 = b.decrypt(cks);
            assert_eq!(dec_b, clear_b);
            let dec_c: bool = c.decrypt(cks);
            assert_eq!(dec_c, clear_c);

            let not_re_randomized: FheUint32 = compact_list
                .expand_without_verification()
                .unwrap()
                .get(0)
                .unwrap()
                .unwrap();
            assert_re_randomized(&a, &not_re_randomized, cks);
        }
    }

    /// Checks that `re_randomized` and `not_re_randomized`, expanded from the same list with and
    /// without re-randomization, hold the same value in different ciphertexts
    fn assert_re_randomized<Id: FheUintId>(
        re_randomized: &FheUint<Id>,
        not_re_randomized: &FheUint<Id>,
        cks: &ClientKey,
    ) where
        FheUint<Id>: FheDecrypt<u64>,
    {
        let re_randomized_value: u64 = re_randomized.decrypt(cks);
        let not_re_randomized_value: u64 = not_re_randomized.decrypt(cks);
        assert_eq!(re_randomized_value, not_re_randomized_value);

        let re_randomized_blocks = re_randomized.ciphertext.on_cpu();
        let not_re_randomized_blocks = not_re_randomized.ciphertext.on_cpu();
        assert_eq!(
            re_randomized_blocks.blocks.len(),
            not_re_randomized_blocks.blocks.len()
        );
        // The re-randomization adds a fresh encryption of zero to each LWE ciphertext of the list,
        // which changes the bodies of the expanded blocks
        assert_eq!(
            re_randomized_blocks
                .blocks
                .iter()
                .zip(not_re_randomized_blocks.blocks.iter())
                .position(|(re_randomized_block, not_re_randomized_block)| {
                    re_randomized_block.ct.get_body().data
                        == not_re_randomized_block.ct.get_body().data
                }),
            None,
            "a block (index in left) of the expansion with re-randomization has the same LWE body \
             as the same block of the expansion without re-randomization"
        );
    }
}

pub(crate) fn setup_re_rand_test(
    mut params: MetaParameters,
) -> (crate::ClientKey, CompressedServerKey, CompactPublicKey) {
    // we don't use noise squashing
    params.noise_squashing_parameters = None;

    let cks = crate::ClientKey::generate(params);
    let sks = cks.generate_compressed_server_key();
    let cpk = CompactPublicKey::new(&cks);

    (cks, sks, cpk)
}

#[test]
fn test_legacy_re_rand() {
    let params = V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
    let (cks, sks, cpk) = setup_re_rand_test(params);

    set_server_key(sks.decompress());

    execute_re_rand_test(&cks, &cpk);
}

#[test]
fn test_re_rand() {
    let params = V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
    let (cks, sks, cpk) = setup_re_rand_test(params);

    set_server_key(sks.decompress());

    execute_re_rand_test(&cks, &cpk);
}

#[cfg(feature = "gpu")]
mod gpu {
    use super::*;
    use crate::shortint::parameters::v1_5::meta::cpu::V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
    #[cfg(feature = "gpu-experimental-pbs")]
    use crate::shortint::parameters::v1_5::meta::gpu::V1_5_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
    use crate::shortint::parameters::v1_6::meta::cpu::V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
    #[cfg(feature = "gpu-experimental-pbs")]
    use crate::shortint::parameters::v1_6::meta::gpu::V1_6_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;

    fn gpu_legacy_re_rand_for_param(params: MetaParameters) {
        let (cks, sks, cpk) = setup_re_rand_test(params);

        set_server_key(sks.decompress_to_gpu());

        execute_re_rand_test(&cks, &cpk);
    }

    #[test]
    fn test_gpu_legacy_re_rand() {
        gpu_legacy_re_rand_for_param(V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128);
    }

    #[cfg(feature = "gpu-experimental-pbs")]
    #[test]
    fn test_gpu_legacy_re_rand_multibit() {
        gpu_legacy_re_rand_for_param(
            V1_5_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128,
        );
    }

    #[test]
    fn test_gpu_re_rand() {
        gpu_legacy_re_rand_for_param(V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128);
    }

    #[cfg(feature = "gpu-experimental-pbs")]
    #[test]
    fn test_gpu_re_rand_multibit() {
        gpu_legacy_re_rand_for_param(
            V1_6_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128,
        );
    }
}
