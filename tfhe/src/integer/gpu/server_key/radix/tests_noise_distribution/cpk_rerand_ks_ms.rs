use super::utils::noise_simulation::{CudaDynLwe, CudaSideResources};
use crate::core_crypto::commons::math::random::XofSeed;
use crate::core_crypto::commons::noise_formulas::noise_simulation::traits::lwe_programmable_bootstrap::AllocateLweBootstrapResult;
use crate::core_crypto::commons::parameters::{
    CiphertextModulusLog, DynamicDistribution, LweCiphertextCount, PlaintextCount,
};
use crate::core_crypto::commons::traits::contiguous_entity_container::ContiguousEntityContainer;
use crate::core_crypto::entities::{
    Cleartext, LweCiphertextOwned, LweCompactCiphertextList, PlaintextList,
};
use crate::core_crypto::gpu::glwe_ciphertext_list::CudaGlweCiphertextList;
use crate::core_crypto::gpu::lwe_ciphertext_list::CudaLweCiphertextList;
use crate::core_crypto::gpu::CudaStreams;
use crate::integer::ciphertext::DataKind;
use crate::integer::gpu::ciphertext::compact_list::CudaFlattenedVecCompactCiphertextList;
use crate::integer::gpu::ciphertext::info::CudaBlockInfo;
use crate::integer::gpu::key_switching_key::{CudaKeySwitchingKey, CudaKeySwitchingKeyMaterial};
use crate::integer::gpu::server_key::radix::tests_noise_distribution::utils::key_switching_test_utils::new_key_switching_key_for_pfail_test;
use crate::integer::gpu::server_key::radix::tests_unsigned::create_gpu_parameterized_stringified_test;
use crate::integer::gpu::server_key::radix::CudaUnsignedRadixCiphertext;
use crate::integer::gpu::CudaServerKey;
use crate::integer::key_switching_key::KeySwitchingKey;
use crate::integer::{ClientKey, CompactPrivateKey, CompactPublicKey, CompressedServerKey};
use crate::shortint::ciphertext::{Degree, ReRandomizationSeed};
use crate::shortint::parameters::test_params::{
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
};
use crate::shortint::parameters::{
    AtomicPatternParameters, CarryModulus, CompactCiphertextListExpansionKind,
    CompactPublicKeyEncryptionParameters, MetaParameters, NoiseLevel,
    ShortintKeySwitchingParameters,
};
use crate::shortint::server_key::tests::noise_distribution::cpk_rerand_ks_ms::{
    cpk_rerand_ks_any_ms, encrypt_lwe_compact_ciphertext_list_with_compact_public_key_worst_case,
};
use crate::shortint::server_key::tests::noise_distribution::utils::noise_simulation::{
    DynLwe, DynLweSecretKeyView, DynModSwitchedLwe, NoiseSimulationLwe,
    NoiseSimulationLweKeyswitchKey, NoiseSimulationModulusSwitchConfig,
};
use crate::shortint::server_key::tests::noise_distribution::utils::to_json::{
    TestJsonRecorder, TestKind,
};
use crate::shortint::server_key::tests::noise_distribution::utils::{
    mean_and_variance_check, noise_check, normality_check, pfail_check,
    update_ap_params_for_pfail, DecryptionAndNoiseResult, NoiseSample, PfailTestMeta,
    PfailTestResult,
};
use crate::shortint::server_key::tests::noise_distribution::{
    should_run_short_pfail_tests_debug, should_use_single_key_debug,
};
use crate::this_function_name;
use crate::GpuIndex;
use rayon::prelude::*;
use std::num::NonZeroUsize;

fn cuda_block_info(params: AtomicPatternParameters) -> CudaBlockInfo {
    CudaBlockInfo {
        degree: Degree::new(params.message_modulus().0 - 1),
        message_modulus: params.message_modulus(),
        carry_modulus: params.carry_modulus(),
        atomic_pattern: params.atomic_pattern(),
        noise_level: NoiseLevel::NOMINAL,
    }
}

fn upload_dyn_lwe(lwe: &DynLwe, streams: &CudaStreams) -> CudaDynLwe {
    CudaDynLwe::U64(CudaLweCiphertextList::from_lwe_ciphertext(
        &lwe.as_lwe_64(),
        streams,
    ))
}

/// Encrypts `msg` with the compact public key, expands it without casting and moves it to the GPU.
///
/// The expansion is done on the CPU as the GPU one requires the list moduli to match the server
/// key ones, which the pfail test changes. Without casting the expansion only unpacks the LWEs so
/// it does not change the noise, the GPU expansion is checked by
/// sanity_check_encrypt_cpk_rerand_ks_ms_pbs_gpu.
fn encrypt_expand_and_upload(
    cpk: &CompactPublicKey,
    msg: u64,
    streams: &CudaStreams,
) -> CudaDynLwe {
    let compact_list = cpk
        .key
        .encrypt_iter_with_modulus(core::iter::once(msg), cpk.key.parameters.message_modulus.0);
    let mut expanded = compact_list.expand_without_casting().unwrap();
    assert_eq!(expanded.len(), 1);

    upload_dyn_lwe(&DynLwe::U64(expanded.pop().unwrap().ct), streams)
}

/// Runs [`cpk_rerand_ks_any_ms`] on the GPU and returns the result of each step on the CPU.
#[allow(clippy::type_complexity)]
fn cpk_rerand_ks_any_ms_gpu(
    input: CudaDynLwe,
    input_zero_rerand: CudaDynLwe,
    cuda_ksk: &CudaKeySwitchingKey<'_>,
    modulus_switch_config: NoiseSimulationModulusSwitchConfig<&CudaServerKey>,
    br_input_modulus_log: CiphertextModulusLog,
    side_resources: &mut CudaSideResources,
) -> ((DynLwe, DynLwe), DynLwe, DynLwe, DynLwe, DynModSwitchedLwe) {
    let ((input, input_zero_rerand), after_rerand, after_ks_ds, after_drift, after_ms) =
        cpk_rerand_ks_any_ms(
            input,
            input_zero_rerand,
            cuda_ksk,
            modulus_switch_config,
            br_input_modulus_log,
            side_resources,
        );

    let streams = &side_resources.streams;
    let before_ms = after_drift.as_ref().unwrap_or(&after_ks_ds);

    (
        (
            DynLwe::U64(input.as_ct_64_cpu(streams)),
            DynLwe::U64(input_zero_rerand.as_ct_64_cpu(streams)),
        ),
        DynLwe::U64(after_rerand.as_ct_64_cpu(streams)),
        DynLwe::U64(after_ks_ds.as_ct_64_cpu(streams)),
        DynLwe::U64(before_ms.as_ct_64_cpu(streams)),
        after_ms.as_dyn_mod_switched_lwe_cpu(side_resources, br_input_modulus_log),
    )
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::type_complexity)]
fn cpk_rerand_ks_any_ms_inner_helper_gpu(
    params: AtomicPatternParameters,
    cpk_params: CompactPublicKeyEncryptionParameters,
    ksk_ds_params: ShortintKeySwitchingParameters,
    single_cpk_private_key: &CompactPrivateKey<Vec<u64>>,
    single_cpk: &CompactPublicKey,
    single_cuda_ksk: &CudaKeySwitchingKey<'_>,
    single_cks: &ClientKey,
    single_cuda_sks: &CudaServerKey,
    msg: u64,
    br_input_modulus_log: CiphertextModulusLog,
    streams: &CudaStreams,
) -> (
    (DecryptionAndNoiseResult, DecryptionAndNoiseResult),
    DecryptionAndNoiseResult,
    DecryptionAndNoiseResult,
    DecryptionAndNoiseResult,
    DecryptionAndNoiseResult,
) {
    // Build the side-resources up front and run the WHOLE task on the caller's per-thread stream.
    // See br_dp_ks_ms.rs for the full rationale; we borrow the caller's stream instead of cloning.
    let mut cuda_side_resources =
        CudaSideResources::new_borrowing(single_cuda_sks, streams, cuda_block_info(params));
    let streams = &cuda_side_resources.streams;

    let thread_cpk_private_key;
    let thread_cpk;
    let thread_cuda_ksk;
    let thread_cks;
    let thread_sks;
    let thread_cuda_sks;
    let thread_cuda_ksk_material;
    let (cpk_private_key, cpk, cuda_ksk, cks, cuda_sks) = if should_use_single_key_debug() {
        (
            single_cpk_private_key,
            single_cpk,
            single_cuda_ksk,
            single_cks,
            single_cuda_sks,
        )
    } else {
        thread_cpk_private_key = CompactPrivateKey::new(cpk_params);
        thread_cpk = CompactPublicKey::new(&thread_cpk_private_key);

        thread_cks = crate::integer::ClientKey::new(params);
        let compressed_server_key =
            CompressedServerKey::new_radix_compressed_server_key(&thread_cks);
        thread_sks = compressed_server_key.decompress();
        thread_cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, streams);
        let ksk = new_key_switching_key_for_pfail_test(
            (&thread_cpk_private_key, None),
            (&thread_cks, &thread_sks),
            ksk_ds_params,
        );
        thread_cuda_ksk_material =
            CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, streams);
        thread_cuda_ksk = CudaKeySwitchingKey::from_cuda_key_switching_key_material(
            &thread_cuda_ksk_material,
            &thread_cuda_sks,
        );

        (
            &thread_cpk_private_key,
            &thread_cpk,
            &thread_cuda_ksk,
            &thread_cks,
            &thread_cuda_sks,
        )
    };

    let modulus_switch_config = cuda_sks.noise_simulation_modulus_switch_config();

    let ct = encrypt_expand_and_upload(cpk, msg, streams);
    // Fresh encryption of 0 under the same compact public key, used for the ReRand
    let ct_zero_rerand = encrypt_expand_and_upload(cpk, 0, streams);

    let ((input, input_zero_rerand), after_rerand, after_ks_ds, before_ms, after_ms) =
        cpk_rerand_ks_any_ms_gpu(
            ct,
            ct_zero_rerand,
            cuda_ksk,
            modulus_switch_config,
            br_input_modulus_log,
            &mut cuda_side_resources,
        );

    let cpk_lwe_secret_key_dyn = cpk_private_key.key.lwe_secret_key_as_dyn();
    let small_lwe_secret_key_dyn = cks.key.small_lwe_secret_key_as_dyn();

    (
        (
            DecryptionAndNoiseResult::new_from_dyn_lwe(&input, &cpk_lwe_secret_key_dyn, msg),
            DecryptionAndNoiseResult::new_from_dyn_lwe(
                &input_zero_rerand,
                &cpk_lwe_secret_key_dyn,
                0,
            ),
        ),
        DecryptionAndNoiseResult::new_from_dyn_lwe(&after_rerand, &cpk_lwe_secret_key_dyn, msg),
        DecryptionAndNoiseResult::new_from_dyn_lwe(&after_ks_ds, &small_lwe_secret_key_dyn, msg),
        DecryptionAndNoiseResult::new_from_dyn_lwe(&before_ms, &small_lwe_secret_key_dyn, msg),
        DecryptionAndNoiseResult::new_from_dyn_modswitched_lwe(
            &after_ms,
            &small_lwe_secret_key_dyn,
            msg,
        ),
    )
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::type_complexity)]
fn cpk_rerand_ks_any_ms_noise_helper_gpu(
    params: AtomicPatternParameters,
    cpk_params: CompactPublicKeyEncryptionParameters,
    ksk_ds_params: ShortintKeySwitchingParameters,
    single_cpk_private_key: &CompactPrivateKey<Vec<u64>>,
    single_cpk: &CompactPublicKey,
    single_cuda_ksk_ds: &CudaKeySwitchingKey<'_>,
    single_cks: &ClientKey,
    single_cuda_sks: &CudaServerKey,
    msg: u64,
    br_input_modulus_log: CiphertextModulusLog,
    streams: &CudaStreams,
) -> (
    (NoiseSample, NoiseSample),
    NoiseSample,
    NoiseSample,
    NoiseSample,
    NoiseSample,
) {
    let ((input, input_zero_rerand), after_rerand, after_ks_ds, before_ms, after_ms) =
        cpk_rerand_ks_any_ms_inner_helper_gpu(
            params,
            cpk_params,
            ksk_ds_params,
            single_cpk_private_key,
            single_cpk,
            single_cuda_ksk_ds,
            single_cks,
            single_cuda_sks,
            msg,
            br_input_modulus_log,
            streams,
        );

    (
        (
            input
                .get_noise_if_decryption_was_correct()
                .expect("Decryption Failed"),
            input_zero_rerand
                .get_noise_if_decryption_was_correct()
                .expect("Decryption Failed"),
        ),
        after_rerand
            .get_noise_if_decryption_was_correct()
            .expect("Decryption Failed"),
        after_ks_ds
            .get_noise_if_decryption_was_correct()
            .expect("Decryption Failed"),
        before_ms
            .get_noise_if_decryption_was_correct()
            .expect("Decryption Failed"),
        after_ms
            .get_noise_if_decryption_was_correct()
            .expect("Decryption Failed"),
    )
}

#[allow(clippy::too_many_arguments)]
fn cpk_rerand_ks_any_ms_pfail_helper_gpu(
    params: AtomicPatternParameters,
    cpk_params: CompactPublicKeyEncryptionParameters,
    ksk_ds_params: ShortintKeySwitchingParameters,
    single_cpk_private_key: &CompactPrivateKey<Vec<u64>>,
    single_cpk: &CompactPublicKey,
    single_cuda_ksk_ds: &CudaKeySwitchingKey<'_>,
    single_cks: &ClientKey,
    single_cuda_sks: &CudaServerKey,
    msg: u64,
    br_input_modulus_log: CiphertextModulusLog,
    streams: &CudaStreams,
) -> DecryptionAndNoiseResult {
    let ((_input, _input_zero_rerand), _after_rerand, _after_ks_ds, _before_ms, after_ms) =
        cpk_rerand_ks_any_ms_inner_helper_gpu(
            params,
            cpk_params,
            ksk_ds_params,
            single_cpk_private_key,
            single_cpk,
            single_cuda_ksk_ds,
            single_cks,
            single_cuda_sks,
            msg,
            br_input_modulus_log,
            streams,
        );

    after_ms
}

fn noise_check_encrypt_cpk_rerand_ks_ms_noise_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let function_name = this_function_name!();
    let recorder = TestJsonRecorder::new_gpu(
        &meta_params,
        filename_suffix,
        function_name.as_str(),
        TestKind::Noise,
    );
    let (params, cpk_params, ksk_ds_params) = {
        let compute_params = meta_params.compute_parameters;
        let dedicated_cpk_params = meta_params.dedicated_compact_public_key_parameters.unwrap();
        // To avoid the expand logic of shortint which would force a keyswitch + LUT eval after
        // expand
        let cpk_params = {
            let mut cpk_params = dedicated_cpk_params.pke_params;
            cpk_params.expansion_kind =
                CompactCiphertextListExpansionKind::NoCasting(compute_params.atomic_pattern());
            cpk_params
        };

        (compute_params, cpk_params, dedicated_cpk_params.ksk_params)
    };
    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    let cpk_private_key = CompactPrivateKey::new(cpk_params);
    let cpk = CompactPublicKey::new(&cpk_private_key);

    let cks = crate::integer::ClientKey::new(params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let sks = compressed_server_key.decompress();
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);
    let ksk = KeySwitchingKey::new((&cpk_private_key, None), (&cks, &sks), ksk_ds_params);
    let cuda_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
    let cuda_ksk =
        CudaKeySwitchingKey::from_cuda_key_switching_key_material(&cuda_ksk_material, &cuda_sks);

    let noise_simulation_ksk =
        NoiseSimulationLweKeyswitchKey::new_from_atomic_pattern_parameters(params);
    let noise_simulation_ksk_ds =
        NoiseSimulationLweKeyswitchKey::new_from_cpk_params(cpk_params, ksk_ds_params, params);
    let noise_simulation_modulus_switch_config =
        NoiseSimulationModulusSwitchConfig::new_from_atomic_pattern_parameters(params);

    let modulus_switch_config = sks.key.noise_simulation_modulus_switch_config();
    let cuda_modulus_switch_config = cuda_sks.noise_simulation_modulus_switch_config();
    let compute_br_input_modulus_log = sks.key.br_input_modulus_log();
    let expected_average_after_ms =
        modulus_switch_config.expected_average_after_ms(params.polynomial_size());

    assert!(noise_simulation_ksk.matches_actual_shortint_server_key(&sks.key));
    assert!(noise_simulation_ksk_ds.matches_actual_shortint_keyswitching_key(&ksk.key.as_view()));
    assert!(noise_simulation_modulus_switch_config
        .matches_shortint_server_key_modulus_switch_config(modulus_switch_config));

    let (
        (_input_sim, _input_zero_rerand_sim),
        _after_rerand_sim,
        _after_ks_ds_sim,
        _after_drift_sim,
        after_ms_sim,
    ) = {
        let noise_simulation_input = NoiseSimulationLwe::encrypt_with_cpk(&cpk.key);
        let noise_simulation_input_zero_rerand = NoiseSimulationLwe::encrypt_with_cpk(&cpk.key);
        cpk_rerand_ks_any_ms(
            noise_simulation_input,
            noise_simulation_input_zero_rerand,
            &noise_simulation_ksk_ds,
            noise_simulation_modulus_switch_config.as_ref(),
            compute_br_input_modulus_log,
            &mut (),
        )
    };

    let mut cuda_side_resources =
        CudaSideResources::new(&cuda_sks, &streams, cuda_block_info(params));
    // Check that the circuit is correct with respect to core implementation, i.e. does not crash on
    // dimension checks
    let (expected_lwe_dimension_out, expected_modulus_f64_out) = {
        let sample_input = encrypt_expand_and_upload(&cpk, 0, &streams);
        let sample_input_zero_rerand = encrypt_expand_and_upload(&cpk, 0, &streams);
        let ((_input, _input_zero_rerand), _after_rerand, _after_ks_ds, _after_drift, after_ms) =
            cpk_rerand_ks_any_ms(
                sample_input,
                sample_input_zero_rerand,
                &cuda_ksk,
                cuda_modulus_switch_config,
                compute_br_input_modulus_log,
                &mut cuda_side_resources,
            );

        (after_ms.lwe_dimension(), after_ms.raw_modulus_float())
    };

    assert_eq!(after_ms_sim.lwe_dimension(), expected_lwe_dimension_out);
    assert_eq!(after_ms_sim.modulus().as_f64(), expected_modulus_f64_out);

    let cleartext_modulus = params.message_modulus().0 * params.carry_modulus().0;
    let mut noise_samples_before_ms = vec![];
    let mut noise_samples_after_ms = vec![];

    let sample_count_per_msg = 1000usize;
    let num_cores = std::thread::available_parallelism().map_or(16, |n| n.get());
    let concurrency = num_cores * 2;
    let thread_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(concurrency)
        .build()
        .unwrap();
    let vec_local_streams = (0..concurrency)
        .map(|_| CudaStreams::new_single_gpu(GpuIndex::new(gpu_index)))
        .collect::<Vec<_>>();

    for _ in 0..cleartext_modulus {
        let (current_noise_sample_before_ms, current_noise_samples_after_ms): (Vec<_>, Vec<_>) =
            thread_pool.install(|| {
                (0..sample_count_per_msg)
                    .into_par_iter()
                    .map(|_| {
                        let local_stream =
                            &vec_local_streams[rayon::current_thread_index().unwrap_or(0)];
                        let (
                            (_input, _input_zero_rerand),
                            _after_rerand,
                            _after_ks_ds,
                            before_ms,
                            after_ms,
                        ) = cpk_rerand_ks_any_ms_noise_helper_gpu(
                            params,
                            cpk_params,
                            ksk_ds_params,
                            &cpk_private_key,
                            &cpk,
                            &cuda_ksk,
                            &cks,
                            &cuda_sks,
                            0,
                            compute_br_input_modulus_log,
                            local_stream,
                        );
                        (before_ms.value, after_ms.value)
                    })
                    .unzip()
            });

        noise_samples_before_ms.extend(current_noise_sample_before_ms);
        noise_samples_after_ms.extend(current_noise_samples_after_ms);
    }

    let before_ms_normality = normality_check(&noise_samples_before_ms, "before ms", 0.01);

    let mean_variance_result = mean_and_variance_check(
        &noise_samples_after_ms,
        "after_ms",
        expected_average_after_ms,
        after_ms_sim.variance(),
        params.lwe_noise_distribution(),
        after_ms_sim.lwe_dimension(),
        after_ms_sim.modulus().as_f64(),
    );

    noise_check(
        &recorder,
        mean_variance_result,
        before_ms_normality.null_hypothesis_is_valid.into(),
    );
}

create_gpu_parameterized_stringified_test!(noise_check_encrypt_cpk_rerand_ks_ms_noise_gpu {
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
});

fn noise_check_encrypt_cpk_rerand_ks_ms_pfail_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let function_name = this_function_name!();
    let recorder = TestJsonRecorder::new_gpu(
        &meta_params,
        filename_suffix,
        function_name.as_str(),
        TestKind::Pfail,
    );
    let (params, cpk_params, ksk_ds_params) = {
        let compute_params = meta_params.compute_parameters;
        let dedicated_cpk_params = meta_params.dedicated_compact_public_key_parameters.unwrap();
        // To avoid the expand logic of shortint which would force a keyswitch + LUT eval after
        // expand
        let cpk_params = {
            let mut cpk_params = dedicated_cpk_params.pke_params;
            cpk_params.expansion_kind =
                CompactCiphertextListExpansionKind::NoCasting(compute_params.atomic_pattern());
            cpk_params
        };

        (compute_params, cpk_params, dedicated_cpk_params.ksk_params)
    };

    let (pfail_test_meta, params) = {
        let mut ap_params = params;

        let original_message_modulus = ap_params.message_modulus();
        let original_carry_modulus = ap_params.carry_modulus();

        // For now only allow 2_2 parameters, and see later for heuristics to use
        assert_eq!(original_message_modulus.0, 4);
        assert_eq!(original_carry_modulus.0, 4);

        // Update parameters to fail more frequently by inflating the carry modulus, allows to keep
        // the max multiplication without risks of message overflow
        let (original_pfail_and_precision, new_expected_pfail_and_precision) =
            update_ap_params_for_pfail(
                &mut ap_params,
                original_message_modulus,
                CarryModulus(1 << 5),
            );

        let pfail_test_meta = if should_run_short_pfail_tests_debug() {
            let expected_fails = 200;
            PfailTestMeta::new_with_desired_expected_fails(
                original_pfail_and_precision,
                new_expected_pfail_and_precision,
                expected_fails,
            )
        } else {
            let total_runs = 1_000_000;
            PfailTestMeta::new_with_total_runs(
                original_pfail_and_precision,
                new_expected_pfail_and_precision,
                total_runs,
            )
        };

        (pfail_test_meta, ap_params)
    };
    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    let cpk_private_key = CompactPrivateKey::new(cpk_params);
    let cpk = CompactPublicKey::new(&cpk_private_key);

    let cks = crate::integer::ClientKey::new(params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let sks = compressed_server_key.decompress();
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);
    let ksk =
        new_key_switching_key_for_pfail_test((&cpk_private_key, None), (&cks, &sks), ksk_ds_params);
    let cuda_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
    let cuda_ksk =
        CudaKeySwitchingKey::from_cuda_key_switching_key_material(&cuda_ksk_material, &cuda_sks);

    let total_runs_for_expected_fails = pfail_test_meta.total_runs_for_expected_fails();
    let num_cores = std::thread::available_parallelism().map_or(16, |n| n.get());
    let concurrency = num_cores * 2;
    let thread_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(concurrency)
        .build()
        .unwrap();
    let vec_local_streams = (0..concurrency)
        .map(|_| CudaStreams::new_single_gpu(GpuIndex::new(gpu_index)))
        .collect::<Vec<_>>();
    let br_input_modulus_log = sks.key.br_input_modulus_log();
    let measured_fails: f64 = thread_pool.install(|| {
        (0..total_runs_for_expected_fails)
            .into_par_iter()
            .map(|_| {
                let local_stream = &vec_local_streams[rayon::current_thread_index().unwrap_or(0)];
                let after_ms_decryption_result = cpk_rerand_ks_any_ms_pfail_helper_gpu(
                    params,
                    cpk_params,
                    ksk_ds_params,
                    &cpk_private_key,
                    &cpk,
                    &cuda_ksk,
                    &cks,
                    &cuda_sks,
                    0,
                    br_input_modulus_log,
                    local_stream,
                );
                after_ms_decryption_result.failure_as_f64()
            })
            .sum()
    });

    let test_result = PfailTestResult { measured_fails };

    pfail_check(&pfail_test_meta, test_result, &recorder);
}

create_gpu_parameterized_stringified_test!(noise_check_encrypt_cpk_rerand_ks_ms_pfail_gpu {
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
});

// Verify that all ciphertexts encrypted in a worst case scenario decrypt properly at each step of
// the circuit
fn sanity_check_encrypt_cpk_rerand_ks_ms_worst_case_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let function_name = this_function_name!();
    let recorder = TestJsonRecorder::new_gpu(
        &meta_params,
        filename_suffix,
        function_name.as_str(),
        TestKind::Sanity,
    );
    let (params, cpk_params, ksk_ds_params) = {
        let compute_params = meta_params.compute_parameters;
        let dedicated_cpk_params = meta_params.dedicated_compact_public_key_parameters.unwrap();
        // To avoid the expand logic of shortint which would force a keyswitch + LUT eval after
        // expand
        let cpk_params = {
            let mut cpk_params = dedicated_cpk_params.pke_params;
            cpk_params.expansion_kind =
                CompactCiphertextListExpansionKind::NoCasting(compute_params.atomic_pattern());
            cpk_params
        };

        (compute_params, cpk_params, dedicated_cpk_params.ksk_params)
    };

    let tuniform_distribution = match cpk_params.encryption_noise_distribution {
        DynamicDistribution::Gaussian(_) => {
            panic!("This test only supports TUniform noise distributions")
        }
        DynamicDistribution::TUniform(tuniform) => tuniform,
    };

    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    let cpk_private_key = CompactPrivateKey::new(cpk_params);
    let cpk = CompactPublicKey::new(&cpk_private_key);

    let cks = crate::integer::ClientKey::new(params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let sks = compressed_server_key.decompress();
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);
    let ksk = KeySwitchingKey::new((&cpk_private_key, None), (&cks, &sks), ksk_ds_params);
    let cuda_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
    let cuda_ksk =
        CudaKeySwitchingKey::from_cuda_key_switching_key_material(&cuda_ksk_material, &cuda_sks);

    let modulus_switch_config = cuda_sks.noise_simulation_modulus_switch_config();
    let compute_br_input_modulus_log = sks.key.br_input_modulus_log();

    let cpk_lwe_secret_key_dyn = cpk_private_key.key.lwe_secret_key_as_dyn();
    let small_lwe_secret_key_dyn = cks.key.small_lwe_secret_key_as_dyn();

    let DynLweSecretKeyView::U64 { key: _, encoding } = cpk_lwe_secret_key_dyn else {
        panic!("Only U64 supported for CPK encryption")
    };

    let msg = cpk.parameters().message_modulus.0 * cpk.parameters().carry_modulus.0 - 1;
    let encoded = encoding.encode(Cleartext(msg));

    // Worst case encryption done at the core level: all noise samples are at the maximum value of
    // the TUniform distribution and the binary vector used for encryption contains only 1s, with
    // as many ciphertexts as the compact public key can pack in a single bin.
    let worst_case_lwe_list = {
        let plaintext_list =
            PlaintextList::new(encoded.0, PlaintextCount(cpk.key.key.lwe_dimension().0));

        let mut compact_lwe_list = LweCompactCiphertextList::new(
            0u64,
            cpk.key.key.lwe_dimension().to_lwe_size(),
            LweCiphertextCount(plaintext_list.plaintext_count().0),
            cpk_params.ciphertext_modulus,
        );

        encrypt_lwe_compact_ciphertext_list_with_compact_public_key_worst_case(
            &cpk.key.key,
            &mut compact_lwe_list,
            &plaintext_list,
            tuniform_distribution,
        );

        // We can expand it since, rerandomizing before or after expansion is equivalent
        // see sanity_check_encrypt_cpk_rerand_ks_ms_pbs_gpu which rerands for the integer path
        // first and checks both execution paths agree
        compact_lwe_list.expand_into_lwe_ciphertext_list()
    };

    let lwe_ciphertext_count = worst_case_lwe_list.lwe_ciphertext_count();

    // Fresh encryptions of 0 under the same compact public key, used for the ReRand
    let zero_rerands = {
        let compact_list = cpk.key.encrypt_slice_with_modulus(
            &vec![0u64; lwe_ciphertext_count.0],
            cpk.key.parameters.message_modulus.0,
        );
        let expanded = compact_list.expand_without_casting().unwrap();
        assert_eq!(expanded.len(), lwe_ciphertext_count.0);

        expanded
    };

    let inputs: Vec<(DynLwe, DynLwe)> = worst_case_lwe_list
        .iter()
        .zip(zero_rerands)
        .map(|(worst_case_lwe, zero_rerand)| {
            (
                DynLwe::U64(LweCiphertextOwned::from_container(
                    worst_case_lwe.as_ref().to_vec(),
                    worst_case_lwe.ciphertext_modulus(),
                )),
                DynLwe::U64(zero_rerand.ct),
            )
        })
        .collect();

    let num_cores = std::thread::available_parallelism().map_or(16, |n| n.get());
    let concurrency = num_cores * 2;
    let thread_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(concurrency)
        .build()
        .unwrap();
    let vec_local_streams = (0..concurrency)
        .map(|_| CudaStreams::new_single_gpu(GpuIndex::new(gpu_index)))
        .collect::<Vec<_>>();

    let results: Vec<_> = thread_pool.install(|| {
        inputs
            .into_par_iter()
            .map(|(input, input_zero_rerand)| {
                let local_stream = &vec_local_streams[rayon::current_thread_index().unwrap_or(0)];
                let mut cuda_side_resources = CudaSideResources::new_borrowing(
                    &cuda_sks,
                    local_stream,
                    cuda_block_info(params),
                );

                let d_input = upload_dyn_lwe(&input, local_stream);
                let d_input_zero_rerand = upload_dyn_lwe(&input_zero_rerand, local_stream);

                let ((input, input_zero_rerand), after_rerand, after_ks_ds, before_ms, after_ms) =
                    cpk_rerand_ks_any_ms_gpu(
                        d_input,
                        d_input_zero_rerand,
                        &cuda_ksk,
                        modulus_switch_config,
                        compute_br_input_modulus_log,
                        &mut cuda_side_resources,
                    );

                (
                    (
                        input.clone(),
                        DecryptionAndNoiseResult::new_from_dyn_lwe(
                            &input,
                            &cpk_lwe_secret_key_dyn,
                            msg,
                        ),
                    ),
                    (
                        input_zero_rerand.clone(),
                        DecryptionAndNoiseResult::new_from_dyn_lwe(
                            &input_zero_rerand,
                            &cpk_lwe_secret_key_dyn,
                            0,
                        ),
                    ),
                    (
                        after_rerand.clone(),
                        DecryptionAndNoiseResult::new_from_dyn_lwe(
                            &after_rerand,
                            &cpk_lwe_secret_key_dyn,
                            msg,
                        ),
                    ),
                    (
                        after_ks_ds.clone(),
                        DecryptionAndNoiseResult::new_from_dyn_lwe(
                            &after_ks_ds,
                            &small_lwe_secret_key_dyn,
                            msg,
                        ),
                    ),
                    (
                        before_ms.clone(),
                        DecryptionAndNoiseResult::new_from_dyn_lwe(
                            &before_ms,
                            &small_lwe_secret_key_dyn,
                            msg,
                        ),
                    ),
                    (
                        after_ms.clone(),
                        DecryptionAndNoiseResult::new_from_dyn_modswitched_lwe(
                            &after_ms,
                            &small_lwe_secret_key_dyn,
                            msg,
                        ),
                    ),
                )
            })
            .collect()
    });

    let all_decryptions_are_correct = results.iter().all(
        |(input, input_zero_rerand, after_rerand, after_ks_ds, before_ms, after_ms)| {
            [
                input.1,
                input_zero_rerand.1,
                after_rerand.1,
                after_ks_ds.1,
                before_ms.1,
                after_ms.1,
            ]
            .into_iter()
            .all(|decryption_result| {
                decryption_result
                    .get_noise_if_decryption_was_correct()
                    .is_some()
            })
        },
    );

    recorder.write_without_result(all_decryptions_are_correct, None);

    let mut all_ok = true;

    // We check each step to preserve failure details and print the invalid case if one occurs
    for (idx, (input, input_zero_rerand, after_rerand, after_ks_ds, before_ms, after_ms)) in
        results.into_iter().enumerate()
    {
        let (input_ct, noise_input_ok) = (
            input.0,
            input.1.get_noise_if_decryption_was_correct().is_some(),
        );
        let (input_zero_rerand_ct, noise_input_zero_rerand_ok) = (
            input_zero_rerand.0,
            input_zero_rerand
                .1
                .get_noise_if_decryption_was_correct()
                .is_some(),
        );
        let (after_rerand_ct, noise_after_rerand_ok) = (
            after_rerand.0,
            after_rerand
                .1
                .get_noise_if_decryption_was_correct()
                .is_some(),
        );
        let (after_ks_ds_ct, noise_after_ks_ds_ok) = (
            after_ks_ds.0,
            after_ks_ds
                .1
                .get_noise_if_decryption_was_correct()
                .is_some(),
        );
        let (before_ms_ct, noise_before_ms_ok) = (
            before_ms.0,
            before_ms.1.get_noise_if_decryption_was_correct().is_some(),
        );
        let (after_ms_ct, noise_after_ms_ok) = (
            after_ms.0,
            after_ms.1.get_noise_if_decryption_was_correct().is_some(),
        );
        let current_ok = noise_input_ok
            && noise_input_zero_rerand_ok
            && noise_after_rerand_ok
            && noise_after_ks_ds_ok
            && noise_before_ms_ok
            && noise_after_ms_ok;

        all_ok = all_ok && current_ok;

        if !current_ok {
            println!(
                "Problem for ciphertext at index {idx}:\n\
                input_ct: {input_ct:?} \n\
                input_zero_rerand_ct: {input_zero_rerand_ct:?} \n\
                after_rerand_ct: {after_rerand_ct:?} \n\
                after_ks_ds_ct: {after_ks_ds_ct:?} \n\
                before_ms_ct: {before_ms_ct:?} \n\
                after_ms_ct: {after_ms_ct:?}"
            )
        }
    }

    assert!(
        all_ok,
        "Test fail, current secret keys : cpk_lwe_secret_key_dyn={cpk_lwe_secret_key_dyn:?}, \
        small_lwe_secret_key_dyn={small_lwe_secret_key_dyn:?}"
    )
}

create_gpu_parameterized_stringified_test!(sanity_check_encrypt_cpk_rerand_ks_ms_worst_case_gpu {
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
});

// Verify that the cpk_rerand_ks_any_ms circuit followed by a PBS corresponds exactly to what
// happens in the GPU integer API calls, i.e. ReRand on the compact list (done on the CPU, as in
// CudaProvenCompactCiphertextList::re_randomize) followed by a GPU expand with casting
fn sanity_check_encrypt_cpk_rerand_ks_ms_pbs_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let function_name = this_function_name!();
    let recorder = TestJsonRecorder::new_gpu(
        &meta_params,
        filename_suffix,
        function_name.as_str(),
        TestKind::Sanity,
    );
    let (params, cpk_params, ksk_ds_params, orig_cast_mode) = {
        let compute_params = meta_params.compute_parameters;
        let dedicated_cpk_params = meta_params.dedicated_compact_public_key_parameters.unwrap();
        // To avoid the expand logic of shortint which would force a keyswitch + LUT eval after
        // expand
        let (cpk_params, orig_cast_mode) = {
            let mut cpk_params = dedicated_cpk_params.pke_params;
            let orig_cast_mode = cpk_params.expansion_kind;
            cpk_params.expansion_kind =
                CompactCiphertextListExpansionKind::NoCasting(compute_params.atomic_pattern());
            (cpk_params, orig_cast_mode)
        };

        assert!(matches!(
            orig_cast_mode,
            CompactCiphertextListExpansionKind::RequiresCasting
        ));

        (
            compute_params,
            cpk_params,
            dedicated_cpk_params.ksk_params,
            orig_cast_mode,
        )
    };
    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    let cpk_private_key = CompactPrivateKey::new(cpk_params);
    let cpk = CompactPublicKey::new(&cpk_private_key);

    let cks = crate::integer::ClientKey::new(params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let sks = compressed_server_key.decompress();
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);
    let ksk = KeySwitchingKey::new((&cpk_private_key, None), (&cks, &sks), ksk_ds_params);
    let cuda_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
    let cuda_ksk =
        CudaKeySwitchingKey::from_cuda_key_switching_key_material(&cuda_ksk_material, &cuda_sks);
    let modulus_switch_config = cuda_sks.noise_simulation_modulus_switch_config();
    let compute_br_input_modulus_log = sks.key.br_input_modulus_log();

    let id_lut = cuda_sks.generate_lookup_table(|x| x);
    let d_accumulator = CudaGlweCiphertextList::from_glwe_ciphertext(&id_lut.acc, &streams);

    // As many ciphertexts as the compact public key can pack in a single bin, i.e. the maximum
    // capacity of the compact list before a second bin is required
    let cpk_max_ct_capacity = cpk.key.key.lwe_dimension().0;

    let msgs = vec![0u64; cpk_max_ct_capacity];
    // The GPU expansion only supports packed lists, it unpacks each LWE into 2 blocks. In sanity
    // check mode both blocks are the identity PBS of the same LWE.
    let packed_encryption_modulus =
        cpk.key.parameters.message_modulus.0 * cpk.key.parameters.carry_modulus.0;
    let expanded_block_count = 2 * cpk_max_ct_capacity;

    let num_cores = std::thread::available_parallelism().map_or(16, |n| n.get());
    let concurrency = num_cores * 2;
    let thread_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(concurrency)
        .build()
        .unwrap();
    let vec_local_streams = (0..concurrency)
        .map(|_| CudaStreams::new_single_gpu(GpuIndex::new(gpu_index)))
        .collect::<Vec<_>>();

    type SanityPair = (LweCiphertextOwned<u64>, [LweCiphertextOwned<u64>; 2]);
    let mut results: Vec<SanityPair> = Vec::new();

    for idx in 0..10 {
        let seed_bytes = vec![idx as u8; 256 / 8];
        let rerand_xof_seed = XofSeed::new(seed_bytes, *b"TFHE_Enc");

        // Manually build as the seed is made non Clone to protect user normally
        let manual_circuit_rerand_seed = ReRandomizationSeed(rerand_xof_seed.clone());
        let integer_rerand_seed = ReRandomizationSeed(rerand_xof_seed);

        let (ap_inputs_expanded, integer_results) = {
            let no_casting_compact_list = cpk
                .key
                .encrypt_slice_with_modulus(&msgs, packed_encryption_modulus);
            assert!(no_casting_compact_list.is_packed());

            let mut casting_compact_list = no_casting_compact_list.clone();
            casting_compact_list.expansion_kind = orig_cast_mode;

            let ap_inputs_expanded = no_casting_compact_list.expand_without_casting().unwrap();
            assert_eq!(ap_inputs_expanded.len(), cpk_max_ct_capacity);

            // The GPU ReRand adds an encryption of zero on the compact list on the CPU before
            // moving it to the GPU for the expansion, it is equivalent to adding the expanded
            // encryption of zero on the expanded input as the expansion process is linear
            cpk.key
                .re_randomize_compact_ciphertext_lists(
                    core::iter::once(&mut casting_compact_list),
                    integer_rerand_seed,
                )
                .unwrap();

            let data_info = vec![DataKind::Unsigned(
                NonZeroUsize::new(expanded_block_count).unwrap(),
            )];
            let cuda_casting_compact_list =
                CudaFlattenedVecCompactCiphertextList::from_vec_shortint_compact_ciphertext_list(
                    std::slice::from_ref(&casting_compact_list),
                    data_info,
                    &streams,
                )
                .unwrap();

            // The GPU expand will do the KS + MS + PBS all on its own, the sanity check mode uses
            // the identity LUT
            let cuda_casting_compact_list_expander = cuda_casting_compact_list
                .expand(
                    &cuda_ksk,
                    crate::integer::gpu::ZKType::SanityCheck,
                    &streams,
                )
                .unwrap();

            let cuda_int_res: CudaUnsignedRadixCiphertext = cuda_casting_compact_list_expander
                .get(0usize, &streams)
                .unwrap()
                .unwrap();

            let integer_results: Vec<LweCiphertextOwned<u64>> = cuda_int_res
                .ciphertext
                .d_blocks
                .to_lwe_ciphertext_list(&streams)
                .iter()
                .map(|block| {
                    LweCiphertextOwned::from_container(
                        block.as_ref().to_vec(),
                        block.ciphertext_modulus(),
                    )
                })
                .collect();
            assert_eq!(integer_results.len(), expanded_block_count);

            (ap_inputs_expanded, integer_results)
        };

        // Same encryptions of zero as the ones added by the integer ReRand as the seeds match
        let input_zero_rerands = cpk
            .key
            .prepare_cpk_zero_for_rerand(
                manual_circuit_rerand_seed,
                LweCiphertextCount(cpk_max_ct_capacity),
            )
            .expand_into_lwe_ciphertext_list();

        let per_ct_inputs: Vec<(DynLwe, DynLwe, [LweCiphertextOwned<u64>; 2])> = ap_inputs_expanded
            .into_iter()
            .zip(input_zero_rerands.iter())
            .zip(integer_results.as_chunks::<2>().0)
            .map(|((ap_input, input_zero_rerand), unpacked_blocks)| {
                (
                    DynLwe::U64(ap_input.ct),
                    DynLwe::U64(LweCiphertextOwned::from_container(
                        input_zero_rerand.as_ref().to_vec(),
                        input_zero_rerand.ciphertext_modulus(),
                    )),
                    unpacked_blocks.clone(),
                )
            })
            .collect();

        thread_pool.install(|| {
            results.par_extend(per_ct_inputs.into_par_iter().map(
                |(sample_input, input_zero_rerand, unpacked_blocks)| {
                    let local_stream =
                        &vec_local_streams[rayon::current_thread_index().unwrap_or(0)];
                    let mut cuda_side_resources = CudaSideResources::new_borrowing(
                        &cuda_sks,
                        local_stream,
                        cuda_block_info(params),
                    );

                    let (
                        (_input, _input_zero_rerand),
                        _after_rerand,
                        _after_ks_ds,
                        _after_drift,
                        after_ms,
                    ) = cpk_rerand_ks_any_ms(
                        upload_dyn_lwe(&sample_input, local_stream),
                        upload_dyn_lwe(&input_zero_rerand, local_stream),
                        &cuda_ksk,
                        modulus_switch_config,
                        compute_br_input_modulus_log,
                        &mut cuda_side_resources,
                    );

                    // Complete the AP by computing the PBS to match the integer expand
                    let mut pbs_result =
                        d_accumulator.allocate_lwe_bootstrap_result(&mut cuda_side_resources);
                    cuda_sks.apply_generic_blind_rotation(
                        &after_ms,
                        &mut pbs_result,
                        &d_accumulator,
                        &mut cuda_side_resources,
                    );

                    (pbs_result.as_ct_64_cpu(local_stream), unpacked_blocks)
                },
            ));
        });
    }

    let all_result_match = results
        .iter()
        .all(|(lhs, unpacked_blocks)| unpacked_blocks.iter().all(|rhs| lhs == rhs));

    recorder.write_without_result(all_result_match, None);

    // We check each step to preserve failure details and print the invalid case if one occurs
    for (pbs_result, unpacked_blocks) in results.iter() {
        for integer_res in unpacked_blocks {
            assert_eq!(pbs_result, integer_res);
        }
    }
}

create_gpu_parameterized_stringified_test!(sanity_check_encrypt_cpk_rerand_ks_ms_pbs_gpu {
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
});
