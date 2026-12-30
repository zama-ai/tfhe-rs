use super::utils::noise_simulation::{CudaDynLwe, CudaSideResources};
use crate::core_crypto::commons::noise_formulas::noise_simulation::NoiseSimulationLwePackingKeyswitchKey;
use crate::core_crypto::gpu::glwe_ciphertext_list::CudaGlweCiphertextList;
use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::{GlweCiphertext, LweCiphertextCount};
use crate::integer::gpu::CudaServerKey;
use crate::integer::noise_squashing::NoiseSquashingPrivateKey;
use crate::integer::CompressedServerKey;

use crate::core_crypto::commons::parameters::CiphertextModulusLog;
use crate::core_crypto::prelude::generate_programmable_bootstrap_glwe_lut;
use crate::integer::ciphertext::NoiseSquashingCompressionPrivateKey;
use crate::integer::gpu::list_compression::server_keys::CudaNoiseSquashingCompressionKey;
use crate::integer::gpu::server_key::radix::tests_unsigned::create_gpu_parameterized_stringified_test;
use crate::integer::gpu::server_key::radix::{CudaNoiseSquashingKey, CudaUnsignedRadixCiphertext};
use crate::integer::gpu::unchecked_small_scalar_mul_integer;
use crate::integer::IntegerCiphertext;
use crate::shortint::client_key::atomic_pattern::AtomicPatternClientKey;
use crate::shortint::parameters::noise_squashing::NoiseSquashingParameters;
use crate::shortint::parameters::test_params::{
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
};
use crate::shortint::parameters::{
    AtomicPatternParameters, CarryModulus, MetaParameters, NoiseSquashingCompressionParameters,
    Variance,
};
use crate::shortint::server_key::tests::noise_distribution::dp_ks_pbs128_packingks::{
    dp_ks_any_ms_standard_pbs128, dp_ks_any_ms_standard_pbs128_packing_ks,
};
use crate::shortint::server_key::tests::noise_distribution::utils::noise_simulation::{
    NoiseSimulationGenericBootstrapKey, NoiseSimulationGenericBootstrapKey128, NoiseSimulationGlwe,
    NoiseSimulationLwe, NoiseSimulationLweKeyswitchKey, NoiseSimulationModulusSwitchConfig,
};
use crate::shortint::server_key::tests::noise_distribution::utils::to_json::{
    Layer, NormalityCheck, TestJsonRecorder, TestKind, TestedAtomicPattern,
};
use crate::shortint::server_key::tests::noise_distribution::utils::{
    mean_and_variance_check, noise_check, pfail_check, post_squashing_and_packing_noise_check,
    DecryptionAndNoiseResult, NoiseSample, PfailAndPrecision, PfailTestMeta, PfailTestResult,
};
use crate::shortint::server_key::tests::noise_distribution::{
    should_run_short_pfail_tests_debug, should_use_single_key_debug,
};
use crate::shortint::{PaddingBit, ShortintEncoding};
use crate::GpuIndex;
use rayon::prelude::*;

/// Test function to verify that the noise checking tools match the actual atomic patterns
/// implemented in shortint for GPU
fn sanity_check_encrypt_dp_ks_standard_pbs128_packing_ks_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let recorder = TestJsonRecorder::new_gpu(
        &meta_params,
        filename_suffix,
        Layer::Integer,
        TestedAtomicPattern::EncryptDpKsStandardPbs128PackingKs,
        TestKind::Sanity,
    );
    let (atomic_params, noise_squashing_params, noise_squashing_compression_params) = {
        let meta_noise_squashing_params = meta_params.noise_squashing_parameters.unwrap();
        (
            meta_params
                .compute_parameters
                .with_deterministic_execution(),
            meta_noise_squashing_params
                .parameters
                .with_deterministic_execution(),
            meta_noise_squashing_params.compression_parameters.unwrap(),
        )
    };
    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));

    let cks = crate::integer::ClientKey::new(atomic_params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

    let noise_squashing_private_key = NoiseSquashingPrivateKey::new(noise_squashing_params);
    let compressed_noise_squashing_compression_key =
        cks.new_compressed_noise_squashing_key(&noise_squashing_private_key);
    let noise_squashing_key = compressed_noise_squashing_compression_key.decompress();
    let cuda_noise_squashing_key =
        compressed_noise_squashing_compression_key.decompress_to_cuda(&streams);
    let noise_squashing_compression_private_key =
        NoiseSquashingCompressionPrivateKey::new(noise_squashing_compression_params);
    let noise_squashing_compression_key = noise_squashing_private_key
        .new_noise_squashing_compression_key(&noise_squashing_compression_private_key);
    let cuda_noise_squashing_compression_key =
        CudaNoiseSquashingCompressionKey::from_noise_squashing_compression_key(
            &noise_squashing_compression_key,
            &streams,
        );

    let lwe_per_glwe = cuda_noise_squashing_compression_key.lwe_per_glwe;

    let modulus_switch_config = cuda_noise_squashing_key.noise_simulation_modulus_switch_config();

    let br_input_modulus_log = noise_squashing_key.key.br_input_modulus_log();

    let u128_encoding = ShortintEncoding {
        ciphertext_modulus: noise_squashing_params.ciphertext_modulus(),
        message_modulus: noise_squashing_params.message_modulus(),
        carry_modulus: noise_squashing_params.carry_modulus(),
        padding_bit: PaddingBit::Yes,
    };
    let max_scalar_mul = cuda_sks.max_noise_level.get();

    let id_lut_cpu = generate_programmable_bootstrap_glwe_lut(
        noise_squashing_key.key.polynomial_size(),
        noise_squashing_key.key.glwe_size(),
        u128_encoding
            .cleartext_space_without_padding()
            .try_into()
            .unwrap(),
        u128_encoding.ciphertext_modulus,
        u128_encoding.delta(),
        |x| x,
    );

    let id_lut_gpu = CudaGlweCiphertextList::from_glwe_ciphertext(&id_lut_cpu, &streams);

    let input_zeros: Vec<_> = (0..lwe_per_glwe.0).map(|_| cks.key.encrypt(0)).collect();

    let cuda_block_info = crate::integer::gpu::ciphertext::info::CudaBlockInfo {
        degree: crate::shortint::ciphertext::Degree::new(atomic_params.message_modulus().0 - 1),
        message_modulus: atomic_params.message_modulus(),
        carry_modulus: atomic_params.carry_modulus(),
        atomic_pattern: atomic_params.atomic_pattern(),
        noise_level: crate::shortint::parameters::NoiseLevel::NOMINAL,
    };
    let mut cuda_side_resources: Vec<CudaSideResources> = (0..input_zeros.len())
        .map(|_| {
            CudaSideResources::new_from_noise_squashing_key(
                &cuda_noise_squashing_key,
                &streams,
                cuda_block_info,
            )
        })
        .collect();

    let input_zero_as_lwe: Vec<_> = input_zeros
        .iter()
        .map(|ct| {
            let d_ct_input = CudaUnsignedRadixCiphertext::from_radix_ciphertext(
                &crate::integer::RadixCiphertext::from_blocks(vec![ct.clone()]),
                &streams,
            );
            CudaDynLwe::U64(d_ct_input.ciphertext.d_blocks)
        })
        .collect();

    let (_before_packing, d_after_packing) = dp_ks_any_ms_standard_pbs128_packing_ks(
        input_zero_as_lwe,
        max_scalar_mul,
        &cuda_sks,
        modulus_switch_config,
        &cuda_noise_squashing_key,
        br_input_modulus_log,
        &id_lut_gpu,
        &cuda_noise_squashing_compression_key.packing_key_switching_key,
        &mut cuda_side_resources,
    );

    let cuda_noise_squashed_cts: Vec<_> = input_zeros
        .into_par_iter()
        .map(|ct| {
            let cloned_ct = ct;
            let radix_ct = crate::integer::RadixCiphertext::from_blocks(vec![cloned_ct]);
            let mut d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&radix_ct, &streams);
            unchecked_small_scalar_mul_integer(
                &streams,
                &mut d_ct.ciphertext,
                max_scalar_mul,
                atomic_params.message_modulus(),
                atomic_params.carry_modulus(),
            );
            cuda_noise_squashing_key.unchecked_squash_ciphertext_noise(
                &d_ct.ciphertext,
                &cuda_sks,
                &streams,
            )
        })
        .collect();

    let gpu_compressed = cuda_noise_squashing_compression_key
        .compress_noise_squashed_ciphertexts_into_list(&cuda_noise_squashed_cts, &streams);

    let gpu_extracted = gpu_compressed.extract_glwe(0, &streams);
    let extracted_list = gpu_extracted.to_glwe_ciphertext_list(&streams);
    let extracted_glwe = GlweCiphertext::from_container(
        extracted_list.clone().into_container(),
        extracted_list.polynomial_size(),
        extracted_list.ciphertext_modulus(),
    );

    let after_packing_list = d_after_packing.to_glwe_ciphertext_list(&streams);
    let mut after_packing = GlweCiphertext::from_container(
        after_packing_list.clone().into_container(),
        after_packing_list.polynomial_size(),
        after_packing_list.ciphertext_modulus(),
    );
    // Bodies that were not filled are discarded
    after_packing.get_mut_body().as_mut()[lwe_per_glwe.0..].fill(0);

    recorder.write_without_result(after_packing.as_view() == extracted_glwe.as_view(), None);

    assert_eq!(after_packing.as_view(), extracted_glwe.as_view());
}

/// Test function to verify that the noise checking tools match the actual atomic patterns
/// implemented in shortint for GPU
#[allow(unused)]
fn sanity_check_encrypt_dp_ks_standard_pbs128_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let recorder = TestJsonRecorder::new_gpu(
        &meta_params,
        filename_suffix,
        Layer::Integer,
        TestedAtomicPattern::EncryptDpKsStandardPbs128,
        TestKind::Sanity,
    );
    let (params, noise_squashing_params) = {
        let meta_noise_squashing_params = meta_params.noise_squashing_parameters.unwrap();
        (
            meta_params
                .compute_parameters
                .with_deterministic_execution(),
            meta_noise_squashing_params
                .parameters
                .with_deterministic_execution(),
        )
    };
    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));

    let cks = crate::integer::ClientKey::new(params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

    let noise_squashing_private_key = NoiseSquashingPrivateKey::new(noise_squashing_params);
    let compressed_noise_squashing_compression_key =
        cks.new_compressed_noise_squashing_key(&noise_squashing_private_key);
    let noise_squashing_key = compressed_noise_squashing_compression_key.decompress();
    let cuda_noise_squashing_key =
        compressed_noise_squashing_compression_key.decompress_to_cuda(&streams);

    let modulus_switch_config = cuda_noise_squashing_key.noise_simulation_modulus_switch_config();

    let br_input_modulus_log = noise_squashing_key.key.br_input_modulus_log();

    let u128_encoding = ShortintEncoding {
        ciphertext_modulus: noise_squashing_params.ciphertext_modulus(),
        message_modulus: noise_squashing_params.message_modulus(),
        carry_modulus: noise_squashing_params.carry_modulus(),
        padding_bit: PaddingBit::Yes,
    };
    let max_scalar_mul = cuda_sks.max_noise_level.get();

    let id_lut_cpu = generate_programmable_bootstrap_glwe_lut(
        noise_squashing_key.key.polynomial_size(),
        noise_squashing_key.key.glwe_size(),
        u128_encoding
            .cleartext_space_without_padding()
            .try_into()
            .unwrap(),
        u128_encoding.ciphertext_modulus,
        u128_encoding.delta(),
        |x| x,
    );

    let id_lut_gpu = CudaGlweCiphertextList::from_glwe_ciphertext(&id_lut_cpu, &streams);

    let lwe_per_glwe = LweCiphertextCount(128);
    let input_zeros: Vec<_> = (0..lwe_per_glwe.0).map(|_| cks.key.encrypt(0)).collect();

    let cuda_block_info = crate::integer::gpu::ciphertext::info::CudaBlockInfo {
        degree: crate::shortint::ciphertext::Degree::new(params.message_modulus().0 - 1),
        message_modulus: params.message_modulus(),
        carry_modulus: params.carry_modulus(),
        atomic_pattern: params.atomic_pattern(),
        noise_level: crate::shortint::parameters::NoiseLevel::NOMINAL,
    };
    let mut cuda_side_resources: Vec<CudaSideResources> = (0..input_zeros.len())
        .map(|_| {
            CudaSideResources::new_from_noise_squashing_key(
                &cuda_noise_squashing_key,
                &streams,
                cuda_block_info,
            )
        })
        .collect();

    let input_zero_as_lwe: Vec<_> = input_zeros
        .iter()
        .map(|ct| {
            let d_ct_input = CudaUnsignedRadixCiphertext::from_radix_ciphertext(
                &crate::integer::RadixCiphertext::from_blocks(vec![ct.clone()]),
                &streams,
            );
            CudaDynLwe::U64(d_ct_input.ciphertext.d_blocks)
        })
        .collect();

    let res: Vec<_> = input_zero_as_lwe
        .into_par_iter()
        .zip(cuda_side_resources.par_iter_mut())
        .map(|(input, side_resources)| {
            let (input, after_dp, ks_result, drift_technique_result, ms_result, pbs_result) =
                dp_ks_any_ms_standard_pbs128(
                    input,
                    max_scalar_mul,
                    &cuda_sks,
                    modulus_switch_config,
                    &cuda_noise_squashing_key,
                    br_input_modulus_log,
                    &id_lut_gpu,
                    side_resources,
                );
            side_resources.streams.synchronize();

            (
                input,
                after_dp,
                ks_result,
                drift_technique_result,
                ms_result,
                pbs_result,
            )
        })
        .collect();

    let input_zeros_non_pattern: Vec<_> = input_zeros
        .iter()
        .map(|ct| {
            CudaUnsignedRadixCiphertext::from_radix_ciphertext(
                &crate::integer::RadixCiphertext::from_blocks(vec![ct.clone()]),
                &streams,
            )
        })
        .collect();
    let local_stream_count = rayon::current_num_threads().max(1);
    let vec_local_streams = (0..local_stream_count)
        .map(|_| CudaStreams::new_single_gpu(GpuIndex::new(gpu_index)))
        .collect::<Vec<_>>();

    let vector_non_pattern: Vec<_> = input_zeros_non_pattern
        .into_par_iter()
        .enumerate()
        .map(|(i, mut d_ct_input2)| {
            let local_streams = &vec_local_streams[i % local_stream_count];
            unchecked_small_scalar_mul_integer(
                local_streams,
                &mut d_ct_input2.ciphertext,
                max_scalar_mul,
                params.message_modulus(),
                params.carry_modulus(),
            );

            // The scalar mul makes the tracked degree go over the message modulus, but the
            // encrypted value is 0, so set the degree to its actual value to go through the
            // checked version, which still validates the noise
            for block in d_ct_input2.ciphertext.info.blocks.iter_mut() {
                block.degree = crate::shortint::ciphertext::Degree::new(0);
            }

            let squashed = cuda_noise_squashing_key
                .squash_radix_ciphertext_noise(&cuda_sks, &d_ct_input2.ciphertext, local_streams)
                .unwrap();
            local_streams.synchronize();
            squashed
        })
        .collect();

    let vector_pattern_cpu: Vec<_> = res
        .into_iter()
        .map(
            |(_input, _after_dp, _ks_result, _drift_technique_result, _ms_result, pbs_result)| {
                pbs_result.as_ct_128_cpu(&streams)
            },
        )
        .collect();

    let vector_non_pattern_cpu: Vec<_> = vector_non_pattern
        .into_par_iter()
        .enumerate()
        .map(|(i, cuda_squashed_radix_ct)| {
            let local_streams = &vec_local_streams[i % local_stream_count];
            let squashed_noise_ct_cpu =
                cuda_squashed_radix_ct.to_squashed_noise_radix_ciphertext(local_streams);
            squashed_noise_ct_cpu.packed_blocks()[0]
                .lwe_ciphertext()
                .clone()
        })
        .collect();

    recorder.write_without_result(vector_pattern_cpu == vector_non_pattern_cpu, None);

    // Compare that all the results are equivalent
    assert_eq!(vector_pattern_cpu, vector_non_pattern_cpu);
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::type_complexity)]
fn encrypt_dp_ks_standard_pbs128_packing_ks_inner_helper_gpu(
    params: AtomicPatternParameters,
    noise_squashing_params: NoiseSquashingParameters,
    noise_squashing_compression_params: NoiseSquashingCompressionParameters,
    single_cks: &crate::integer::ClientKey,
    single_cuda_sks: &CudaServerKey,
    single_noise_squashing_private_key: &NoiseSquashingPrivateKey,
    single_noise_squashing_key: &crate::integer::noise_squashing::NoiseSquashingKey,
    single_cuda_noise_squashing_key: &CudaNoiseSquashingKey,
    single_noise_squashing_compression_private_key: &NoiseSquashingCompressionPrivateKey,
    single_cuda_noise_squashing_compression_key: &CudaNoiseSquashingCompressionKey,
    msg: u64,
    scalar_for_multiplication: u64,
    br_input_modulus_log: CiphertextModulusLog,
    streams: &CudaStreams,
) -> (
    Vec<(
        DecryptionAndNoiseResult,
        DecryptionAndNoiseResult,
        DecryptionAndNoiseResult,
        DecryptionAndNoiseResult,
        DecryptionAndNoiseResult,
        DecryptionAndNoiseResult,
    )>,
    Vec<DecryptionAndNoiseResult>,
) {
    let thread_cks: crate::integer::ClientKey;
    let thread_cuda_sks: CudaServerKey;
    let thread_noise_squashing_private_key: NoiseSquashingPrivateKey;
    let thread_noise_squashing_key: crate::integer::noise_squashing::NoiseSquashingKey;
    let thread_cuda_noise_squashing_key: CudaNoiseSquashingKey;
    let thread_noise_squashing_compression_private_key: NoiseSquashingCompressionPrivateKey;
    let thread_cuda_noise_squashing_compression_key: CudaNoiseSquashingCompressionKey;
    let (
        cks,
        cuda_sks,
        noise_squashing_private_key,
        noise_squashing_key,
        cuda_noise_squashing_key,
        noise_squashing_compression_private_key,
        cuda_noise_squashing_compression_key,
    ) = if should_use_single_key_debug() {
        (
            single_cks,
            single_cuda_sks,
            single_noise_squashing_private_key,
            single_noise_squashing_key,
            single_cuda_noise_squashing_key,
            single_noise_squashing_compression_private_key,
            single_cuda_noise_squashing_compression_key,
        )
    } else {
        thread_cks = crate::integer::ClientKey::new(params);
        let thread_compressed_server_key =
            CompressedServerKey::new_radix_compressed_server_key(&thread_cks);
        thread_cuda_sks =
            CudaServerKey::decompress_from_cpu(&thread_compressed_server_key, streams);

        thread_noise_squashing_private_key = NoiseSquashingPrivateKey::new(noise_squashing_params);
        let thread_compressed_noise_squashing_compression_key =
            thread_cks.new_compressed_noise_squashing_key(&thread_noise_squashing_private_key);
        thread_noise_squashing_key = thread_compressed_noise_squashing_compression_key.decompress();
        thread_cuda_noise_squashing_key =
            thread_compressed_noise_squashing_compression_key.decompress_to_cuda(streams);
        thread_noise_squashing_compression_private_key =
            NoiseSquashingCompressionPrivateKey::new(noise_squashing_compression_params);
        let thread_noise_squashing_compression_key = thread_noise_squashing_private_key
            .new_noise_squashing_compression_key(&thread_noise_squashing_compression_private_key);
        thread_cuda_noise_squashing_compression_key =
            CudaNoiseSquashingCompressionKey::from_noise_squashing_compression_key(
                &thread_noise_squashing_compression_key,
                streams,
            );
        (
            &thread_cks,
            &thread_cuda_sks,
            &thread_noise_squashing_private_key,
            &thread_noise_squashing_key,
            &thread_cuda_noise_squashing_key,
            &thread_noise_squashing_compression_private_key,
            &thread_cuda_noise_squashing_compression_key,
        )
    };

    let modulus_switch_config = cuda_noise_squashing_key.noise_simulation_modulus_switch_config();

    let bsk_polynomial_size = noise_squashing_key.key.polynomial_size();
    let bsk_glwe_size = noise_squashing_key.key.glwe_size();

    // The PBS128 input is encoded with the compute parameters, which share their message and
    // carry moduli with the noise squashing parameters (enforced at key generation). The input
    // cleartext space drives the number of boxes of the LUT.
    let pbs128_input_cleartext_space = params.message_modulus().0 * params.carry_modulus().0;

    // The PBS128 output, and therefore the packing output, is encoded with the moduli of the
    // noise squashing compression parameters, which only drive the delta of the LUT. The pfail
    // test inflates the carry modulus of these parameters to fail more frequently while keeping
    // the input precision untouched.
    assert_eq!(
        noise_squashing_compression_params.ciphertext_modulus,
        noise_squashing_params.ciphertext_modulus(),
        "Packing output modulus is expected to match the PBS128 output modulus"
    );
    let output_encoding = ShortintEncoding {
        ciphertext_modulus: noise_squashing_params.ciphertext_modulus(),
        message_modulus: noise_squashing_compression_params.message_modulus,
        carry_modulus: noise_squashing_compression_params.carry_modulus,
        padding_bit: PaddingBit::Yes,
    };

    let id_lut_cpu = generate_programmable_bootstrap_glwe_lut(
        bsk_polynomial_size,
        bsk_glwe_size,
        pbs128_input_cleartext_space.try_into().unwrap(),
        output_encoding.ciphertext_modulus,
        output_encoding.delta(),
        |x| x,
    );
    let id_lut_gpu = CudaGlweCiphertextList::from_glwe_ciphertext(&id_lut_cpu, streams);

    let lwe_per_glwe = cuda_noise_squashing_compression_key.lwe_per_glwe;

    let input_zeros: Vec<_> = (0..lwe_per_glwe.0).map(|_| cks.key.encrypt(msg)).collect();

    let cuda_block_info = crate::integer::gpu::ciphertext::info::CudaBlockInfo {
        degree: crate::shortint::ciphertext::Degree::new(params.message_modulus().0 - 1),
        message_modulus: params.message_modulus(),
        carry_modulus: params.carry_modulus(),
        atomic_pattern: params.atomic_pattern(),
        noise_level: crate::shortint::parameters::NoiseLevel::NOMINAL,
    };
    let mut cuda_side_resources: Vec<CudaSideResources> = (0..input_zeros.len())
        .map(|_| {
            CudaSideResources::new_from_noise_squashing_key(
                cuda_noise_squashing_key,
                streams,
                cuda_block_info,
            )
        })
        .collect();

    let input_zero_as_lwe: Vec<_> = input_zeros
        .iter()
        .map(|ct| {
            let d_ct_input = CudaUnsignedRadixCiphertext::from_radix_ciphertext(
                &crate::integer::RadixCiphertext::from_blocks(vec![ct.clone()]),
                streams,
            );
            CudaDynLwe::U64(d_ct_input.ciphertext.d_blocks)
        })
        .collect();

    let (before_packing_gpu, after_packing_gpu) = dp_ks_any_ms_standard_pbs128_packing_ks(
        input_zero_as_lwe,
        scalar_for_multiplication,
        cuda_sks,
        modulus_switch_config,
        cuda_noise_squashing_key,
        br_input_modulus_log,
        &id_lut_gpu,
        &cuda_noise_squashing_compression_key.packing_key_switching_key,
        &mut cuda_side_resources,
    );

    let before_packing: Vec<_> = before_packing_gpu
        .into_iter()
        .map(
            |(
                input_gpu,
                after_dp_gpu,
                after_ks_gpu,
                after_drift_gpu,
                after_ms_gpu,
                after_pbs128_gpu,
            )| {
                match &cks.key.atomic_pattern {
                    AtomicPatternClientKey::Standard(standard_atomic_pattern_client_key) => {
                        let params = standard_atomic_pattern_client_key.parameters;
                        let u64_encoding = ShortintEncoding {
                            ciphertext_modulus: params.ciphertext_modulus(),
                            message_modulus: params.message_modulus(),
                            carry_modulus: params.carry_modulus(),
                            padding_bit: PaddingBit::Yes,
                        };
                        let large_lwe_secret_key =
                            standard_atomic_pattern_client_key.large_lwe_secret_key();
                        let small_lwe_secret_key =
                            standard_atomic_pattern_client_key.small_lwe_secret_key();

                        let input_ct = input_gpu.as_ct_64_cpu(streams);
                        let after_dp_ct = after_dp_gpu.as_ct_64_cpu(streams);
                        let after_ks_ct = after_ks_gpu.as_ct_64_cpu(streams);
                        let before_ms_gpu: &CudaDynLwe =
                            after_drift_gpu.as_ref().unwrap_or(&after_ks_gpu);
                        let before_ms_ct = before_ms_gpu.as_ct_64_cpu(streams);
                        let after_ms_dyn = after_ms_gpu.as_dyn_mod_switched_lwe_cpu(
                            &cuda_side_resources[0],
                            br_input_modulus_log,
                        );
                        let after_pbs128_ct = after_pbs128_gpu.as_ct_128_cpu(streams);
                        (
                            DecryptionAndNoiseResult::new_from_lwe(
                                &input_ct,
                                &large_lwe_secret_key,
                                msg,
                                &u64_encoding,
                            ),
                            DecryptionAndNoiseResult::new_from_lwe(
                                &after_dp_ct,
                                &large_lwe_secret_key,
                                msg,
                                &u64_encoding,
                            ),
                            DecryptionAndNoiseResult::new_from_lwe(
                                &after_ks_ct,
                                &small_lwe_secret_key,
                                msg,
                                &u64_encoding,
                            ),
                            DecryptionAndNoiseResult::new_from_lwe(
                                &before_ms_ct,
                                &small_lwe_secret_key,
                                msg,
                                &u64_encoding,
                            ),
                            {
                                let small_lwe_secret_key_dyn =
                                    cks.key.small_lwe_secret_key_as_dyn();
                                DecryptionAndNoiseResult::new_from_dyn_modswitched_lwe(
                                    &after_ms_dyn,
                                    &small_lwe_secret_key_dyn,
                                    msg,
                                )
                            },
                            DecryptionAndNoiseResult::new_from_lwe(
                                &after_pbs128_ct,
                                &noise_squashing_private_key
                                    .key
                                    .post_noise_squashing_lwe_secret_key(),
                                msg.into(),
                                &output_encoding,
                            ),
                        )
                    }
                    AtomicPatternClientKey::KeySwitch32(_ks32_atomic_pattern_client_key) => {
                        panic!("KS32 atomic pattern not supported for GPU yet");
                    }
                }
            },
        )
        .collect();
    let after_packing_list = after_packing_gpu.to_glwe_ciphertext_list(streams);
    let after_packing = GlweCiphertext::from_container(
        after_packing_list.clone().into_container(),
        after_packing_list.polynomial_size(),
        after_packing_list.ciphertext_modulus(),
    );
    let after_packing = DecryptionAndNoiseResult::new_from_glwe(
        &after_packing,
        noise_squashing_compression_private_key
            .key
            .post_packing_ks_key(),
        lwe_per_glwe,
        msg.into(),
        &output_encoding,
    );

    assert_eq!(after_packing.len(), lwe_per_glwe.0);

    (before_packing, after_packing)
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::type_complexity)]
fn encrypt_dp_ks_standard_pbs128_packing_ks_noise_helper_gpu(
    params: AtomicPatternParameters,
    noise_squashing_params: NoiseSquashingParameters,
    noise_squashing_compression_params: NoiseSquashingCompressionParameters,
    single_cks: &crate::integer::ClientKey,
    single_cuda_sks: &CudaServerKey,
    single_noise_squashing_private_key: &NoiseSquashingPrivateKey,
    single_noise_squashing_key: &crate::integer::noise_squashing::NoiseSquashingKey,
    single_cuda_noise_squashing_key: &CudaNoiseSquashingKey,
    single_noise_squashing_compression_private_key: &NoiseSquashingCompressionPrivateKey,
    single_cuda_noise_squashing_compression_key: &CudaNoiseSquashingCompressionKey,
    msg: u64,
    scalar_for_multiplication: u64,
    br_input_modulus_log: CiphertextModulusLog,
    streams: &CudaStreams,
) -> (
    Vec<(
        NoiseSample,
        NoiseSample,
        NoiseSample,
        NoiseSample,
        NoiseSample,
        NoiseSample,
    )>,
    Vec<NoiseSample>,
) {
    let (before_compression, after_compression) =
        encrypt_dp_ks_standard_pbs128_packing_ks_inner_helper_gpu(
            params,
            noise_squashing_params,
            noise_squashing_compression_params,
            single_cks,
            single_cuda_sks,
            single_noise_squashing_private_key,
            single_noise_squashing_key,
            single_cuda_noise_squashing_key,
            single_noise_squashing_compression_private_key,
            single_cuda_noise_squashing_compression_key,
            msg,
            scalar_for_multiplication,
            br_input_modulus_log,
            streams,
        );

    (
        before_compression
            .into_iter()
            .map(
                |(input, after_dp, after_ks, after_drift, after_ms, after_pbs)| {
                    (
                        input
                            .get_noise_if_decryption_was_correct()
                            .expect("Decryption Failed"),
                        after_dp
                            .get_noise_if_decryption_was_correct()
                            .expect("Decryption Failed"),
                        after_ks
                            .get_noise_if_decryption_was_correct()
                            .expect("Decryption Failed"),
                        after_drift
                            .get_noise_if_decryption_was_correct()
                            .expect("Decryption Failed"),
                        after_ms
                            .get_noise_if_decryption_was_correct()
                            .expect("Decryption Failed"),
                        after_pbs
                            .get_noise_if_decryption_was_correct()
                            .expect("Decryption Failed"),
                    )
                },
            )
            .collect(),
        after_compression
            .into_iter()
            .map(|after_compression| {
                after_compression
                    .get_noise_if_decryption_was_correct()
                    .expect("Decryption Failed")
            })
            .collect(),
    )
}

#[allow(clippy::too_many_arguments)]
fn encrypt_dp_ks_standard_pbs128_packing_ks_pfail_helper_gpu(
    params: AtomicPatternParameters,
    noise_squashing_params: NoiseSquashingParameters,
    noise_squashing_compression_params: NoiseSquashingCompressionParameters,
    single_cks: &crate::integer::ClientKey,
    single_cuda_sks: &CudaServerKey,
    single_noise_squashing_private_key: &NoiseSquashingPrivateKey,
    single_noise_squashing_key: &crate::integer::noise_squashing::NoiseSquashingKey,
    single_cuda_noise_squashing_key: &CudaNoiseSquashingKey,
    single_noise_squashing_compression_private_key: &NoiseSquashingCompressionPrivateKey,
    single_cuda_noise_squashing_compression_key: &CudaNoiseSquashingCompressionKey,
    msg: u64,
    scalar_for_multiplication: u64,
    br_input_modulus_log: CiphertextModulusLog,
    streams: &CudaStreams,
) -> Vec<DecryptionAndNoiseResult> {
    let (_before_packing, after_packing) =
        encrypt_dp_ks_standard_pbs128_packing_ks_inner_helper_gpu(
            params,
            noise_squashing_params,
            noise_squashing_compression_params,
            single_cks,
            single_cuda_sks,
            single_noise_squashing_private_key,
            single_noise_squashing_key,
            single_cuda_noise_squashing_key,
            single_noise_squashing_compression_private_key,
            single_cuda_noise_squashing_compression_key,
            msg,
            scalar_for_multiplication,
            br_input_modulus_log,
            streams,
        );

    after_packing
}

fn noise_check_encrypt_dp_ks_standard_pbs128_packing_ks_noise_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let recorder = TestJsonRecorder::new_gpu(
        &meta_params,
        filename_suffix,
        Layer::Integer,
        TestedAtomicPattern::EncryptDpKsStandardPbs128PackingKs,
        TestKind::Noise,
    );
    let (atomic_params, noise_squashing_params, noise_squashing_compression_params) = {
        let meta_noise_squashing_params = meta_params.noise_squashing_parameters.unwrap();
        (
            meta_params.compute_parameters,
            meta_noise_squashing_params.parameters,
            meta_noise_squashing_params.compression_parameters.unwrap(),
        )
    };
    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));

    let cks = crate::integer::ClientKey::new(atomic_params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

    let noise_squashing_private_key = NoiseSquashingPrivateKey::new(noise_squashing_params);
    let compressed_noise_squashing_compression_key =
        cks.new_compressed_noise_squashing_key(&noise_squashing_private_key);
    let noise_squashing_key = compressed_noise_squashing_compression_key.decompress();
    let cuda_noise_squashing_key =
        compressed_noise_squashing_compression_key.decompress_to_cuda(&streams);
    let noise_squashing_compression_private_key =
        NoiseSquashingCompressionPrivateKey::new(noise_squashing_compression_params);
    let noise_squashing_compression_key = noise_squashing_private_key
        .new_noise_squashing_compression_key(&noise_squashing_compression_private_key);
    let cuda_noise_squashing_compression_key =
        CudaNoiseSquashingCompressionKey::from_noise_squashing_compression_key(
            &noise_squashing_compression_key,
            &streams,
        );

    let noise_simulation_ksk =
        NoiseSimulationLweKeyswitchKey::new_from_atomic_pattern_parameters(atomic_params);
    let noise_simulation_bsk =
        NoiseSimulationGenericBootstrapKey::new_from_atomic_pattern_parameters(atomic_params);
    let noise_simulation_modulus_switch_config =
        NoiseSimulationModulusSwitchConfig::new_from_atomic_pattern_parameters(atomic_params);
    let noise_simulation_bsk128 = NoiseSimulationGenericBootstrapKey128::new_from_parameters(
        atomic_params,
        noise_squashing_params,
    );
    let noise_simulation_packing_key =
        NoiseSimulationLwePackingKeyswitchKey::new_from_noise_squashing_parameters(
            noise_squashing_params,
            noise_squashing_compression_params,
        );

    assert!(noise_simulation_bsk.matches_actual_bsk_gpu(&cuda_sks.bootstrapping_key));

    assert!(noise_simulation_bsk128
        .matches_actual_shortint_noise_squashing_key(&noise_squashing_key.key));
    assert!(noise_simulation_packing_key.matches_actual_pksk(
        noise_squashing_compression_key
            .key
            .packing_key_switching_key()
    ));

    let br_input_modulus_log = noise_squashing_key.key.br_input_modulus_log();

    let max_scalar_mul = cuda_sks.max_noise_level.get();

    let noise_simulation_accumulator = NoiseSimulationGlwe::new(
        noise_simulation_bsk128
            .output_glwe_size()
            .to_glwe_dimension(),
        noise_simulation_bsk128.output_polynomial_size(),
        Variance(0.0),
        noise_simulation_bsk128.modulus(),
    );

    let (_before_packing_sim, after_packing_sim) = {
        let noise_simulation = NoiseSimulationLwe::encrypt(&cks.key, 0);
        dp_ks_any_ms_standard_pbs128_packing_ks(
            vec![noise_simulation; cuda_noise_squashing_compression_key.lwe_per_glwe.0],
            max_scalar_mul,
            &noise_simulation_ksk,
            noise_simulation_modulus_switch_config.as_ref(),
            &noise_simulation_bsk128,
            br_input_modulus_log,
            &noise_simulation_accumulator,
            &noise_simulation_packing_key,
            &mut vec![(); cuda_noise_squashing_compression_key.lwe_per_glwe.0],
        )
    };

    let after_packing_sim = after_packing_sim.into_lwe();

    // Check that the circuit is correct with respect to core implementation, i.e. does not crash on
    // dimension checks
    let (expected_lwe_dimension_out, expected_modulus_f64_out) = {
        let pksk = noise_squashing_compression_key
            .key
            .packing_key_switching_key();

        let out_glwe_dim = pksk.output_key_glwe_dimension();
        let out_poly_size = pksk.output_key_polynomial_size();

        (
            out_glwe_dim.to_equivalent_lwe_dimension(out_poly_size),
            pksk.ciphertext_modulus().raw_modulus_float(),
        )
    };

    assert_eq!(
        after_packing_sim.lwe_dimension(),
        expected_lwe_dimension_out
    );
    assert_eq!(
        after_packing_sim.modulus().as_f64(),
        expected_modulus_f64_out
    );

    let cleartext_modulus = atomic_params.message_modulus().0 * atomic_params.carry_modulus().0;
    let mut noise_samples_after_packing = vec![];

    let sample_count_per_msg =
        1000usize.div_ceil(cuda_noise_squashing_compression_key.lwe_per_glwe.0);
    let chunk_size = 4;
    let vec_local_streams = (0..chunk_size)
        .map(|_| CudaStreams::new_single_gpu(GpuIndex::new(gpu_index)))
        .collect::<Vec<_>>();
    for _i in 0..cleartext_modulus {
        let current_noise_samples_after_packing: Vec<_> = (0..sample_count_per_msg)
            .collect::<Vec<_>>()
            .chunks(chunk_size)
            .flat_map(|chunk| {
                chunk
                    .into_par_iter()
                    .map(|i| {
                        let local_stream = &vec_local_streams[*i % chunk_size];
                        let (_before_packing, after_packing) =
                            encrypt_dp_ks_standard_pbs128_packing_ks_noise_helper_gpu(
                                atomic_params,
                                noise_squashing_params,
                                noise_squashing_compression_params,
                                &cks,
                                &cuda_sks,
                                &noise_squashing_private_key,
                                &noise_squashing_key,
                                &cuda_noise_squashing_key,
                                &noise_squashing_compression_private_key,
                                &cuda_noise_squashing_compression_key,
                                0,
                                max_scalar_mul,
                                br_input_modulus_log,
                                local_stream,
                            );
                        after_packing
                    })
                    .collect::<Vec<_>>()
            })
            .collect();

        noise_samples_after_packing.extend(current_noise_samples_after_packing);
    }

    let noise_samples_after_packing_flattened: Vec<_> = noise_samples_after_packing
        .into_iter()
        .flatten()
        .map(|x| x.value)
        .collect();

    let mean_variance_result = mean_and_variance_check(
        &noise_samples_after_packing_flattened,
        "after_packing",
        0.0,
        after_packing_sim.variance(),
        noise_squashing_compression_params.packing_ks_key_noise_distribution,
        after_packing_sim.lwe_dimension(),
        after_packing_sim.modulus().as_f64(),
    );

    let post_noise_squashing_bound_is_ok = post_squashing_and_packing_noise_check(
        &noise_samples_after_packing_flattened,
        noise_squashing_compression_params,
    );
    let (mean_variance_ok, variance, mean) = mean_variance_result;
    noise_check(
        &recorder,
        (
            mean_variance_ok && post_noise_squashing_bound_is_ok,
            variance,
            mean,
        ),
        NormalityCheck::NotPerformed,
    );
}

create_gpu_parameterized_stringified_test!(
    noise_check_encrypt_dp_ks_standard_pbs128_packing_ks_noise_gpu {
        TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
        TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    }
);

create_gpu_parameterized_stringified_test!(
    sanity_check_encrypt_dp_ks_standard_pbs128_packing_ks_gpu {
        TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
        TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    }
);

// create_gpu_parameterized_stringified_test!(sanity_check_encrypt_dp_ks_standard_pbs128_gpu {
//     TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
//     TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
// });

fn noise_check_encrypt_dp_ks_standard_pbs128_packing_ks_pfail_gpu(
    meta_params: MetaParameters,
    filename_suffix: &str,
) {
    let function_name = this_function_name!();
    let guard = TestJsonGuard::new(&meta_params, filename_suffix, function_name.as_str()).unwrap();
    let (pfail_test_meta, params, noise_squashing_params, noise_squashing_compression_params) = {
        let (params, noise_squashing_params, mut noise_squashing_compression_params) = {
            let meta_noise_squashing_params = meta_params.noise_squashing_parameters.unwrap();
            (
                meta_params
                    .compute_parameters
                    .with_deterministic_execution(),
                meta_noise_squashing_params
                    .parameters
                    .with_deterministic_execution(),
                meta_noise_squashing_params.compression_parameters.unwrap(),
            )
        };

        let original_message_modulus = noise_squashing_compression_params.message_modulus;
        let original_carry_modulus = noise_squashing_compression_params.carry_modulus;

        // For now only allow 2_2 parameters, and see later for heuristics to use
        assert_eq!(original_message_modulus.0, 4);
        assert_eq!(original_carry_modulus.0, 4);
        assert_eq!(
            noise_squashing_params.message_modulus(),
            original_message_modulus
        );
        assert_eq!(
            noise_squashing_params.carry_modulus(),
            original_carry_modulus
        );

        // The measurement point is the output of the packing keyswitch. The 2_2 encoding is not
        // what drives the noise squashing and packing parameters: they are designed so that the
        // noise after packing stays below 2^70 under the 2^128 ciphertext modulus with a failure
        // probability of 2^-128 (see post_squashing_and_packing_noise_check), which is far more
        // restrictive than what the 2_2 encoding requires.
        // Exceeding that bound is equivalent to a decryption failure for an encoding with
        // delta / 2 = 2^70, i.e. delta = 2^71, that is 128 - 71 = 57 bits of precision with
        // padding, or 56 bits of precision without padding.
        let ciphertext_modulus_log2: u32 = noise_squashing_compression_params
            .ciphertext_modulus
            .into_modulus_log()
            .0
            .try_into()
            .unwrap();
        let noise_bound_log2 = 70;
        let noise_bound_pfail = 2.0f64.powi(-128);
        // Remove the padding bit and the bit that must not be touched by the noise to decrypt
        // properly
        let noise_bound_precision = ciphertext_modulus_log2 - noise_bound_log2 - 2;

        assert_eq!(noise_bound_precision, 56);

        let message_modulus_log2 = original_message_modulus.0.ilog2();
        // Keep the message modulus and inflate the carry modulus to reach the given precision
        let carry_modulus_for_precision = |precision: u32| {
            assert!(precision > message_modulus_log2);
            CarryModulus(1 << (precision - message_modulus_log2))
        };

        let original_pfail_and_precision = PfailAndPrecision::new(
            noise_bound_pfail,
            original_message_modulus,
            carry_modulus_for_precision(noise_bound_precision),
        );

        // Use a larger precision for the output encoding of the PBS128 to fail more frequently.
        // The input precision is untouched: the LUT keeps the box count of the 2_2 input and only
        // its output delta changes, which does not affect the noise of the blind rotation.
        // The moduli of the compression parameters are used neither by the key generation
        // nor by the packing keyswitch, so the computation is the same as in the noise
        // test.
        let pfail_precision = 61;
        let pfail_carry_modulus = carry_modulus_for_precision(pfail_precision);

        let new_expected_pfail_and_precision = original_pfail_and_precision
            .equivalent_for_msg_and_carry_moduli(original_message_modulus, pfail_carry_modulus);

        noise_squashing_compression_params.carry_modulus = pfail_carry_modulus;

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

        (
            pfail_test_meta,
            params,
            noise_squashing_params,
            noise_squashing_compression_params,
        )
    };

    let gpu_index = 0;
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));

    let cks = crate::integer::ClientKey::new(params);
    let compressed_server_key = CompressedServerKey::new_radix_compressed_server_key(&cks);
    let cuda_sks = CudaServerKey::decompress_from_cpu(&compressed_server_key, &streams);

    let noise_squashing_private_key = NoiseSquashingPrivateKey::new(noise_squashing_params);
    let compressed_noise_squashing_compression_key =
        cks.new_compressed_noise_squashing_key(&noise_squashing_private_key);
    let noise_squashing_key = compressed_noise_squashing_compression_key.decompress();
    let cuda_noise_squashing_key =
        compressed_noise_squashing_compression_key.decompress_to_cuda(&streams);
    let noise_squashing_compression_private_key =
        NoiseSquashingCompressionPrivateKey::new(noise_squashing_compression_params);
    let noise_squashing_compression_key = noise_squashing_private_key
        .new_noise_squashing_compression_key(&noise_squashing_compression_private_key);
    let cuda_noise_squashing_compression_key =
        CudaNoiseSquashingCompressionKey::from_noise_squashing_compression_key(
            &noise_squashing_compression_key,
            &streams,
        );

    let br_input_modulus_log = noise_squashing_key.key.br_input_modulus_log();

    let max_scalar_mul = cuda_sks.max_noise_level.get();

    let lwe_per_glwe: u32 = cuda_noise_squashing_compression_key
        .lwe_per_glwe
        .0
        .try_into()
        .unwrap();

    // Each run packs lwe_per_glwe ciphertexts and each of them is a sample
    let total_samples = pfail_test_meta.total_runs_for_expected_fails();
    let total_runs = total_samples.div_ceil(lwe_per_glwe);
    let total_runs: usize = total_runs.try_into().unwrap();

    println!("Actual runs with {lwe_per_glwe} samples per run: {total_runs}");

    // Parallelize the runs over dedicated streams, one per rayon thread. Set
    // CUDA_DEVICE_MAX_CONNECTIONS=32 (default is 8) so the concurrent streams do not serialize on
    // the hardware queues.
    let num_streams = 16;
    let thread_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(num_streams)
        .build()
        .unwrap();
    let vec_local_streams = (0..num_streams)
        .map(|_| CudaStreams::new_single_gpu(GpuIndex::new(gpu_index)))
        .collect::<Vec<_>>();

    let measured_fails: f64 = thread_pool.install(|| {
        (0..total_runs as u32)
            .into_par_iter()
            .map(|run_idx| {
                let local_streams = &vec_local_streams[rayon::current_thread_index().unwrap_or(0)];
                // The last run may produce more samples than needed to reach the total, ignore
                // the extra ones so that the measured pfail is computed on the exact number of
                // samples
                let samples_for_run: usize = (total_samples - run_idx * lwe_per_glwe)
                    .min(lwe_per_glwe)
                    .try_into()
                    .unwrap();
                let after_packing_decryption_results =
                    encrypt_dp_ks_standard_pbs128_packing_ks_pfail_helper_gpu(
                        params,
                        noise_squashing_params,
                        noise_squashing_compression_params,
                        &cks,
                        &cuda_sks,
                        &noise_squashing_private_key,
                        &noise_squashing_key,
                        &cuda_noise_squashing_key,
                        &noise_squashing_compression_private_key,
                        &cuda_noise_squashing_compression_key,
                        0,
                        max_scalar_mul,
                        br_input_modulus_log,
                        local_streams,
                    );
                after_packing_decryption_results
                    .iter()
                    .take(samples_for_run)
                    .map(|x| x.failure_as_f64())
                    .sum::<f64>()
            })
            .sum()
    });

    let test_result = PfailTestResult { measured_fails };

    pfail_check(&pfail_test_meta, test_result, &guard);
}

create_gpu_parameterized_stringified_test!(
    noise_check_encrypt_dp_ks_standard_pbs128_packing_ks_pfail_gpu {
        TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
        TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    }
);
