use crate::core_crypto::gpu::CudaStreams;
use crate::integer::ciphertext::{
    PrfReRandomizationContext, RadixCiphertext, ReRandomizationHashAlgo, ReRandomizationSeedHasher,
    SignedRadixCiphertext,
};
use crate::integer::gpu::ciphertext::re_randomization::CudaReRandomizationKey;
use crate::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
use crate::integer::gpu::server_key::radix::tests_long_run::OpSequenceGpuMultiDeviceFunctionExecutor;
use crate::integer::gpu::server_key::radix::tests_unsigned::create_gpu_parameterized_test;
use crate::integer::gpu::{CudaOprfServerKey, CudaServerKey};
use crate::integer::oprf::{CompressedOprfServerKey, OprfPrivateKey};
use crate::integer::server_key::radix_parallel::bitonic_shuffle::BitonicShuffleKeySize;
use crate::integer::server_key::radix_parallel::tests_unsigned::test_oprf::{
    oprf_almost_uniformity_test, oprf_any_range_test, oprf_compare_plain_test,
    oprf_uniformity_test, oprf_zero_input_bits_test, pseudo_random_integer_and_rerand_test,
    OprfReRandTestRunner,
};
use crate::integer::{ClientKey, CompactPrivateKey, CompactPublicKey, ServerKey};
use crate::shortint::oprf::test::all_oprf_versions;
use crate::shortint::oprf::{OprfVersion, VersionedOprfSeed};
use crate::shortint::parameters::test_params::TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
use crate::shortint::parameters::{
    TestParameters, PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use core::num::NonZeroU64;
use tfhe_csprng::seeders::Seed;

create_gpu_parameterized_test!(oprf_uniformity_unsigned {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
});
create_gpu_parameterized_test!(oprf_any_range_unsigned {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
});
create_gpu_parameterized_test!(oprf_almost_uniformity_unsigned {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
});
create_gpu_parameterized_test!(oprf_zero_input_bits_unsigned {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128
});

create_gpu_parameterized_test!(pseudo_random_integer_and_rerand {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(oprf_cpu_gpu_equivalence {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(oprf_shuffle_version_error {
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(oprf_compare_plain_unsigned {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

fn oprf_uniformity_unsigned<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_integer_bounded,
    );
    oprf_uniformity_test(param, executor);
}

fn oprf_any_range_unsigned<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_custom_range,
    );
    oprf_any_range_test(param, executor);
}

fn oprf_zero_input_bits_unsigned<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_custom_range,
    );
    oprf_zero_input_bits_test(param, executor);
}

fn oprf_almost_uniformity_unsigned<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_custom_range,
    );
    oprf_almost_uniformity_test(param, executor);
}

fn oprf_compare_plain_unsigned<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_integer,
    );
    oprf_compare_plain_test(param, executor, |cks, img| cks.decrypt::<u64>(img) as i128);
}

// PRF + rerand

/// GPU implementation of [`OprfReRandTestRunner`].
///
/// Uses a derived compact public key (no key-switch) for re-randomization, mirroring the CPU
/// executor.
struct GpuOprfReRandTestRunner {
    state: Option<GpuOprfReRandState>,
}

struct GpuOprfReRandState {
    streams: CudaStreams,
    sks: CudaServerKey,
    oprf_sks: CudaOprfServerKey,
    rerand_cpk: CompactPublicKey,
}

impl GpuOprfReRandState {
    fn rerand_key(&self) -> CudaReRandomizationKey<'_> {
        CudaReRandomizationKey::DerivedCPKWithoutKeySwitch {
            cpk: &self.rerand_cpk,
        }
    }
}

impl GpuOprfReRandTestRunner {
    fn new() -> Self {
        Self { state: None }
    }

    fn state(&self) -> &GpuOprfReRandState {
        self.state.as_ref().expect("setup was not properly called")
    }
}

impl OprfReRandTestRunner for GpuOprfReRandTestRunner {
    fn setup(&mut self, param: TestParameters) -> ClientKey {
        let cks = ClientKey::new(param);

        let streams = CudaStreams::new_multi_gpu();

        let sks = CudaServerKey::new(&cks, &streams);

        // Derived compact public key, re-using the compute secret key
        // legacy rerand not covered by this test
        let privk: CompactPrivateKey<&[u64]> = (&cks).try_into().unwrap();
        let rerand_cpk = CompactPublicKey::new(&privk);

        let oprf_pk = OprfPrivateKey::new(&cks);
        let compressed_oprf_sk = CompressedOprfServerKey::new(&oprf_pk, &cks).unwrap();
        let oprf_sks = CudaOprfServerKey::decompress_from_cpu(&compressed_oprf_sk, &streams);

        self.state = Some(GpuOprfReRandState {
            streams,
            sks,
            oprf_sks,
            rerand_cpk,
        });

        cks
    }

    fn unsigned_full(
        &mut self,
        prf_seed: VersionedOprfSeed<&[u8]>,
        num_blocks: u64,
        prf_re_randomization_context: &PrfReRandomizationContext,
    ) -> (RadixCiphertext, RadixCiphertext) {
        let state = self.state();
        let rerand_key = state.rerand_key();
        let prf_not_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_unsigned_integer(
                prf_seed,
                num_blocks,
                &state.sks,
                &state.streams,
            );
        let prf_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_unsigned_integer_and_re_randomize(
                prf_seed,
                num_blocks,
                &state.sks,
                &rerand_key,
                prf_re_randomization_context,
                &state.streams,
            )
            .unwrap();

        (
            prf_not_rerand.to_radix_ciphertext(&state.streams),
            prf_rerand.to_radix_ciphertext(&state.streams),
        )
    }

    fn unsigned_bounded(
        &mut self,
        prf_seed: VersionedOprfSeed<&[u8]>,
        random_bit_count: u64,
        num_blocks: u64,
        prf_re_randomization_context: &PrfReRandomizationContext,
    ) -> (RadixCiphertext, RadixCiphertext) {
        let state = self.state();
        let rerand_key = state.rerand_key();
        let prf_not_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_unsigned_integer_bounded(
                prf_seed,
                random_bit_count,
                num_blocks,
                &state.sks,
                &state.streams,
            );
        let prf_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_unsigned_integer_bounded_and_re_randomize(
                prf_seed,
                random_bit_count,
                num_blocks,
                &state.sks,
                &rerand_key,
                prf_re_randomization_context,
                &state.streams,
            )
            .unwrap();

        (
            prf_not_rerand.to_radix_ciphertext(&state.streams),
            prf_rerand.to_radix_ciphertext(&state.streams),
        )
    }

    fn unsigned_custom_range(
        &mut self,
        prf_seed: VersionedOprfSeed<&[u8]>,
        num_input_random_bits: u64,
        excluded_upper_bound: NonZeroU64,
        num_blocks_output: u64,
        prf_re_randomization_context: &PrfReRandomizationContext,
    ) -> (RadixCiphertext, RadixCiphertext) {
        let state = self.state();
        let rerand_key = state.rerand_key();
        let prf_not_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_unsigned_custom_range(
                prf_seed,
                num_input_random_bits,
                excluded_upper_bound,
                num_blocks_output,
                &state.sks,
                &state.streams,
            );
        let prf_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_unsigned_custom_range_and_re_randomize(
                prf_seed,
                num_input_random_bits,
                excluded_upper_bound,
                num_blocks_output,
                &state.sks,
                &rerand_key,
                prf_re_randomization_context,
                &state.streams,
            )
            .unwrap();

        (
            prf_not_rerand.to_radix_ciphertext(&state.streams),
            prf_rerand.to_radix_ciphertext(&state.streams),
        )
    }

    fn signed_full(
        &mut self,
        prf_seed: VersionedOprfSeed<&[u8]>,
        num_blocks: u64,
        prf_re_randomization_context: &PrfReRandomizationContext,
    ) -> (SignedRadixCiphertext, SignedRadixCiphertext) {
        let state = self.state();
        let rerand_key = state.rerand_key();
        let prf_not_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_signed_integer(
                prf_seed,
                num_blocks,
                &state.sks,
                &state.streams,
            );
        let prf_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_signed_integer_and_re_randomize(
                prf_seed,
                num_blocks,
                &state.sks,
                &rerand_key,
                prf_re_randomization_context,
                &state.streams,
            )
            .unwrap();

        (
            prf_not_rerand.to_signed_radix_ciphertext(&state.streams),
            prf_rerand.to_signed_radix_ciphertext(&state.streams),
        )
    }

    fn signed_bounded(
        &mut self,
        prf_seed: VersionedOprfSeed<&[u8]>,
        random_bit_count: u64,
        num_blocks: u64,
        prf_re_randomization_context: &PrfReRandomizationContext,
    ) -> (SignedRadixCiphertext, SignedRadixCiphertext) {
        let state = self.state();
        let rerand_key = state.rerand_key();
        let prf_not_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_signed_integer_bounded(
                prf_seed,
                random_bit_count,
                num_blocks,
                &state.sks,
                &state.streams,
            );
        let prf_rerand = state
            .oprf_sks
            .par_generate_oblivious_pseudo_random_signed_integer_bounded_and_re_randomize(
                prf_seed,
                random_bit_count,
                num_blocks,
                &state.sks,
                &rerand_key,
                prf_re_randomization_context,
                &state.streams,
            )
            .unwrap();

        (
            prf_not_rerand.to_signed_radix_ciphertext(&state.streams),
            prf_rerand.to_signed_radix_ciphertext(&state.streams),
        )
    }
}

fn pseudo_random_integer_and_rerand<P>(param: P)
where
    P: Into<TestParameters>,
{
    pseudo_random_integer_and_rerand_test(param, GpuOprfReRandTestRunner::new());
}

fn oprf_cpu_gpu_equivalence<P>(param: P)
where
    P: Into<TestParameters>,
{
    let cks = ClientKey::new(param.into());
    let streams = CudaStreams::new_multi_gpu();

    let oprf_pk = OprfPrivateKey::new(&cks);
    let compressed_oprf_sk = CompressedOprfServerKey::new(&oprf_pk, &cks).unwrap();
    let cpu_oprf_sks = compressed_oprf_sk.expand().to_fourier();
    let gpu_oprf_sks = CudaOprfServerKey::decompress_from_cpu(&compressed_oprf_sk, &streams);

    let cpu_sks = ServerKey::new_radix_server_key(&cks);
    let gpu_sks = CudaServerKey::new(&cks, &streams);

    let decrypt_blocks = |blocks: &[crate::shortint::Ciphertext]| -> Vec<u64> {
        blocks
            .iter()
            .map(|block| cks.decrypt_one_block(block))
            .collect()
    };

    for version in all_oprf_versions() {
        for raw_seed in [0u128, 1, 0x0123_4567_89ab_cdef, u128::MAX] {
            let seed = VersionedOprfSeed::new(Seed(raw_seed), version);

            let num_blocks = 16;
            let cpu_ct = cpu_oprf_sks
                .par_generate_oblivious_pseudo_random_signed_integer(seed, num_blocks, &cpu_sks);
            let gpu_ct = gpu_oprf_sks
                .par_generate_oblivious_pseudo_random_signed_integer(
                    seed, num_blocks, &gpu_sks, &streams,
                )
                .to_signed_radix_ciphertext(&streams);
            assert_eq!(
                decrypt_blocks(&cpu_ct.blocks),
                decrypt_blocks(&gpu_ct.blocks),
                "CPU and GPU PRF differ (signed full, {version:?}, seed={raw_seed})",
            );

            // An odd count to have a partial last random block, and trivial padding blocks
            let random_bits_count = 7;
            let num_blocks = 8;
            let cpu_ct = cpu_oprf_sks
                .par_generate_oblivious_pseudo_random_unsigned_integer_bounded(
                    seed,
                    random_bits_count,
                    num_blocks,
                    &cpu_sks,
                );
            let gpu_ct = gpu_oprf_sks
                .par_generate_oblivious_pseudo_random_unsigned_integer_bounded(
                    seed,
                    random_bits_count,
                    num_blocks,
                    &gpu_sks,
                    &streams,
                )
                .to_radix_ciphertext(&streams);
            assert_eq!(
                decrypt_blocks(&cpu_ct.blocks),
                decrypt_blocks(&gpu_ct.blocks),
                "CPU and GPU PRF differ (unsigned bounded, {version:?}, seed={raw_seed})",
            );

            let cpu_ct = cpu_oprf_sks.par_generate_oblivious_pseudo_random_signed_integer_bounded(
                seed,
                random_bits_count,
                num_blocks,
                &cpu_sks,
            );
            let gpu_ct = gpu_oprf_sks
                .par_generate_oblivious_pseudo_random_signed_integer_bounded(
                    seed,
                    random_bits_count,
                    num_blocks,
                    &gpu_sks,
                    &streams,
                )
                .to_signed_radix_ciphertext(&streams);
            assert_eq!(
                decrypt_blocks(&cpu_ct.blocks),
                decrypt_blocks(&gpu_ct.blocks),
                "CPU and GPU PRF differ (signed bounded, {version:?}, seed={raw_seed})",
            );

            // Custom range splits the seed on its own path on GPU
            let excluded_upper_bound = NonZeroU64::new(3).unwrap();
            let cpu_custom_range: u64 = cks.decrypt_radix(
                &cpu_oprf_sks.par_generate_oblivious_pseudo_random_unsigned_custom_range(
                    seed,
                    16,
                    excluded_upper_bound,
                    4,
                    &cpu_sks,
                ),
            );
            let gpu_custom_range: u64 = cks.decrypt_radix(
                &gpu_oprf_sks
                    .par_generate_oblivious_pseudo_random_unsigned_custom_range(
                        seed,
                        16,
                        excluded_upper_bound,
                        4,
                        &gpu_sks,
                        &streams,
                    )
                    .to_radix_ciphertext(&streams),
            );
            assert_eq!(
                cpu_custom_range, gpu_custom_range,
                "CPU and GPU custom range PRF differ ({version:?}, seed={raw_seed})",
            );

            for num_blocks in [4u64, 38, 39, 64, 134, 135, 260] {
                let cpu_ct = cpu_oprf_sks.par_generate_oblivious_pseudo_random_unsigned_integer(
                    seed, num_blocks, &cpu_sks,
                );
                let gpu_ct = gpu_oprf_sks
                    .par_generate_oblivious_pseudo_random_unsigned_integer(
                        seed, num_blocks, &gpu_sks, &streams,
                    )
                    .to_radix_ciphertext(&streams);

                assert_eq!(cpu_ct.blocks.len() as u64, num_blocks);
                assert_eq!(
                    decrypt_blocks(&cpu_ct.blocks),
                    decrypt_blocks(&gpu_ct.blocks),
                    "CPU and GPU PRF differ \
                     (unsigned full, {version:?}, num_blocks={num_blocks}, seed={raw_seed})",
                );
            }
        }
    }
}

/// The GPU shuffles generate several chunks of random bits, which [`OprfVersion::V1_6`] does not
/// support: they must return an error like on CPU.
fn oprf_shuffle_version_error<P>(param: P)
where
    P: Into<TestParameters>,
{
    let cks = ClientKey::new(param.into());
    let streams = CudaStreams::new_multi_gpu();

    let oprf_pk = OprfPrivateKey::new(&cks);
    let compressed_oprf_sk = CompressedOprfServerKey::new(&oprf_pk, &cks).unwrap();
    let gpu_oprf_sks = CudaOprfServerKey::decompress_from_cpu(&compressed_oprf_sk, &streams);
    let gpu_sks = CudaServerKey::new(&cks, &streams);

    let privk: CompactPrivateKey<&[u64]> = (&cks).try_into().unwrap();
    let rerand_cpk = CompactPublicKey::new(&privk);
    let rerand_key = CudaReRandomizationKey::DerivedCPKWithoutKeySwitch { cpk: &rerand_cpk };
    let prf_rerand_context = PrfReRandomizationContext::new_with_hasher(
        crate::shortint::public_key::compact::TFHE_PKE_DOMAIN_SEPARATOR,
        ReRandomizationSeedHasher::new(
            ReRandomizationHashAlgo::Shake256,
            crate::shortint::oprf::TFHE_PRF_RERAND_DOMAIN_SEPARATOR,
        ),
    );

    #[allow(deprecated, reason = "OprfVersion::V1_6 is tested until removal")]
    let seed = VersionedOprfSeed::new(Seed(0), OprfVersion::V1_6);
    let key_size = BitonicShuffleKeySize::NumBits(8);
    let data = || -> Vec<CudaUnsignedRadixCiphertext> {
        [0u64, 1]
            .into_iter()
            .map(|value| {
                CudaUnsignedRadixCiphertext::from_radix_ciphertext(
                    &cks.encrypt_radix(value, 4),
                    &streams,
                )
            })
            .collect()
    };
    let is_version_error = |err: crate::Error| err.to_string().contains("OprfVersion::V1_6");

    let Err(err) = gpu_sks.bitonic_shuffle(&gpu_oprf_sks, data(), key_size, seed, &streams) else {
        panic!("the GPU shuffle must reject OprfVersion::V1_6");
    };
    assert!(is_version_error(err));

    let Err(err) = gpu_sks.bitonic_shuffle_and_re_randomize(
        &gpu_oprf_sks,
        data(),
        key_size,
        seed,
        &rerand_key,
        &prf_rerand_context,
        &streams,
    ) else {
        panic!("the GPU re-randomized shuffle must reject OprfVersion::V1_6");
    };
    assert!(is_version_error(err));
}
