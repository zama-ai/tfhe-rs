#[cfg(feature = "boolean")]
use benchmark::params::benchmark_32bits_parameters;
use benchmark::params::{
    core_benchmark_compression_parameters, core_benchmark_parameters,
    core_multi_bit_benchmark_parameters,
};
use benchmark::utilities::{get_param_type, write_to_json, OperatorType, ParamType};
use benchmark::{BenchPackingKsParams, BenchPbsParams};
use benchmark_spec::{get_bench_type, BenchmarkSpec, BenchmarkType, CoreCryptoBench};
use criterion::{Criterion, Throughput};
use itertools::Itertools;
use rayon::prelude::*;
use serde::Serialize;
use std::hint::black_box;
use tfhe::core_crypto::prelude::*;

// TODO Refactor KS, PBS and KS-PBS benchmarks into a single generic function.
fn keyswitch<Scalar: UnsignedTorus + CastInto<usize> + Serialize>(
    criterion: &mut Criterion,
    parameters: &[(String, BenchPbsParams<Scalar>)],
) {
    let cc_bench = CoreCryptoBench::Keyswitch(None);
    let bench_type = get_bench_type();
    let mut bench_group = criterion.benchmark_group(cc_bench.to_string());

    // Create the PRNG
    let mut seeder = new_seeder();
    let seeder = seeder.as_mut();
    let mut encryption_generator =
        EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
    let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());

    for (name, params) in parameters.iter() {
        let lwe_dimension = params.lwe_dimension;
        let glwe_dimension = params.glwe_dimension;
        let polynomial_size = params.polynomial_size;
        let ks_decomp_base_log = params.ks_base_log;
        let ks_decomp_level_count = params.ks_level;

        let lwe_sk =
            allocate_and_generate_new_binary_lwe_secret_key(lwe_dimension, &mut secret_generator);

        let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
            glwe_dimension,
            polynomial_size,
            &mut secret_generator,
        );
        let big_lwe_sk = glwe_sk.into_lwe_secret_key();
        let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
            &big_lwe_sk,
            &lwe_sk,
            ks_decomp_base_log,
            ks_decomp_level_count,
            params.lwe_noise_distribution,
            params.ciphertext_modulus,
            &mut encryption_generator,
        );

        let benchmark_spec = BenchmarkSpec::new_core_crypto(cc_bench, name, bench_type);
        let bench_id = benchmark_spec.to_string();

        match bench_type {
            BenchmarkType::Latency => {
                let ct = allocate_and_encrypt_new_lwe_ciphertext(
                    &big_lwe_sk,
                    Plaintext(Scalar::ONE),
                    params.lwe_noise_distribution,
                    params.ciphertext_modulus,
                    &mut encryption_generator,
                );

                let mut output_ct = LweCiphertext::new(
                    Scalar::ZERO,
                    lwe_sk.lwe_dimension().to_lwe_size(),
                    params.ciphertext_modulus,
                );

                {
                    bench_group.bench_function(&bench_id, |b| {
                        b.iter(|| {
                            keyswitch_lwe_ciphertext(&ksk_big_to_small, &ct, &mut output_ct);
                            black_box(&mut output_ct);
                        })
                    });
                }
            }
            BenchmarkType::Throughput => {
                let mut setup = |batch_size: usize| {
                    let input_cts = (0..batch_size)
                        .map(|_| {
                            allocate_and_encrypt_new_lwe_ciphertext(
                                &big_lwe_sk,
                                Plaintext(Scalar::ONE),
                                params.lwe_noise_distribution,
                                params.ciphertext_modulus,
                                &mut encryption_generator,
                            )
                        })
                        .collect::<Vec<_>>();

                    let output_cts = (0..batch_size)
                        .map(|_| {
                            LweCiphertext::new(
                                Scalar::ZERO,
                                lwe_sk.lwe_dimension().to_lwe_size(),
                                params.ciphertext_modulus,
                            )
                        })
                        .collect::<Vec<_>>();

                    (input_cts, output_cts)
                };
                type Res<Scalar> = (
                    Vec<LweCiphertext<Vec<Scalar>>>, // input_cts
                    Vec<LweCiphertext<Vec<Scalar>>>, // output_cts
                );
                let run = |inputs: &mut Res<Scalar>| {
                    inputs.0.par_iter().zip(inputs.1.par_iter_mut()).for_each(
                        |(input_ct, output_ct)| {
                            keyswitch_lwe_ciphertext(&ksk_big_to_small, input_ct, output_ct);
                        },
                    )
                };
                let elements = {
                    #[cfg(any(feature = "gpu", feature = "hpu"))]
                    {
                        use benchmark::utilities::throughput_num_threads;
                        let blocks: usize = 1;
                        throughput_num_threads(blocks, 1) // FIXME This number of element do not
                                                          // staturate the target machine
                    }
                    #[cfg(not(any(feature = "gpu", feature = "hpu")))]
                    {
                        use benchmark::find_optimal_batch::find_optimal_batch;
                        find_optimal_batch(|inputs, _batch_size| run(inputs), &mut setup) as u64
                    }
                };
                bench_group.throughput(Throughput::Elements(elements));
                bench_group.bench_function(&bench_id, |b| {
                    b.iter_batched(
                        || setup(elements as usize),
                        |mut inputs| run(&mut inputs),
                        criterion::BatchSize::SmallInput,
                    )
                });
            }
        };

        let bit_size = (params.message_modulus.unwrap_or(2) as u32).ilog2();

        write_to_json(
            &benchmark_spec,
            "ks",
            &OperatorType::Atomic,
            bit_size as u64,
            vec![bit_size],
        );
    }
}

/// Keyswitch of lists of ciphertexts, the key being read once for groups of ciphertexts: the
/// latency of a list of [`KEYSWITCH_LIST_LATENCY_CIPHERTEXT_COUNT`] ciphertexts on one thread
/// ([`keyswitch_lwe_ciphertext_list`]), and the throughput of [`par_keyswitch_lwe_ciphertext_list`]
/// on a list of ciphertexts, to compare with the one of [`keyswitch`].
fn keyswitch_list<Scalar: UnsignedTorus + CastInto<usize> + Serialize>(
    criterion: &mut Criterion,
    parameters: &[(String, BenchPbsParams<Scalar>)],
) {
    let cc_bench = CoreCryptoBench::KeyswitchList;
    let bench_type = get_bench_type();
    let mut bench_group = criterion.benchmark_group(cc_bench.to_string());

    // Create the PRNG
    let mut seeder = new_seeder();
    let seeder = seeder.as_mut();
    let mut encryption_generator =
        EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
    let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());

    for (name, params) in parameters.iter() {
        let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key(
            params.lwe_dimension,
            &mut secret_generator,
        );

        let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
            params.glwe_dimension,
            params.polynomial_size,
            &mut secret_generator,
        );
        let big_lwe_sk = glwe_sk.into_lwe_secret_key();
        let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
            &big_lwe_sk,
            &lwe_sk,
            params.ks_base_log,
            params.ks_level,
            params.lwe_noise_distribution,
            params.ciphertext_modulus,
            &mut encryption_generator,
        );

        let benchmark_spec = BenchmarkSpec::new_core_crypto(cc_bench, name, bench_type);
        let bench_id = benchmark_spec.to_string();

        let mut setup = |ciphertext_count: usize| {
            let mut input_list = LweCiphertextList::new(
                Scalar::ZERO,
                big_lwe_sk.lwe_dimension().to_lwe_size(),
                LweCiphertextCount(ciphertext_count),
                params.ciphertext_modulus,
            );

            encrypt_lwe_ciphertext_list(
                &big_lwe_sk,
                &mut input_list,
                &PlaintextList::from_container(vec![Scalar::ONE; ciphertext_count]),
                params.lwe_noise_distribution,
                &mut encryption_generator,
            );

            let output_list = LweCiphertextList::new(
                Scalar::ZERO,
                lwe_sk.lwe_dimension().to_lwe_size(),
                LweCiphertextCount(ciphertext_count),
                params.ciphertext_modulus,
            );

            (input_list, output_list)
        };

        match bench_type {
            BenchmarkType::Latency => {
                let (input_list, mut output_list) = setup(KEYSWITCH_LIST_LATENCY_CIPHERTEXT_COUNT);

                bench_group.bench_function(&bench_id, |b| {
                    b.iter(|| {
                        keyswitch_lwe_ciphertext_list(
                            &ksk_big_to_small,
                            &input_list,
                            &mut output_list,
                        );
                        black_box(&mut output_list);
                    })
                });
            }
            BenchmarkType::Throughput => {
                type Res<Scalar> = (
                    LweCiphertextListOwned<Scalar>, // input_list
                    LweCiphertextListOwned<Scalar>, // output_list
                );
                let run = |inputs: &mut Res<Scalar>| {
                    par_keyswitch_lwe_ciphertext_list(&ksk_big_to_small, &inputs.0, &mut inputs.1);
                };
                let elements = {
                    use benchmark::find_optimal_batch::find_optimal_batch;
                    find_optimal_batch(|inputs, _batch_size| run(inputs), &mut setup) as u64
                };
                bench_group.throughput(Throughput::Elements(elements));
                bench_group.bench_function(&bench_id, |b| {
                    b.iter_batched(
                        || setup(elements as usize),
                        |mut inputs| run(&mut inputs),
                        criterion::BatchSize::SmallInput,
                    )
                });
            }
        };

        let bit_size = (params.message_modulus.unwrap_or(2) as u32).ilog2();

        // The latency is the one of the whole list: not to be mixed with the one of "ks"
        write_to_json(
            &benchmark_spec,
            "ks_list",
            &OperatorType::Atomic,
            bit_size as u64,
            vec![bit_size],
        );
    }
}

/// Number of ciphertexts keyswitched at once in the latency benchmark of [`keyswitch_list`]
const KEYSWITCH_LIST_LATENCY_CIPHERTEXT_COUNT: usize = 64;

fn packing_keyswitch<Scalar, F>(
    criterion: &mut Criterion,
    cc_bench: CoreCryptoBench,
    parameters: &[(String, BenchPackingKsParams<Scalar>)],
    ks_op: F,
) where
    Scalar: UnsignedTorus + CastInto<usize> + Serialize,
    F: Fn(
            &LwePackingKeyswitchKey<Vec<Scalar>>,
            &LweCiphertextList<Vec<Scalar>>,
            &mut GlweCiphertext<Vec<Scalar>>,
        ) + Sync
        + Send,
{
    let bench_type = get_bench_type();
    let mut bench_group = criterion.benchmark_group(cc_bench.to_string());

    // Create the PRNG
    let mut seeder = new_seeder();
    let seeder = seeder.as_mut();
    let mut encryption_generator =
        EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
    let mut secret_generator = SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());

    for (name, params) in parameters.iter() {
        let lwe_dimension = params.lwe_dimension;
        let packing_glwe_dimension = params.packing_ks_glwe_dimension;
        let packing_polynomial_size = params.packing_ks_polynomial_size;
        let packing_ks_decomp_base_log = params.packing_ks_base_log;
        let packing_ks_decomp_level_count = params.packing_ks_level;
        let ciphertext_modulus = params.ciphertext_modulus;
        let count = params.lwe_per_glwe;

        let lwe_sk =
            allocate_and_generate_new_binary_lwe_secret_key(lwe_dimension, &mut secret_generator);

        let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
            packing_glwe_dimension,
            packing_polynomial_size,
            &mut secret_generator,
        );

        let pksk = allocate_and_generate_new_lwe_packing_keyswitch_key(
            &lwe_sk,
            &glwe_sk,
            packing_ks_decomp_base_log,
            packing_ks_decomp_level_count,
            params.packing_ks_key_noise_distribution,
            ciphertext_modulus,
            &mut encryption_generator,
        );

        let benchmark_spec = BenchmarkSpec::new_core_crypto(cc_bench, name, bench_type);
        let bench_id = benchmark_spec.to_string();

        match bench_type {
            BenchmarkType::Latency => {
                let mut input_lwe_list = LweCiphertextList::new(
                    Scalar::ZERO,
                    lwe_sk.lwe_dimension().to_lwe_size(),
                    count,
                    ciphertext_modulus,
                );

                let plaintext_list = PlaintextList::new(
                    Scalar::ZERO,
                    PlaintextCount(input_lwe_list.lwe_ciphertext_count().0),
                );

                encrypt_lwe_ciphertext_list(
                    &lwe_sk,
                    &mut input_lwe_list,
                    &plaintext_list,
                    params.lwe_noise_distribution,
                    &mut encryption_generator,
                );

                let mut output_glwe = GlweCiphertext::new(
                    Scalar::ZERO,
                    glwe_sk.glwe_dimension().to_glwe_size(),
                    glwe_sk.polynomial_size(),
                    ciphertext_modulus,
                );

                {
                    bench_group.bench_function(&bench_id, |b| {
                        b.iter(|| {
                            ks_op(&pksk, &input_lwe_list, &mut output_glwe);
                            black_box(&mut output_glwe);
                        })
                    });
                }
            }
            BenchmarkType::Throughput => {
                let mut setup = |batch_size: usize| {
                    let input_lwe_lists = (0..batch_size)
                        .map(|_| {
                            let mut input_lwe_list = LweCiphertextList::new(
                                Scalar::ZERO,
                                lwe_sk.lwe_dimension().to_lwe_size(),
                                count,
                                ciphertext_modulus,
                            );

                            let plaintext_list = PlaintextList::new(
                                Scalar::ZERO,
                                PlaintextCount(input_lwe_list.lwe_ciphertext_count().0),
                            );

                            encrypt_lwe_ciphertext_list(
                                &lwe_sk,
                                &mut input_lwe_list,
                                &plaintext_list,
                                params.lwe_noise_distribution,
                                &mut encryption_generator,
                            );

                            input_lwe_list
                        })
                        .collect::<Vec<_>>();

                    let output_glwes = (0..batch_size)
                        .map(|_| {
                            GlweCiphertext::new(
                                Scalar::ZERO,
                                glwe_sk.glwe_dimension().to_glwe_size(),
                                glwe_sk.polynomial_size(),
                                ciphertext_modulus,
                            )
                        })
                        .collect::<Vec<_>>();

                    (input_lwe_lists, output_glwes)
                };
                type Res<Scalar> = (
                    Vec<LweCiphertextList<Vec<Scalar>>>, // input_lwe_lists
                    Vec<GlweCiphertext<Vec<Scalar>>>,    // output_glwes
                );
                let run = |inputs: &mut Res<Scalar>| {
                    inputs.0.par_iter().zip(inputs.1.par_iter_mut()).for_each(
                        |(input_lwe_list, output_glwe)| {
                            ks_op(&pksk, input_lwe_list, output_glwe);
                        },
                    )
                };
                let elements = {
                    #[cfg(any(feature = "gpu", feature = "hpu"))]
                    {
                        use benchmark::utilities::throughput_num_threads;
                        let blocks: usize = 1;
                        throughput_num_threads(blocks, 1) // FIXME This number of element do not
                                                          // staturate the target machine
                    }
                    #[cfg(not(any(feature = "gpu", feature = "hpu")))]
                    {
                        use benchmark::find_optimal_batch::find_optimal_batch;
                        find_optimal_batch(|inputs, _batch_size| run(inputs), &mut setup) as u64
                    }
                };
                bench_group.throughput(Throughput::Elements(elements));
                bench_group.bench_function(&bench_id, |b| {
                    b.iter_batched(
                        || setup(elements as usize),
                        |mut inputs| run(&mut inputs),
                        criterion::BatchSize::SmallInput,
                    )
                });
            }
        };

        write_to_json(
            &benchmark_spec,
            "packing_ks",
            &OperatorType::Atomic,
            1u64,
            vec![1u32],
        );
    }
}

#[cfg(feature = "gpu")]
mod cuda {
    use benchmark::params::{core_benchmark_parameters, core_multi_bit_benchmark_parameters};
    use benchmark::utilities::{
        cuda_local_keys_core, cuda_local_streams_core, throughput_num_threads, write_to_json,
        CpuKeys, CpuKeysBuilder, CudaIndexes, CudaLocalKeys, OperatorType,
    };
    use benchmark::BenchPbsParams;
    use benchmark_spec::{
        get_bench_type, BenchmarkSpec, BenchmarkType, CoreCryptoBench, KsIndices, KsVariant,
        PrecisionTag,
    };
    use criterion::{Criterion, Throughput};
    use itertools::Itertools;
    use rayon::prelude::*;
    use serde::Serialize;
    use std::hint::black_box;
    use tfhe::core_crypto::gpu::glwe_ciphertext_list::CudaGlweCiphertextList;
    use tfhe::core_crypto::gpu::lwe_ciphertext_list::CudaLweCiphertextList;
    use tfhe::core_crypto::gpu::vec::GpuIndex;
    use tfhe::core_crypto::gpu::{
        check_valid_cuda_malloc, cuda_keyswitch_lwe_ciphertext,
        cuda_keyswitch_lwe_ciphertext_list_into_glwe_ciphertext_64, get_number_of_gpus,
        get_packing_keyswitch_list_64_size_on_gpu, CudaStreams,
    };

    use tfhe::core_crypto::prelude::*;

    fn ks_variant(uses_gemm_ks: bool, uses_trivial_indices: bool) -> KsVariant {
        let indices = if uses_trivial_indices {
            KsIndices::TrivialIndices
        } else {
            KsIndices::ComplexIndices
        };
        if uses_gemm_ks {
            KsVariant::Gemm(indices)
        } else {
            KsVariant::Classical(indices)
        }
    }

    fn cuda_keyswitch_classical_and_gemm<
        Scalar: UnsignedTorus + CastInto<usize> + CastFrom<u64> + Serialize,
        KeyswitchScalar: UnsignedTorus + CastFrom<Scalar>,
    >(
        criterion: &mut Criterion,
        parameters: &[(String, BenchPbsParams<Scalar>)],
    ) {
        let cc_bench = CoreCryptoBench::Keyswitch(None);
        let bench_type = get_bench_type();
        let mut bench_group = criterion.benchmark_group(cc_bench.to_string());

        // Create the PRNG
        let mut seeder = new_seeder();
        let seeder = seeder.as_mut();
        let mut encryption_generator =
            EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
        let mut secret_generator =
            SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());

        for (name, params) in parameters.iter() {
            let lwe_dimension = params.lwe_dimension;
            let glwe_dimension = params.glwe_dimension;
            let polynomial_size = params.polynomial_size;
            let ks_decomp_base_log = params.ks_base_log;
            let ks_decomp_level_count = params.ks_level;

            let lwe_noise_distribution_ksk = match params.lwe_noise_distribution {
                DynamicDistribution::Gaussian(gaussian_lwe_noise_distribution) => {
                    DynamicDistribution::<KeyswitchScalar>::new_gaussian(
                        gaussian_lwe_noise_distribution.standard_dev(),
                    )
                }
                DynamicDistribution::TUniform(uniform_lwe_noise_distribution) => {
                    DynamicDistribution::<KeyswitchScalar>::new_t_uniform(
                        match KeyswitchScalar::BITS {
                            32 => uniform_lwe_noise_distribution.bound_log2() - 32,
                            64 => uniform_lwe_noise_distribution.bound_log2(),
                            _ => panic!("Unsupported Keyswitch scalar input dtype"),
                        },
                    )
                }
            };

            let lwe_sk: LweSecretKeyOwned<KeyswitchScalar> =
                allocate_and_generate_new_binary_lwe_secret_key(
                    lwe_dimension,
                    &mut secret_generator,
                );

            let glwe_sk: GlweSecretKeyOwned<KeyswitchScalar> =
                allocate_and_generate_new_binary_glwe_secret_key(
                    glwe_dimension,
                    polynomial_size,
                    &mut secret_generator,
                );
            let big_lwe_sk = glwe_sk.into_lwe_secret_key();

            let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
                &big_lwe_sk,
                &lwe_sk,
                ks_decomp_base_log,
                ks_decomp_level_count,
                lwe_noise_distribution_ksk,
                CiphertextModulus::new_native(),
                &mut encryption_generator,
            );

            let glwe_sk_64: GlweSecretKeyOwned<Scalar> =
                allocate_and_generate_new_binary_glwe_secret_key(
                    glwe_dimension,
                    polynomial_size,
                    &mut secret_generator,
                );

            let big_lwe_sk_64 = glwe_sk_64.into_lwe_secret_key();
            let ciphertext_modulus_out = CiphertextModulus::<KeyswitchScalar>::new_native();

            let cpu_keys: CpuKeys<_> = CpuKeysBuilder::new()
                .keyswitch_key(ksk_big_to_small)
                .build();

            let ks_bits = KeyswitchScalar::BITS as u32;

            match bench_type {
                BenchmarkType::Latency => {
                    let streams = CudaStreams::new_multi_gpu();
                    let gpu_keys = CudaLocalKeys::from_cpu_keys(&cpu_keys, None, &streams);

                    let ct = allocate_and_encrypt_new_lwe_ciphertext(
                        &big_lwe_sk_64,
                        Plaintext(Scalar::ONE),
                        params.lwe_noise_distribution,
                        CiphertextModulus::new_native(),
                        &mut encryption_generator,
                    );
                    let mut ct_gpu = CudaLweCiphertextList::from_lwe_ciphertext(&ct, &streams);

                    let output_ct = LweCiphertext::new(
                        KeyswitchScalar::ZERO,
                        lwe_sk.lwe_dimension().to_lwe_size(),
                        CiphertextModulus::new_native(),
                    );
                    let mut output_ct_gpu =
                        CudaLweCiphertextList::from_lwe_ciphertext(&output_ct, &streams);

                    let h_indexes = [Scalar::ZERO];
                    let cuda_indexes = CudaIndexes::new(&h_indexes, &streams, 0);

                    let uses_trivial_indices = true;
                    let uses_gemm_ks = false;
                    let benchmark_spec = BenchmarkSpec::new_cuda_core_crypto(
                        CoreCryptoBench::Keyswitch(Some(ks_variant(
                            uses_gemm_ks,
                            uses_trivial_indices,
                        ))),
                        name,
                        Some(PrecisionTag::Bits(ks_bits).into()),
                        bench_type,
                    );
                    let bench_id = benchmark_spec.to_string();
                    {
                        bench_group.bench_function(&bench_id, |b| {
                            b.iter(|| {
                                cuda_keyswitch_lwe_ciphertext(
                                    gpu_keys.ksk.as_ref().unwrap(),
                                    &ct_gpu,
                                    &mut output_ct_gpu,
                                    &cuda_indexes.d_input,
                                    &cuda_indexes.d_output,
                                    uses_trivial_indices,
                                    &streams,
                                    uses_gemm_ks,
                                );

                                black_box(&mut ct_gpu);
                            })
                        });
                    }

                    let bit_size = (params.message_modulus.unwrap_or(2) as u32).ilog2();
                    write_to_json(
                        &benchmark_spec,
                        "ks",
                        &OperatorType::Atomic,
                        bit_size as u64,
                        vec![bit_size],
                    );
                }
                BenchmarkType::Throughput => {
                    let gpu_keys_vec = cuda_local_keys_core(&cpu_keys, None);
                    let gpu_count = get_number_of_gpus() as usize;

                    for uses_gemm_ks in [false, true] {
                        for uses_trivial_indices in [false, true] {
                            let benchmark_spec = BenchmarkSpec::new_cuda_core_crypto(
                                CoreCryptoBench::Keyswitch(Some(ks_variant(
                                    uses_gemm_ks,
                                    uses_trivial_indices,
                                ))),
                                name,
                                Some(PrecisionTag::Bits(ks_bits).into()),
                                bench_type,
                            );
                            let bench_id = benchmark_spec.to_string();

                            let blocks: usize = 256;
                            let elements = gpu_count * blocks;
                            let elements_per_stream = elements / gpu_count;
                            bench_group.throughput(Throughput::Elements(elements as u64));
                            bench_group.sample_size(50);
                            bench_group.bench_function(&bench_id, |b| {
                                let setup_encrypted_values = || {
                                    let local_streams = cuda_local_streams_core();

                                    let plaintext_list = PlaintextList::new(
                                        Scalar::ZERO,
                                        PlaintextCount(elements_per_stream),
                                    );

                                    let input_cts = (0..gpu_count)
                                        .map(|i| {
                                            let mut input_ct_list = LweCiphertextList::new(
                                                Scalar::ZERO,
                                                big_lwe_sk.lwe_dimension().to_lwe_size(),
                                                LweCiphertextCount(elements_per_stream),
                                                params.ciphertext_modulus,
                                            );
                                            encrypt_lwe_ciphertext_list(
                                                &big_lwe_sk_64,
                                                &mut input_ct_list,
                                                &plaintext_list,
                                                params.lwe_noise_distribution,
                                                &mut encryption_generator,
                                            );
                                            let input_ks_list = LweCiphertextList::from_container(
                                                input_ct_list.into_container(),
                                                big_lwe_sk.lwe_dimension().to_lwe_size(),
                                                params.ciphertext_modulus,
                                            );
                                            CudaLweCiphertextList::from_lwe_ciphertext_list(
                                                &input_ks_list,
                                                &local_streams[i],
                                            )
                                        })
                                        .collect::<Vec<_>>();

                                    let output_cts = (0..gpu_count)
                                        .map(|i| {
                                            let output_ct_list = LweCiphertextList::new(
                                                KeyswitchScalar::ZERO,
                                                lwe_sk.lwe_dimension().to_lwe_size(),
                                                LweCiphertextCount(elements_per_stream),
                                                ciphertext_modulus_out,
                                            );
                                            CudaLweCiphertextList::from_lwe_ciphertext_list(
                                                &output_ct_list,
                                                &local_streams[i],
                                            )
                                        })
                                        .collect::<Vec<_>>();

                                    let indexes_range: Vec<u64> = if uses_trivial_indices {
                                        (0..(elements / gpu_count) as u64).collect()
                                    } else {
                                        (0..(elements / gpu_count) as u64).rev().collect()
                                    };
                                    let h_indexes = indexes_range
                                        .iter()
                                        .map(|v| CastFrom::cast_from(*v))
                                        .collect::<Vec<_>>();

                                    let cuda_indexes_vec = (0..gpu_count)
                                        .map(|i| CudaIndexes::new(&h_indexes, &local_streams[i], 0))
                                        .collect::<Vec<_>>();
                                    local_streams.iter().for_each(|stream| stream.synchronize());

                                    (input_cts, output_cts, cuda_indexes_vec, local_streams)
                                };

                                b.iter_batched(
                                    setup_encrypted_values,
                                    |(
                                        input_cts,
                                        mut output_cts,
                                        cuda_indexes_vec,
                                        local_streams,
                                    )| {
                                        (0..gpu_count)
                                            .into_par_iter()
                                            .zip(input_cts.par_iter())
                                            .zip(output_cts.par_iter_mut())
                                            .zip(local_streams.par_iter())
                                            .for_each(
                                                |(((i, input_ct), output_ct), local_stream)| {
                                                    cuda_keyswitch_lwe_ciphertext(
                                                        gpu_keys_vec[i].ksk.as_ref().unwrap(),
                                                        input_ct,
                                                        output_ct,
                                                        &cuda_indexes_vec[i].d_input,
                                                        &cuda_indexes_vec[i].d_output,
                                                        uses_trivial_indices,
                                                        local_stream,
                                                        uses_gemm_ks,
                                                    );
                                                },
                                            )
                                    },
                                    criterion::BatchSize::SmallInput,
                                )
                            });

                            let bit_size = (params.message_modulus.unwrap_or(2) as u32).ilog2();
                            write_to_json(
                                &benchmark_spec,
                                "ks",
                                &OperatorType::Atomic,
                                bit_size as u64,
                                vec![bit_size],
                            );
                        }
                    }
                }
            };
        }
    }

    fn cuda_packing_keyswitch<
        Scalar: UnsignedTorus + CastInto<usize> + CastFrom<u64> + Serialize + CastInto<u32>,
    >(
        criterion: &mut Criterion,
        parameters: &[(String, BenchPbsParams<Scalar>)],
    ) {
        let cc_bench = CoreCryptoBench::PackingKeyswitch;
        let bench_type = get_bench_type();
        let mut bench_group = criterion.benchmark_group(cc_bench.to_string());

        // Create the PRNG
        let mut seeder = new_seeder();
        let seeder = seeder.as_mut();
        let mut encryption_generator =
            EncryptionRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed(), seeder);
        let mut secret_generator =
            SecretRandomGenerator::<DefaultRandomGenerator>::new(seeder.seed());

        for (name, params) in parameters.iter() {
            let lwe_dimension = params.lwe_dimension;
            let glwe_dimension = params.glwe_dimension;
            let polynomial_size = params.polynomial_size;
            let ks_decomp_base_log = params.ks_base_log;
            let ks_decomp_level_count = params.ks_level;
            let glwe_noise_distribution = params.glwe_noise_distribution;
            let ciphertext_modulus = params.ciphertext_modulus;

            let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key(
                lwe_dimension,
                &mut secret_generator,
            );

            let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
                glwe_dimension,
                polynomial_size,
                &mut secret_generator,
            );

            let pksk = allocate_and_generate_new_lwe_packing_keyswitch_key(
                &lwe_sk,
                &glwe_sk,
                ks_decomp_base_log,
                ks_decomp_level_count,
                glwe_noise_distribution,
                ciphertext_modulus,
                &mut encryption_generator,
            );

            let cpu_keys: CpuKeys<_> = CpuKeysBuilder::new().packing_keyswitch_key(pksk).build();

            let benchmark_spec = BenchmarkSpec::new_core_crypto(cc_bench, name, bench_type);
            let bench_id = benchmark_spec.to_string();
            match bench_type {
                BenchmarkType::Latency => {
                    let streams = CudaStreams::new_multi_gpu();

                    let mem_size = get_packing_keyswitch_list_64_size_on_gpu(
                        &streams,
                        lwe_sk.lwe_dimension(),
                        glwe_sk.glwe_dimension(),
                        glwe_sk.polynomial_size(),
                        LweCiphertextCount(glwe_sk.polynomial_size().0),
                    );

                    let skip_bench = !check_valid_cuda_malloc(mem_size, GpuIndex::new(0));

                    if skip_bench {
                        continue;
                    }

                    let gpu_keys = CudaLocalKeys::from_cpu_keys(&cpu_keys, None, &streams);

                    let mut input_ct_list = LweCiphertextList::new(
                        Scalar::ZERO,
                        lwe_sk.lwe_dimension().to_lwe_size(),
                        LweCiphertextCount(glwe_sk.polynomial_size().0),
                        ciphertext_modulus,
                    );

                    let plaintext_list = PlaintextList::new(
                        Scalar::ZERO,
                        PlaintextCount(input_ct_list.lwe_ciphertext_count().0),
                    );

                    encrypt_lwe_ciphertext_list(
                        &lwe_sk,
                        &mut input_ct_list,
                        &plaintext_list,
                        params.lwe_noise_distribution,
                        &mut encryption_generator,
                    );

                    let mut d_input_lwe_list =
                        CudaLweCiphertextList::from_lwe_ciphertext_list(&input_ct_list, &streams);

                    let mut d_output_glwe = CudaGlweCiphertextList::new(
                        glwe_sk.glwe_dimension(),
                        glwe_sk.polynomial_size(),
                        GlweCiphertextCount(1),
                        ciphertext_modulus,
                        &streams,
                    );

                    streams.synchronize();

                    {
                        bench_group.bench_function(&bench_id, |b| {
                            b.iter(|| {
                                cuda_keyswitch_lwe_ciphertext_list_into_glwe_ciphertext_64(
                                    gpu_keys.pksk.as_ref().unwrap(),
                                    &d_input_lwe_list,
                                    &mut d_output_glwe,
                                    &streams,
                                );
                                black_box(&mut d_input_lwe_list);
                            })
                        });
                    }
                }
                BenchmarkType::Throughput => {
                    let gpu_keys_vec = cuda_local_keys_core(&cpu_keys, None);
                    let gpu_count = get_number_of_gpus() as usize;

                    let mem_size = get_packing_keyswitch_list_64_size_on_gpu(
                        &CudaStreams::new_single_gpu(GpuIndex::new(0)),
                        lwe_sk.lwe_dimension(),
                        glwe_sk.glwe_dimension(),
                        glwe_sk.polynomial_size(),
                        LweCiphertextCount(glwe_sk.polynomial_size().0),
                    );

                    let mut skip_test = false;
                    for gpu_index in 0..gpu_count {
                        if !check_valid_cuda_malloc(mem_size, GpuIndex::new(gpu_index as u32)) {
                            skip_test = true;
                        }
                    }

                    if skip_test {
                        continue;
                    }

                    let blocks: usize = 1;
                    let elements = throughput_num_threads(blocks, 1);
                    let elements_per_stream =
                        std::cmp::min(elements as usize / gpu_count, glwe_sk.polynomial_size().0);
                    bench_group.throughput(Throughput::Elements(elements));
                    bench_group.sample_size(50);
                    bench_group.bench_function(&bench_id, |b| {
                        let setup_encrypted_values = || {
                            let local_streams = cuda_local_streams_core();

                            let plaintext_list = PlaintextList::new(
                                Scalar::ZERO,
                                PlaintextCount(elements_per_stream),
                            );

                            let input_lwe_lists = (0..gpu_count)
                                .map(|i| {
                                    let mut input_ct_list = LweCiphertextList::new(
                                        Scalar::ZERO,
                                        lwe_sk.lwe_dimension().to_lwe_size(),
                                        LweCiphertextCount(elements_per_stream),
                                        ciphertext_modulus,
                                    );
                                    encrypt_lwe_ciphertext_list(
                                        &lwe_sk,
                                        &mut input_ct_list,
                                        &plaintext_list,
                                        params.lwe_noise_distribution,
                                        &mut encryption_generator,
                                    );

                                    CudaLweCiphertextList::from_lwe_ciphertext_list(
                                        &input_ct_list,
                                        &local_streams[i],
                                    )
                                })
                                .collect::<Vec<_>>();

                            let output_glwe_list = (0..gpu_count)
                                .map(|i| {
                                    CudaGlweCiphertextList::new(
                                        glwe_sk.glwe_dimension(),
                                        glwe_sk.polynomial_size(),
                                        GlweCiphertextCount(1),
                                        ciphertext_modulus,
                                        &local_streams[i],
                                    )
                                })
                                .collect::<Vec<_>>();

                            local_streams.iter().for_each(|stream| stream.synchronize());

                            (input_lwe_lists, output_glwe_list, local_streams)
                        };

                        b.iter_batched(
                            setup_encrypted_values,
                            |(input_lwe_lists, mut output_glwe_lists, local_streams)| {
                                (0..gpu_count)
                                    .into_par_iter()
                                    .zip(input_lwe_lists.par_iter())
                                    .zip(output_glwe_lists.par_iter_mut())
                                    .zip(local_streams.par_iter())
                                    .for_each(
                                        |(
                                             ((i, input_lwe_list), output_glwe_list),
                                             local_stream,
                                         )| {
                                            cuda_keyswitch_lwe_ciphertext_list_into_glwe_ciphertext_64(
                                                gpu_keys_vec[i].pksk.as_ref().unwrap(),
                                                input_lwe_list,
                                                output_glwe_list,
                                                local_stream,
                                            );
                                        },
                                    )
                            },
                            criterion::BatchSize::SmallInput,
                        )
                    });
                }
            };

            let bit_size = (params.message_modulus.unwrap_or(2) as u32).ilog2();
            write_to_json(
                &benchmark_spec,
                "packing_ks",
                &OperatorType::Atomic,
                bit_size as u64,
                vec![bit_size],
            );
        }
    }

    pub fn cuda_ks_group() {
        let mut criterion: Criterion<_> = (Criterion::default().sample_size(15))
            .measurement_time(std::time::Duration::from_secs(60))
            .configure_from_args();
        cuda_keyswitch_classical_and_gemm::<u64, u32>(&mut criterion, &core_benchmark_parameters());
        cuda_keyswitch_classical_and_gemm::<u64, u64>(&mut criterion, &core_benchmark_parameters());
        cuda_packing_keyswitch(&mut criterion, &core_benchmark_parameters());
    }

    pub fn cuda_ks_group_documentation() {
        let mut criterion: Criterion<_> = (Criterion::default().sample_size(15))
            .measurement_time(std::time::Duration::from_secs(60))
            .configure_from_args();
        cuda_keyswitch_classical_and_gemm::<u64, u32>(&mut criterion, &core_benchmark_parameters());
        cuda_keyswitch_classical_and_gemm::<u64, u64>(&mut criterion, &core_benchmark_parameters());
    }

    pub fn cuda_multi_bit_ks_group() {
        let mut criterion: Criterion<_> =
            (Criterion::default().sample_size(2000)).configure_from_args();
        let multi_bit_parameters = core_multi_bit_benchmark_parameters()
            .into_iter()
            .map(|(string, params, _)| (string, params))
            .collect_vec();
        cuda_keyswitch_classical_and_gemm::<u64, u32>(&mut criterion, &multi_bit_parameters);
        cuda_keyswitch_classical_and_gemm::<u64, u64>(&mut criterion, &multi_bit_parameters);
        cuda_packing_keyswitch(&mut criterion, &multi_bit_parameters);
    }

    pub fn cuda_multi_bit_ks_group_documentation() {
        let mut criterion: Criterion<_> =
            (Criterion::default().sample_size(2000)).configure_from_args();
        let multi_bit_parameters = core_multi_bit_benchmark_parameters()
            .into_iter()
            .map(|(string, params, _)| (string, params))
            .collect_vec();
        cuda_keyswitch_classical_and_gemm::<u64, u32>(&mut criterion, &multi_bit_parameters);
        cuda_keyswitch_classical_and_gemm::<u64, u64>(&mut criterion, &multi_bit_parameters);
    }
}

#[cfg(feature = "gpu")]
use cuda::{
    cuda_ks_group, cuda_ks_group_documentation, cuda_multi_bit_ks_group,
    cuda_multi_bit_ks_group_documentation,
};

pub fn ks_group() {
    let mut criterion: Criterion<_> = (Criterion::default()
        .sample_size(15)
        .measurement_time(std::time::Duration::from_secs(60)))
    .configure_from_args();
    keyswitch(&mut criterion, &core_benchmark_parameters());
    #[cfg(feature = "boolean")]
    keyswitch(&mut criterion, &benchmark_32bits_parameters());
}

pub fn ks_list_group() {
    let mut criterion: Criterion<_> = (Criterion::default()
        .sample_size(15)
        .measurement_time(std::time::Duration::from_secs(60)))
    .configure_from_args();
    keyswitch_list(&mut criterion, &core_benchmark_parameters());
}

pub fn multi_bit_ks_group() {
    let multi_bit_parameters = core_multi_bit_benchmark_parameters()
        .into_iter()
        .map(|(string, params, _)| (string, params))
        .collect_vec();

    let mut criterion: Criterion<_> = (Criterion::default()
        .sample_size(15)
        .measurement_time(std::time::Duration::from_secs(60)))
    .configure_from_args();
    keyswitch(&mut criterion, &multi_bit_parameters);
}

pub fn packing_ks_group() {
    let mut criterion: Criterion<_> = (Criterion::default()
        .sample_size(10)
        .measurement_time(std::time::Duration::from_secs(30)))
    .configure_from_args();
    packing_keyswitch(
        &mut criterion,
        CoreCryptoBench::PackingKeyswitch,
        &core_benchmark_compression_parameters(),
        keyswitch_lwe_ciphertext_list_and_pack_in_glwe_ciphertext,
    );
    packing_keyswitch(
        &mut criterion,
        CoreCryptoBench::ParPackingKeyswitch,
        &core_benchmark_compression_parameters(),
        par_keyswitch_lwe_ciphertext_list_and_pack_in_glwe_ciphertext,
    );
}

#[cfg(feature = "gpu")]
fn go_through_gpu_bench_groups() {
    match get_param_type() {
        ParamType::Classical => cuda_ks_group(),
        ParamType::ClassicalDocumentation => cuda_ks_group_documentation(),
        ParamType::MultiBit => cuda_multi_bit_ks_group(),
        ParamType::MultiBitDocumentation => cuda_multi_bit_ks_group_documentation(),
    };
}

#[cfg(not(feature = "gpu"))]
fn go_through_cpu_bench_groups() {
    match get_param_type() {
        ParamType::Classical => {
            ks_group();
            ks_list_group();
            packing_ks_group()
        }
        ParamType::ClassicalDocumentation => ks_group(),
        ParamType::MultiBit | ParamType::MultiBitDocumentation => multi_bit_ks_group(),
    }
}

fn main() {
    #[cfg(feature = "gpu")]
    go_through_gpu_bench_groups();
    #[cfg(not(feature = "gpu"))]
    go_through_cpu_bench_groups();

    Criterion::default().configure_from_args().final_summary();
}
