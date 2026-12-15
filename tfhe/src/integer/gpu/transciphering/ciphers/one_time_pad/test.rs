use std::num::NonZeroU8;

use rand::Rng;

use super::{CudaOneTimePadFheSecretMask, CudaOneTimePadState};
use crate::core_crypto::gpu::CudaStreams;
use crate::integer::gpu::server_key::tests_unsigned::create_gpu_parameterized_test;
use crate::integer::gpu::transciphering::{CudaIntegerTranscipherer, CudaTranscipheringServerKey};
use crate::integer::gpu::CudaServerKey;
use crate::integer::keycache::KEY_CACHE;
use crate::integer::ClientKey;
use crate::shortint::oprf::test::all_oprf_versions;
use crate::shortint::oprf::{OprfVersion, VersionedOprfSeed};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use crate::shortint::Ciphertext;
use crate::transciphering::{
    CompressedOneTimePadFheSecretMask, CompressedTranscipheringServerKey, KeyStreamLayout,
    KreyviumPlainState, MaskGenerationError, OneTimePadFheSecretMask, OneTimePadFheState,
    OneTimePadPlainSecretMask, OneTimePadPlainState, StreamCipher, StreamCipherKind,
    StreamCiphertext, Transcipherer, TranscipheringOutputLayout, TranscipheringPrivateKey,
};

create_gpu_parameterized_test!(integer_gpu_one_time_pad_new_random {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(integer_gpu_one_time_pad_state_matches_cpu {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(integer_gpu_one_time_pad_compressed_mask {
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(integer_gpu_one_time_pad_squashed_noise_mask {
    TEST_META_PARAM_GPU_2_2_MULTI_BIT_GROUP_4_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
    TEST_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
});

/// GPU transciphering key with the parameters of the computation key
fn gpu_transciphering_key(cks: &ClientKey, streams: &CudaStreams) -> CudaTranscipheringServerKey {
    let private_key =
        TranscipheringPrivateKey::new(&cks.key, TranscipheringParameters::SameAsCompute);
    let expanded_key = CompressedTranscipheringServerKey::new(&private_key, &cks.key)
        .unwrap()
        .expand();
    CudaTranscipheringServerKey::from_expanded_cpu(&expanded_key, streams)
}

/// For a seed and an OPRF key, the GPU mask must hold the bits of the CPU mask, and a bad size or
/// layout must give the CPU error.
fn integer_gpu_one_time_pad_new_random<P>(param: P)
where
    P: Into<TestParameters>,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param.into());
    let streams = CudaStreams::new_multi_gpu();
    let cuda_sks = CudaServerKey::new(&cks, &streams);

    let decrypted = |mask: &OneTimePadFheSecretMask| -> Vec<u64> {
        mask.ciphertexts()
            .iter()
            .map(|ct| cks.key.decrypt_message_and_carry(ct))
            .collect()
    };

    for transciphering_params in [
        TranscipheringParameters::SameAsCompute,
        TranscipheringParameters::DedicatedOprf(OprfParameters {
            lwe_dimension: LweDimension(600),
        }),
    ] {
        // CPU and GPU keys from the same key material
        let private_key = TranscipheringPrivateKey::new(&cks.key, transciphering_params);
        let expanded_key = CompressedTranscipheringServerKey::new(&private_key, &cks.key)
            .unwrap()
            .expand();
        let cpu_key = expanded_key.to_fourier();
        let gpu_key = CudaTranscipheringServerKey::from_expanded_cpu(&expanded_key, &streams);

        let seed: [u8; 32] = rand::thread_rng().gen();
        println!("integer_gpu_one_time_pad_new_random {transciphering_params:?} seed={seed:02x?}");

        // to_cpu goes through OneTimePadFheSecretMask::new, which checks the degree and noise of
        // each ciphertext
        let check_same_mask = |gpu_mask: CudaOneTimePadFheSecretMask,
                               cpu_mask: OneTimePadFheSecretMask,
                               version: OprfVersion| {
            let gpu_mask = gpu_mask.to_cpu(&streams);
            assert_eq!(
                gpu_mask.layout().bits_per_ct(),
                cpu_mask.layout().bits_per_ct()
            );
            assert_eq!(
                decrypted(&gpu_mask),
                decrypted(&cpu_mask),
                "{transciphering_params:?}, {version:?}, bits per ct: {}, seed={seed:02x?}",
                cpu_mask.layout().bits_per_ct()
            );
        };

        let n_bits = 64;

        let message_space = KeyStreamLayout::message_space(cuda_sks.message_modulus).unwrap();
        let full_space =
            KeyStreamLayout::full_space(cuda_sks.message_modulus, cuda_sks.carry_modulus).unwrap();

        for version in all_oprf_versions() {
            let versioned_seed = VersionedOprfSeed::new(seed.as_slice(), version);

            for layout in [
                KeyStreamLayout::single_bit(),
                message_space.clone(),
                full_space.clone(),
            ] {
                let gpu_mask = CudaOneTimePadFheSecretMask::new_random_with_layout(
                    versioned_seed,
                    &gpu_key,
                    &cuda_sks,
                    n_bits,
                    layout.clone(),
                    &streams,
                )
                .unwrap();
                let cpu_mask = OneTimePadFheSecretMask::new_random_with_layout(
                    versioned_seed,
                    &cpu_key,
                    &sks.key,
                    n_bits,
                    layout,
                )
                .unwrap();
                check_same_mask(gpu_mask, cpu_mask, version);
            }

            // Default layout: the message space. With several sizes, the GPU masks share their
            // prefix as the CPU ones do. The largest mask has enough blocks for the
            // backend to split them between GPUs with classical parameters, when there
            // are several.
            for default_layout_bits in [16, 64, 1024] {
                let gpu_mask = CudaOneTimePadFheSecretMask::new_random(
                    versioned_seed,
                    &gpu_key,
                    &cuda_sks,
                    default_layout_bits,
                    &streams,
                )
                .unwrap();
                let cpu_mask = OneTimePadFheSecretMask::new_random(
                    versioned_seed,
                    &cpu_key,
                    &sks.key,
                    default_layout_bits,
                )
                .unwrap();
                check_same_mask(gpu_mask, cpu_mask, version);
            }
        }

        // An empty mask, as on CPU
        assert!(matches!(
            CudaOneTimePadFheSecretMask::get_new_random_size_on_gpu(
                &gpu_key, &cuda_sks, 0, &streams
            ),
            Ok(0)
        ));
        let empty_mask = CudaOneTimePadFheSecretMask::new_random(
            seed.as_slice(),
            &gpu_key,
            &cuda_sks,
            0,
            &streams,
        )
        .unwrap();
        let empty_mask = empty_mask.to_cpu(&streams);
        assert!(empty_mask.ciphertexts().is_empty());
        // Back to the GPU, without any ciphertext to copy
        let empty_mask = CudaOneTimePadFheSecretMask::from_cpu(&empty_mask, &cuda_sks, &streams);
        assert!(empty_mask.to_cpu(&streams).ciphertexts().is_empty());

        // 5 bits do not fill ciphertexts of 4 bits, and 2^34 bits take more ciphertexts than a
        // u32 counts
        for invalid_n_bits in [5, 1 << 34] {
            assert!(matches!(
                CudaOneTimePadFheSecretMask::new_random_with_layout(
                    seed.as_slice(),
                    &gpu_key,
                    &cuda_sks,
                    invalid_n_bits,
                    full_space.clone(),
                    &streams
                ),
                Err(MaskGenerationError::InvalidMaskSize)
            ));
            assert!(matches!(
                CudaOneTimePadFheSecretMask::get_new_random_with_layout_size_on_gpu(
                    &gpu_key,
                    &cuda_sks,
                    invalid_n_bits,
                    &full_space,
                    &streams
                ),
                Err(MaskGenerationError::InvalidMaskSize)
            ));
        }

        // 8 bits per ciphertext do not fit in the message and carry space. The layout is checked
        // before the size, as on CPU.
        let too_wide = KeyStreamLayout::try_new(NonZeroU8::new(8).unwrap()).unwrap();
        for n_bits in [n_bits, 1 << 33] {
            assert!(matches!(
                CudaOneTimePadFheSecretMask::new_random_with_layout(
                    seed.as_slice(),
                    &gpu_key,
                    &cuda_sks,
                    n_bits,
                    too_wide.clone(),
                    &streams
                ),
                Err(MaskGenerationError::IncompatibleParameters)
            ));
        }
    }
}

/// Both devices must return the same blocks, or refuse with the same error
fn assert_same_result<E>(
    cks: &ClientKey,
    cpu: Result<Vec<Ciphertext>, E>,
    gpu: Result<Vec<Ciphertext>, E>,
    ctx: &str,
) where
    E: PartialEq + std::fmt::Debug,
{
    let blocks = |cts: &[Ciphertext]| -> Vec<_> {
        cts.iter()
            .map(|ct| {
                (
                    cks.key.decrypt_message_and_carry(ct),
                    ct.degree,
                    ct.noise_level(),
                )
            })
            .collect()
    };

    match (cpu, gpu) {
        (Ok(cpu_cts), Ok(gpu_cts)) => assert_eq!(blocks(&gpu_cts), blocks(&cpu_cts), "{ctx}"),
        (Err(cpu_err), Err(gpu_err)) => assert_eq!(gpu_err, cpu_err, "{ctx}"),
        (cpu_res, gpu_res) => panic!(
            "{ctx}: CPU ok: {}, GPU ok: {}",
            cpu_res.is_ok(),
            gpu_res.is_ok()
        ),
    }
}

/// A stream ciphertext of 12 bits for the one time pad, whose buffer has n_bytes bytes instead of
/// 2. The constructors refuse it, so it is built from its serialized fields.
fn tampered_stream_ciphertext(encryption_counter: u64, n_bytes: usize) -> StreamCiphertext {
    #[derive(serde::Serialize)]
    struct Fields {
        kind: StreamCipherKind,
        encryption_counter: u64,
        n_bits: usize,
        bytes: Vec<u8>,
    }

    let fields = Fields {
        kind: StreamCipherKind::OneTimePad,
        encryption_counter,
        n_bits: 12,
        bytes: vec![0; n_bytes],
    };
    bincode::deserialize(&bincode::serialize(&fields).unwrap()).unwrap()
}

/// The first n_bits bits of the seed as a message, the bits above n_bits of its last byte at zero
fn message_from_seed(seed: &[u8], n_bits: usize) -> Vec<u8> {
    let mut message = seed[..n_bits.div_ceil(8)].to_vec();
    if let Some(last) = message.last_mut() {
        *last &= u8::MAX >> ((8 - n_bits % 8) % 8);
    }
    message
}

/// The GPU state must return the keystream, output, counter and errors of the CPU state at each
/// operation. Both states start from the same mask, for each layout (1 bit per ciphertext, message
/// space, full space) and each mask size:
///
/// ```text
///   mask size           operations
///   ------------------------------------------------------------------
///   48 bits             full_mask_ops, then a draw of every start and length
///   0 to 47 bits        a draw of every start and length
/// ```
fn integer_gpu_one_time_pad_state_matches_cpu<P>(param: P)
where
    P: Into<TestParameters>,
{
    #[derive(Clone, Copy)]
    enum Op {
        Draw(usize),
        Skip(usize),
        Seek(u64),
        /// A message that the client encrypts at this counter, and its size in bits
        Transcipher(u64, usize),
        TranscipherKreyvium,
        /// A tampered_stream_ciphertext at the counter of the session, and its size in bytes
        TranscipherTampered(usize),
    }
    use Op::{Draw, Seek, Skip, Transcipher, TranscipherKreyvium, TranscipherTampered};

    // A multiple of the bits per ciphertext of every layout: 1, 2 and 4
    const MASK_BITS: u64 = 48;

    let (cks, sks) = KEY_CACHE.get_from_params(param.into());
    let streams = CudaStreams::new_multi_gpu();
    let cuda_sks = CudaServerKey::new(&cks, &streams);
    let transciphering_key = gpu_transciphering_key(&cks, &streams);
    let (msg_mod, carry_mod) = (cuda_sks.message_modulus, cuda_sks.carry_modulus);

    let seed: [u8; 32] = rand::thread_rng().gen();
    println!("integer_gpu_one_time_pad_state_matches_cpu seed={seed:02x?}");

    // Message sizes fill whole output blocks of 2 bits
    let full_mask_ops = [
        Draw(12),
        // Too short then too long, both refused without drawing keystream
        TranscipherTampered(1),
        TranscipherTampered(3),
        Draw(0),
        // Leaves the counter in the middle of a ciphertext of 2 or 4 bits, which refuses the next
        // draw
        Draw(5),
        Draw(4),
        Skip(3),
        // Backward, the same bits are drawn again
        Seek(12),
        Draw(12),
        Transcipher(24, 12),
        Transcipher(36, 0),
        // Uses half of its last ciphertext of 4 bits
        Transcipher(36, 6),
        // Refused, the session is at 42
        Transcipher(0, 6),
        TranscipherKreyvium,
        // Random access to a message that was skipped
        Seek(0),
        Transcipher(0, 6),
        // Up to the end of the mask
        Seek(36),
        Transcipher(36, 12),
        Draw(0),
        Draw(1),
        // Past the end of the mask
        Skip(4),
        Draw(4),
        Seek(MASK_BITS + 12),
        Draw(4),
    ];

    let kreyvium_input = KreyviumPlainState::new([false; 128], [false; 128])
        .encrypt(&[0u8; 3])
        .unwrap();

    let layouts = [
        Some(KeyStreamLayout::single_bit()),
        KeyStreamLayout::message_space(msg_mod),
        KeyStreamLayout::full_space(msg_mod, carry_mod),
    ];
    for layout in layouts.into_iter().flatten() {
        let bits_per_ct = layout.bits_per_ct();

        for mask_bits in (0..=MASK_BITS).step_by(usize::from(bits_per_ct.get())) {
            let mask = CudaOneTimePadFheSecretMask::new_random_with_layout(
                seed.as_slice(),
                &transciphering_key,
                &cuda_sks,
                mask_bits,
                layout.clone(),
                &streams,
            )
            .unwrap();
            let cpu_mask = mask.to_cpu(&streams);
            let mut client = OneTimePadPlainState::new(cpu_mask.decrypt(&cks.key));
            let mut cpu = OneTimePadFheState::new(cpu_mask);
            let mut gpu = CudaOneTimePadState::new(mask);

            let listed_ops: &[Op] = if mask_bits == MASK_BITS {
                &full_mask_ops
            } else {
                &[]
            };
            // Then every start and length. Unaligned starts are refused.
            let all_draws = (0..mask_bits).flat_map(|start| {
                (0..=mask_bits - start).flat_map(move |n_bits| [Seek(start), Draw(n_bits as usize)])
            });

            for (i, op) in listed_ops.iter().copied().chain(all_draws).enumerate() {
                let ctx = format!(
                    "bits per ct: {bits_per_ct}, mask bits: {mask_bits}, op {i}, seed={seed:02x?}"
                );

                let input = match op {
                    Draw(n_bits) => {
                        assert_same_result(
                            &cks,
                            cpu.next_keystream_bits(&sks.key, n_bits)
                                .map(|keystream| keystream.into_raw_parts().0),
                            gpu.next_keystream_bits(&cuda_sks, n_bits, &streams)
                                .map(|keystream| {
                                    let (stream, _) = keystream.into_raw_parts();
                                    stream.to_radix_ciphertext(&streams).blocks
                                }),
                            &ctx,
                        );
                        None
                    }
                    Skip(n_bits) => {
                        cpu.seek(&sks.key, cpu.current_counter() + n_bits as u64);
                        gpu.skip(&cuda_sks, n_bits, &streams).unwrap();
                        None
                    }
                    Seek(target_counter) => {
                        cpu.seek(&sks.key, target_counter);
                        gpu.seek(&cuda_sks, target_counter, &streams).unwrap();
                        None
                    }
                    Transcipher(client_counter, n_bits) => {
                        client.seek(client_counter);
                        let message = message_from_seed(&seed, n_bits);
                        Some(client.encrypt_bits(&message, n_bits).unwrap())
                    }
                    TranscipherKreyvium => Some(kreyvium_input.clone()),
                    TranscipherTampered(n_bytes) => {
                        Some(tampered_stream_ciphertext(cpu.current_counter(), n_bytes))
                    }
                };

                if let Some(input) = input {
                    let output_layout =
                        TranscipheringOutputLayout::radix(input.n_bits(), msg_mod).unwrap();
                    assert_same_result(
                        &cks,
                        cpu.transcipher(&sks.key, &input, &output_layout),
                        gpu.transcipher(&cuda_sks, &input, &output_layout, &streams)
                            .map(|output| output.to_cpu_blocks(&streams)),
                        &ctx,
                    );
                }

                assert_eq!(gpu.current_counter(), cpu.current_counter(), "{ctx}");
                assert_eq!(gpu.remaining_bits(), cpu.remaining_bits(), "{ctx}");
            }
        }
    }
}

/// Both devices must refuse, with the same error
fn assert_same_error<T, U>(cpu: crate::Result<T>, gpu: crate::Result<U>) {
    match (cpu, gpu) {
        (Err(cpu_err), Err(gpu_err)) => assert_eq!(gpu_err.to_string(), cpu_err.to_string()),
        (cpu_res, gpu_res) => panic!("CPU ok: {}, GPU ok: {}", cpu_res.is_ok(), gpu_res.is_ok()),
    }
}

/// A mask compressed on one device must decompress on both devices into the bits of the mask. A
/// mask or a compressed mask refused on CPU must be refused on GPU with the CPU error.
fn integer_gpu_one_time_pad_compressed_mask(meta_params: MetaParameters) {
    let comp_params = meta_params.compression_parameters.unwrap();

    let (cks, _) = KEY_CACHE.get_from_params(meta_params.compute_parameters);
    let streams = CudaStreams::new_multi_gpu();
    let cuda_sks = CudaServerKey::new(&cks, &streams);
    let transciphering_key = gpu_transciphering_key(&cks, &streams);

    let private_compression_key = cks.new_compression_private_key(comp_params);
    let (compressed_compression_key, compressed_decompression_key) =
        cks.new_compressed_compression_decompression_keys(&private_compression_key);
    let gpu_comp_key = compressed_compression_key.decompress_to_cuda(&streams);
    let gpu_decomp_key = compressed_decompression_key.decompress_to_cuda(
        cks.parameters().glwe_dimension(),
        cks.parameters().polynomial_size(),
        cks.parameters().message_modulus(),
        cks.parameters().carry_modulus(),
        cks.parameters().ciphertext_modulus(),
        &streams,
    );
    let cpu_comp_key = compressed_compression_key.decompress().key;
    let cpu_decomp_key = compressed_decompression_key.decompress().key;

    let seed: [u8; 32] = rand::thread_rng().gen();
    println!("integer_gpu_one_time_pad_compressed_mask seed={seed:02x?}");

    let new_random = |n_bits: u64| {
        CudaOneTimePadFheSecretMask::new_random(
            seed.as_slice(),
            &transciphering_key,
            &cuda_sks,
            n_bits,
            &streams,
        )
        .unwrap()
    };
    let gpu_decompress = |compressed: &CompressedOneTimePadFheSecretMask| {
        CudaOneTimePadFheSecretMask::decompress(compressed, &gpu_decomp_key, &streams)
    };

    // 7 ciphertexts, then enough ciphertexts of 2 bits to fill a GLWE and start a second one
    let two_glwes_bits = 2 * (comp_params.lwe_per_glwe().0 as u64 + 3);
    for n_bits in [14, two_glwes_bits] {
        let gpu_mask = new_random(n_bits);
        let cpu_mask = gpu_mask.to_cpu(&streams);
        let expected = cpu_mask.decrypt(&cks.key);

        for (compressed_on, compressed) in [
            ("CPU", cpu_mask.compress(&cpu_comp_key).unwrap()),
            ("GPU", gpu_mask.compress(&gpu_comp_key, &streams).unwrap()),
        ] {
            assert_eq!(compressed.layout(), cpu_mask.layout());

            let on_cpu = compressed.decompress(&cpu_decomp_key).unwrap();
            let on_gpu = gpu_decompress(&compressed).unwrap().to_cpu(&streams);
            for (decompressed_on, decompressed) in [("CPU", on_cpu), ("GPU", on_gpu)] {
                assert!(
                    decompressed.decrypt(&cks.key) == expected,
                    "{n_bits} bits, compressed on {compressed_on}, decompressed on \
                    {decompressed_on}, seed={seed:02x?}"
                );
            }
        }
    }

    // Compression only keeps the message part, so other layouts are refused
    for layout in [
        KeyStreamLayout::full_space(cuda_sks.message_modulus, cuda_sks.carry_modulus).unwrap(),
        KeyStreamLayout::single_bit(),
    ] {
        let gpu_mask = CudaOneTimePadFheSecretMask::new_random_with_layout(
            seed.as_slice(),
            &transciphering_key,
            &cuda_sks,
            16,
            layout,
            &streams,
        )
        .unwrap();
        assert_same_error(
            gpu_mask.to_cpu(&streams).compress(&cpu_comp_key),
            gpu_mask.compress(&gpu_comp_key, &streams),
        );
    }

    // Decompression requires equal message and carry moduli, so a mask using the message space of
    // other parameters is refused
    let cks_1_2 = crate::shortint::ClientKey::new(
        TEST_PARAM_MESSAGE_1_CARRY_2_COMPACT_PK_KS_PBS_GAUSSIAN_2M128,
    );
    let cpu_mask = OneTimePadPlainSecretMask::new(vec![0xAB; 2], 16)
        .encrypt(&cks_1_2)
        .unwrap();
    assert_same_error(
        cpu_mask.compress(&cpu_comp_key),
        CudaOneTimePadFheSecretMask::from_cpu(&cpu_mask, &cuda_sks, &streams)
            .compress(&gpu_comp_key, &streams),
    );

    // A stored mask that declares 1 bit per ciphertext while its ciphertexts hold 2 bits
    let compressed = new_random(16).compress(&gpu_comp_key, &streams).unwrap();
    let wrong_layout = CompressedOneTimePadFheSecretMask::from_compressed_list(
        compressed.compressed_list().clone(),
        KeyStreamLayout::single_bit(),
    );
    assert_same_error(
        wrong_layout.decompress(&cpu_decomp_key),
        gpu_decompress(&wrong_layout),
    );

    // An empty mask goes through the whole flow
    let compressed = new_random(0).compress(&gpu_comp_key, &streams).unwrap();
    for decompressed in [
        compressed.decompress(&cpu_decomp_key).unwrap(),
        gpu_decompress(&compressed).unwrap().to_cpu(&streams),
    ] {
        assert!(decompressed.ciphertexts().is_empty());
    }
}

/// A mask squashed then compressed on GPU must decrypt to the bits of the mask at both steps,
/// whether its ciphertexts are packed by pairs or squashed one by one. So must a mask squashed
/// on CPU and compressed on GPU. A mask refused on CPU must be refused on GPU with the CPU error.
fn integer_gpu_one_time_pad_squashed_noise_mask(meta_params: MetaParameters) {
    use super::CudaSquashedNoiseOneTimePadFheSecretMask;
    use crate::integer::ciphertext::NoiseSquashingCompressionPrivateKey;
    use crate::integer::gpu::list_compression::server_keys::CudaNoiseSquashingCompressionKey;
    use crate::integer::noise_squashing::NoiseSquashingPrivateKey;

    let ns_params = meta_params.noise_squashing_parameters.unwrap();

    let (cks, sks) = KEY_CACHE.get_from_params(meta_params.compute_parameters);
    let streams = CudaStreams::new_multi_gpu();
    let cuda_sks = CudaServerKey::new(&cks, &streams);

    let ns_private_key = NoiseSquashingPrivateKey::new(ns_params.parameters);
    let compressed_nsk = cks.new_compressed_noise_squashing_key(&ns_private_key);
    let cpu_nsk = compressed_nsk.decompress();
    let gpu_nsk = compressed_nsk.decompress_to_cuda(&streams);

    let comp_private_key =
        NoiseSquashingCompressionPrivateKey::new(ns_params.compression_parameters.unwrap());
    let gpu_comp_key = CudaNoiseSquashingCompressionKey::from_noise_squashing_compression_key(
        &ns_private_key.new_noise_squashing_compression_key(&comp_private_key),
        &streams,
    );

    let to_gpu = |mask: &OneTimePadFheSecretMask| {
        CudaOneTimePadFheSecretMask::from_cpu(mask, &cuda_sks, &streams)
    };
    let (msg_mod, carry_mod) = (cuda_sks.message_modulus, cuda_sks.carry_modulus);
    let full_space = KeyStreamLayout::full_space(msg_mod, carry_mod).unwrap();
    let message_space = KeyStreamLayout::message_space(msg_mod).unwrap();

    // (layout of the mask, layout of the squashed mask). Only the message space is packed by
    // pairs, the two other layouts go through the squash of each ciphertext alone.
    let layouts = [
        (full_space.clone(), full_space.clone()),
        (message_space.clone(), full_space),
        (KeyStreamLayout::single_bit(), KeyStreamLayout::single_bit()),
    ];
    // Byte aligned and not. The asymmetric patterns catch a reversed bit or ciphertext order.
    let plain_masks = [
        (
            OneTimePadPlainSecretMask::new(vec![0x1F, 0x3E, 0x5D, 0x7C], 32),
            32,
        ),
        (OneTimePadPlainSecretMask::new(vec![0x1F, 0x0E], 12), 12),
    ];

    for (layout, squashed_layout) in layouts {
        for (plain, n_bits) in &plain_masks {
            let context = format!("{} bits per ct, {n_bits} bits", layout.bits_per_ct());
            let cpu_mask = plain.encrypt_with_layout(&cks.key, layout.clone()).unwrap();

            let squashed = to_gpu(&cpu_mask)
                .squash_noise(&gpu_nsk, &cuda_sks, &streams)
                .unwrap();
            let squashed_on_cpu = squashed.to_cpu(&streams);
            assert_eq!(squashed_on_cpu.layout(), &squashed_layout, "{context}");
            assert_eq!(
                squashed_on_cpu.ciphertexts().len(),
                n_bits / usize::from(squashed_layout.bits_per_ct().get()),
                "{context}"
            );
            assert!(
                squashed_on_cpu.decrypt(&ns_private_key.key) == *plain,
                "squashed, {context}"
            );

            let from_cpu = CudaSquashedNoiseOneTimePadFheSecretMask::from_cpu(
                &cpu_mask.squash_noise(&cpu_nsk.key, &sks.key).unwrap(),
                &streams,
            );
            for (squashed_on, squashed) in [("GPU", &squashed), ("CPU", &from_cpu)] {
                let compressed = squashed.compress(&gpu_comp_key, &streams).unwrap();
                assert!(
                    compressed.decrypt(&comp_private_key.key).unwrap() == *plain,
                    "squashed on {squashed_on}, compressed, {context}"
                );
            }
        }
    }

    // A message space mask is squashed by pairs, so it must have an even number of ciphertexts
    let odd_mask = OneTimePadPlainSecretMask::new(vec![0b10_0111], 6)
        .encrypt_with_layout(&cks.key, message_space)
        .unwrap();
    assert_eq!(odd_mask.ciphertexts().len(), 3);
    assert_same_error(
        odd_mask.squash_noise(&cpu_nsk.key, &sks.key),
        to_gpu(&odd_mask).squash_noise(&gpu_nsk, &cuda_sks, &streams),
    );

    // An empty mask goes through the whole flow
    let empty = OneTimePadPlainSecretMask::new(vec![], 0);
    let empty_mask = empty.encrypt(&cks.key).unwrap();
    let from_cpu = CudaSquashedNoiseOneTimePadFheSecretMask::from_cpu(
        &empty_mask.squash_noise(&cpu_nsk.key, &sks.key).unwrap(),
        &streams,
    );
    let squashed = to_gpu(&empty_mask)
        .squash_noise(&gpu_nsk, &cuda_sks, &streams)
        .unwrap();
    for squashed in [&squashed, &from_cpu] {
        assert!(squashed.to_cpu(&streams).ciphertexts().is_empty());
        let compressed = squashed.compress(&gpu_comp_key, &streams).unwrap();
        assert!(compressed.decrypt(&comp_private_key.key).unwrap() == empty);
    }
}
