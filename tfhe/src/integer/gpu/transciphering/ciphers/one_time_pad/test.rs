use std::num::NonZeroU8;

use rand::Rng;

use super::{CudaOneTimePadFheSecretMask, CudaOneTimePadState};
use crate::core_crypto::gpu::CudaStreams;
use crate::integer::gpu::server_key::tests_unsigned::create_gpu_parameterized_test;
use crate::integer::gpu::transciphering::CudaIntegerTranscipherer;
use crate::integer::gpu::{CudaOprfServerKey, CudaServerKey};
use crate::integer::keycache::KEY_CACHE;
use crate::integer::oprf::ExpandedOprfServerKey;
use crate::integer::ClientKey;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use crate::shortint::Ciphertext;
use crate::transciphering::{
    CompressedTranscipheringServerKey, KeyStreamLayout, KreyviumPlainState, MaskGenerationError,
    OneTimePadFheSecretMask, OneTimePadFheState, OneTimePadPlainState, StreamCipher,
    StreamCipherKind, StreamCiphertext, Transcipherer, TranscipheringOutputLayout,
    TranscipheringPrivateKey,
};

create_gpu_parameterized_test!(integer_gpu_one_time_pad_new_random {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

create_gpu_parameterized_test!(integer_gpu_one_time_pad_state_matches_cpu {
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

/// GPU OPRF key with the parameters of the computation key
fn gpu_oprf_key(cks: &ClientKey, streams: &CudaStreams) -> CudaOprfServerKey {
    let private_key =
        TranscipheringPrivateKey::new(&cks.key, TranscipheringParameters::SameAsCompute);
    let expanded_key = CompressedTranscipheringServerKey::new(&private_key, &cks.key)
        .unwrap()
        .expand();
    CudaOprfServerKey::from_expanded_cpu(
        &ExpandedOprfServerKey::from_raw_parts(expanded_key.into_raw_parts()),
        streams,
    )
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
        // CPU and GPU OPRF keys from the same key material
        let private_key = TranscipheringPrivateKey::new(&cks.key, transciphering_params);
        let expanded_key = CompressedTranscipheringServerKey::new(&private_key, &cks.key)
            .unwrap()
            .expand();
        let cpu_oprf_key = expanded_key.to_fourier();
        let gpu_oprf_key = CudaOprfServerKey::from_expanded_cpu(
            &ExpandedOprfServerKey::from_raw_parts(expanded_key.into_raw_parts()),
            &streams,
        );

        let seed: [u8; 32] = rand::thread_rng().gen();
        println!("integer_gpu_one_time_pad_new_random {transciphering_params:?} seed={seed:02x?}");

        // to_cpu goes through OneTimePadFheSecretMask::new, which checks the degree and noise of
        // each ciphertext
        let check_same_mask = |gpu_mask: CudaOneTimePadFheSecretMask,
                               cpu_mask: OneTimePadFheSecretMask| {
            let gpu_mask = gpu_mask.to_cpu(&streams);
            assert_eq!(
                gpu_mask.layout().bits_per_ct(),
                cpu_mask.layout().bits_per_ct()
            );
            assert_eq!(
                decrypted(&gpu_mask),
                decrypted(&cpu_mask),
                "{transciphering_params:?}, bits per ct: {}, seed={seed:02x?}",
                cpu_mask.layout().bits_per_ct()
            );
        };

        let n_bits = 64;

        let message_space = KeyStreamLayout::message_space(cuda_sks.message_modulus).unwrap();
        let full_space =
            KeyStreamLayout::full_space(cuda_sks.message_modulus, cuda_sks.carry_modulus).unwrap();

        for layout in [
            KeyStreamLayout::single_bit(),
            message_space,
            full_space.clone(),
        ] {
            let gpu_mask = CudaOneTimePadFheSecretMask::new_random_with_layout(
                seed.as_slice(),
                &gpu_oprf_key,
                &cuda_sks,
                n_bits,
                layout.clone(),
                &streams,
            )
            .unwrap();
            let cpu_mask = OneTimePadFheSecretMask::new_random_with_layout(
                seed.as_slice(),
                &cpu_oprf_key,
                &sks.key,
                n_bits,
                layout,
            )
            .unwrap();
            check_same_mask(gpu_mask, cpu_mask);
        }

        // Default layout: the message space. With several sizes, the GPU masks share their prefix
        // as the CPU ones do. The largest mask has enough blocks for the backend to split them
        // between GPUs with classical parameters, when there are several.
        for default_layout_bits in [16, 64, 1024] {
            let gpu_mask = CudaOneTimePadFheSecretMask::new_random(
                seed.as_slice(),
                &gpu_oprf_key,
                &cuda_sks,
                default_layout_bits,
                &streams,
            )
            .unwrap();
            let cpu_mask = OneTimePadFheSecretMask::new_random(
                seed.as_slice(),
                &cpu_oprf_key,
                &sks.key,
                default_layout_bits,
            )
            .unwrap();
            check_same_mask(gpu_mask, cpu_mask);
        }

        // An empty mask, as on CPU
        assert!(matches!(
            CudaOneTimePadFheSecretMask::get_new_random_size_on_gpu(
                &gpu_oprf_key,
                &cuda_sks,
                0,
                &streams
            ),
            Ok(0)
        ));
        let empty_mask = CudaOneTimePadFheSecretMask::new_random(
            seed.as_slice(),
            &gpu_oprf_key,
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
                    &gpu_oprf_key,
                    &cuda_sks,
                    invalid_n_bits,
                    full_space.clone(),
                    &streams
                ),
                Err(MaskGenerationError::InvalidMaskSize)
            ));
            assert!(matches!(
                CudaOneTimePadFheSecretMask::get_new_random_with_layout_size_on_gpu(
                    &gpu_oprf_key,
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
                    &gpu_oprf_key,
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
    let oprf_key = gpu_oprf_key(&cks, &streams);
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
                &oprf_key,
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
