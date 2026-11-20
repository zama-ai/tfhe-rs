use rand::Rng;
use tfhe_safe_serialize::{safe_deserialize, safe_serialize};

use super::{
    classical_config, mixed_stream_ciphertext_list, squashed_noise_config,
    test_case_empty_stream_ciphertext_list, test_case_mixed_stream_ciphertext_list,
    test_case_one_time_pad_rejected_inputs, test_case_one_time_pad_squashed_noise,
    test_case_one_time_pad_transcipher_from_shared_pad, test_case_one_time_pad_using_oprf,
    test_case_several_stream_ciphertext_lists, test_case_stream_ciphertext_list,
    test_case_stream_ciphertext_list_past_the_pad, test_case_tampered_stream_ciphertext_list,
    SIZE_LIMIT,
};
use crate::shortint::parameters::{OprfParameters, TranscipheringParameters};
use crate::shortint::prelude::LweDimension;
use crate::FheUint64;

/// Sets a server key of [classical_config] on the GPU and returns its client key
fn set_gpu_server_key() -> crate::ClientKey {
    let client_key = crate::ClientKey::generate(classical_config());
    crate::set_server_key(crate::CompressedServerKey::new(&client_key).decompress_to_gpu());
    client_key
}

#[test]
fn test_gpu_one_time_pad_using_oprf() {
    for params in [
        TranscipheringParameters::SameAsCompute,
        TranscipheringParameters::DedicatedOprf(OprfParameters {
            lwe_dimension: LweDimension(600),
        }),
    ] {
        test_gpu_one_time_pad_using_oprf_impl(params)
    }
}

/// The pad sent to the client, the stored one and the one used to transcipher may come from
/// different devices. So a seed must give the same pad on CPU and on GPU, a pad stored by one
/// device must be usable by the other, and a pad must follow the server key from one device
/// to the other.
fn test_gpu_one_time_pad_using_oprf_impl(params: TranscipheringParameters) {
    use crate::conformance::ParameterSetConformant;
    use crate::high_level_api::transciphering::{
        CompressedOneTimePadFheSecretMask, CompressedOneTimePadFheSecretMaskConformanceParams,
        HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::shortint::parameters::COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    use crate::transciphering::OneTimePadPlainState;
    use crate::{set_server_key, ClientKey, CompressedServerKey, Device, Seed};
    use rand::Rng;

    const KEY_SET: u64 = 0x00C0_FFEE;

    let mut rng = rand::thread_rng();

    let mut client_key = ClientKey::generate(
        classical_config()
            .enable_compression(COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_transciphering(params),
    );
    client_key.tag_mut().set_u64(KEY_SET);
    let compressed_server_key = CompressedServerKey::new(&client_key);
    let cpu_server_key = compressed_server_key.decompress();
    // A stored pad is checked against the CPU parameters, whichever device stored it
    let conformance_params =
        CompressedOneTimePadFheSecretMaskConformanceParams::try_from(&cpu_server_key).unwrap();

    // Server: generate a random FHE pad and store it, on CPU, then on GPU with the same seed
    let seed = rng.gen();
    set_server_key(cpu_server_key);
    let mut cpu_mask = OneTimePadFheSecretMask::new_random(Seed(seed), 64).unwrap();
    assert_eq!(cpu_mask.current_device(), Device::Cpu);
    let plain_mask = cpu_mask.decrypt(&client_key);
    let stored_by_cpu = cpu_mask.compress().unwrap();

    set_server_key(compressed_server_key.decompress_to_gpu());
    let mut gpu_mask = OneTimePadFheSecretMask::new_random(Seed(seed), 64).unwrap();
    assert_eq!(gpu_mask.current_device(), Device::CudaGpu);
    assert!(gpu_mask.decrypt(&client_key) == plain_mask);
    let mut stored = vec![];
    safe_serialize(&gpu_mask.compress().unwrap(), &mut stored, SIZE_LIMIT).unwrap();
    // The pad generated on CPU is copied to the GPU of the server key to be stored
    let stored_from_cpu_pad = cpu_mask.compress().unwrap();
    assert!(
        stored_from_cpu_pad
            .decompress()
            .unwrap()
            .decrypt(&client_key)
            == plain_mask
    );

    // The pad stored by the CPU decompresses on GPU into the same pad
    let from_cpu_storage = stored_by_cpu.decompress().unwrap();
    assert!(from_cpu_storage.decrypt(&client_key) == plain_mask);

    // Server: load the pad stored by the GPU, decompress it and transcipher with it
    let stored: CompressedOneTimePadFheSecretMask =
        safe_deserialize(stored.as_slice(), SIZE_LIMIT).unwrap();
    assert!(stored.is_conformant(&conformance_params));
    assert_eq!(stored.tag().as_u64(), KEY_SET);
    let from_storage = stored.decompress().unwrap();
    assert_eq!(from_storage.tag().as_u64(), KEY_SET);

    let input: u64 = rng.gen();
    let sym_cipher = OneTimePadPlainState::new(plain_mask.clone())
        .try_encrypt(input)
        .unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(from_storage).unwrap();
    let transciphered: FheUint64 = fhe_stream.transcipher(&sym_cipher).unwrap();
    let recovered: u64 = transciphered.decrypt(&client_key);
    assert_eq!(recovered, input);

    cpu_mask.move_to_current_device().unwrap();
    assert_eq!(cpu_mask.current_device(), Device::CudaGpu);
    assert!(cpu_mask.decrypt(&client_key) == plain_mask);

    set_server_key(compressed_server_key.decompress());
    // The pad held by the GPU is copied to the CPU to be stored
    let stored_from_gpu_pad = gpu_mask.compress().unwrap();
    assert!(
        stored_from_gpu_pad
            .decompress()
            .unwrap()
            .decrypt(&client_key)
            == plain_mask
    );
    gpu_mask.move_to_current_device().unwrap();
    assert_eq!(gpu_mask.current_device(), Device::Cpu);
    assert!(gpu_mask.decrypt(&client_key) == plain_mask);

    set_server_key(compressed_server_key.decompress_to_gpu());
    test_case_one_time_pad_using_oprf(&client_key);
}

#[test]
fn test_gpu_one_time_pad_rejected_inputs() {
    let client_key = set_gpu_server_key();

    test_case_one_time_pad_rejected_inputs(&client_key);
}

/// A pad held by the other device than the server key must be copied to it
#[test]
fn test_gpu_one_time_pad_transcipher_from_shared_pad() {
    use crate::high_level_api::transciphering::OneTimePadFheSecretMask;
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use crate::{
        set_server_key, ClientKey, CompressedServerKey, Device, FheUint32, HlStreamCipher,
    };

    let client_key = ClientKey::generate(classical_config());
    let compressed_server_key = CompressedServerKey::new(&client_key);

    set_server_key(compressed_server_key.decompress_to_gpu());
    test_case_one_time_pad_transcipher_from_shared_pad(&client_key);

    let plain_mask = OneTimePadPlainSecretMask::new(vec![0x1F, 0x3E, 0x5D, 0x7C], 32);
    let clear: u32 = rand::thread_rng().gen();
    let input = OneTimePadPlainState::new(plain_mask.clone())
        .try_encrypt(clear)
        .unwrap();
    let transciphered = |mask: &OneTimePadFheSecretMask| -> u32 {
        let output: FheUint32 = mask.transcipher(&input).unwrap();
        output.decrypt(&client_key)
    };
    let gpu_mask = OneTimePadFheSecretMask::try_encrypt(plain_mask.clone(), &client_key).unwrap();
    assert_eq!(gpu_mask.current_device(), Device::CudaGpu);

    // Server key on CPU, pad on GPU
    set_server_key(compressed_server_key.decompress());
    let cpu_mask = OneTimePadFheSecretMask::try_encrypt(plain_mask, &client_key).unwrap();
    assert_eq!(cpu_mask.current_device(), Device::Cpu);
    assert_eq!(transciphered(&gpu_mask), clear);

    // Server key on GPU, pad on CPU
    set_server_key(compressed_server_key.decompress_to_gpu());
    assert_eq!(transciphered(&cpu_mask), clear);
}

#[test]
fn test_gpu_stream_ciphertext_list() {
    let client_key = set_gpu_server_key();

    test_case_stream_ciphertext_list(&client_key);
}

#[test]
fn test_gpu_empty_stream_ciphertext_list() {
    let client_key = set_gpu_server_key();

    test_case_empty_stream_ciphertext_list(&client_key);
}

#[test]
fn test_gpu_mixed_stream_ciphertext_list() {
    let client_key = set_gpu_server_key();

    test_case_mixed_stream_ciphertext_list(&client_key);
}

/// The same list and pad give, on both devices, blocks that decrypt to the same values and
/// have the same degree and noise level
#[test]
fn test_gpu_mixed_stream_ciphertext_list_matches_cpu() {
    use crate::{set_server_key, ClientKey, CompressedServerKey};

    let client_key = ClientKey::generate(classical_config());
    let compressed_server_key = CompressedServerKey::new(&client_key);
    let (list, pad, _) = mixed_stream_ciphertext_list();

    set_server_key(compressed_server_key.decompress());
    let cpu_items = transciphered_items(&list, &pad, &client_key);
    set_server_key(compressed_server_key.decompress_to_gpu());
    let gpu_items = transciphered_items(&list, &pad, &client_key);

    let shortint_key = &client_key.key.key.key;
    assert_eq!(cpu_items.len(), gpu_items.len());
    for (index, ((cpu_kind, cpu_blocks), (gpu_kind, gpu_blocks))) in
        cpu_items.iter().zip(&gpu_items).enumerate()
    {
        assert_eq!(cpu_kind, gpu_kind, "item {index}");
        assert_eq!(cpu_blocks.len(), gpu_blocks.len(), "item {index}");
        for (cpu_block, gpu_block) in cpu_blocks.iter().zip(gpu_blocks) {
            assert_eq!(
                shortint_key.decrypt_message_and_carry(cpu_block),
                shortint_key.decrypt_message_and_carry(gpu_block),
                "item {index}"
            );
            assert_eq!(cpu_block.degree, gpu_block.degree, "item {index}");
            assert_eq!(
                cpu_block.noise_level(),
                gpu_block.noise_level(),
                "item {index}"
            );
        }
    }
}

/// Transciphers list with pad on the device of the current server key, and returns the kind
/// and the blocks of each value, brought back to the CPU
fn transciphered_items(
    list: &crate::high_level_api::transciphering::StreamCiphertextList,
    pad: &crate::transciphering::OneTimePadPlainSecretMask,
    client_key: &crate::ClientKey,
) -> Vec<(crate::FheTypes, Vec<crate::shortint::Ciphertext>)> {
    use crate::high_level_api::transciphering::{
        HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::{
        FheBool, FheInt16, FheInt64, FheTypes, FheUint128, FheUint160, FheUint256, FheUint32,
        FheUint4, FheUint8,
    };

    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(pad.clone(), client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
    let expander = fhe_stream.transcipher_list(list).unwrap();

    (0..expander.len())
        .map(|index| {
            macro_rules! radix_blocks {
                ($ty:ty) => {
                    expander
                        .get::<$ty>(index)
                        .unwrap()
                        .unwrap()
                        .into_raw_parts()
                        .0
                        .blocks
                };
            }

            let kind = expander.get_kind_of(index).unwrap();
            let blocks = match kind {
                FheTypes::Bool => vec![expander
                    .get::<FheBool>(index)
                    .unwrap()
                    .unwrap()
                    .into_raw_parts()
                    .0
                    .into_raw_parts()],
                FheTypes::Uint4 => radix_blocks!(FheUint4),
                FheTypes::Uint8 => radix_blocks!(FheUint8),
                FheTypes::Uint32 => radix_blocks!(FheUint32),
                FheTypes::Uint128 => radix_blocks!(FheUint128),
                FheTypes::Uint160 => radix_blocks!(FheUint160),
                FheTypes::Uint256 => radix_blocks!(FheUint256),
                FheTypes::Int16 => radix_blocks!(FheInt16),
                FheTypes::Int64 => radix_blocks!(FheInt64),
                _ => panic!("no value of type {kind:?} in the mixed list"),
            };
            (kind, blocks)
        })
        .collect()
}

#[test]
fn test_gpu_several_stream_ciphertext_lists() {
    let client_key = set_gpu_server_key();

    test_case_several_stream_ciphertext_lists(&client_key);
}

#[test]
fn test_gpu_stream_ciphertext_list_past_the_pad() {
    let client_key = set_gpu_server_key();

    test_case_stream_ciphertext_list_past_the_pad(&client_key);
}

#[test]
fn test_gpu_tampered_stream_ciphertext_list() {
    let client_key = set_gpu_server_key();

    test_case_tampered_stream_ciphertext_list(&client_key);
}

/// The KMS side of the shared case stays on CPU and must not see that the pad was squashed and
/// compressed on GPU. A pad or a squashed pad held by the other device than the server key must
/// give the same result.
#[test]
fn test_gpu_one_time_pad_squashed_noise() {
    use crate::high_level_api::transciphering::OneTimePadFheSecretMask;
    use crate::prelude::*;
    use crate::transciphering::OneTimePadPlainSecretMask;
    use crate::{set_server_key, ClientKey, CompressedServerKey, Device};

    let client_key = ClientKey::generate(squashed_noise_config());
    let compressed_server_key = CompressedServerKey::new(&client_key);
    let cpu_server_key = compressed_server_key.decompress();

    set_server_key(compressed_server_key.decompress_to_gpu());
    test_case_one_time_pad_squashed_noise(&client_key, &cpu_server_key);

    let plain_mask = OneTimePadPlainSecretMask::new(vec![0x1F, 0x3E, 0x5D, 0x7C], 32);
    let gpu_mask = OneTimePadFheSecretMask::try_encrypt(plain_mask.clone(), &client_key).unwrap();
    assert_eq!(gpu_mask.current_device(), Device::CudaGpu);
    let gpu_squashed = gpu_mask.squash_noise().unwrap();

    // Server key on CPU, pad and squashed pad on GPU
    set_server_key(cpu_server_key);
    let cpu_mask = OneTimePadFheSecretMask::try_encrypt(plain_mask.clone(), &client_key).unwrap();
    assert_eq!(cpu_mask.current_device(), Device::Cpu);
    let cpu_squashed = cpu_mask.squash_noise().unwrap();
    assert!(gpu_mask.squash_noise().unwrap().decrypt(&client_key) == plain_mask);
    assert!(gpu_squashed.compress().unwrap().decrypt(&client_key) == plain_mask);

    // Server key on GPU, pad and squashed pad on CPU
    set_server_key(compressed_server_key.decompress_to_gpu());
    assert!(cpu_mask.squash_noise().unwrap().decrypt(&client_key) == plain_mask);
    assert!(cpu_squashed.compress().unwrap().decrypt(&client_key) == plain_mask);
}
