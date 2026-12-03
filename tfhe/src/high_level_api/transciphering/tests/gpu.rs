use super::{
    classical_config, mixed_stream_ciphertext_list, test_case_empty_stream_ciphertext_list,
    test_case_mixed_stream_ciphertext_list, test_case_one_time_pad_rejected_inputs,
    test_case_one_time_pad_using_oprf, test_case_several_stream_ciphertext_lists,
    test_case_stream_ciphertext_list, test_case_stream_ciphertext_list_past_the_pad,
    test_case_tampered_stream_ciphertext_list,
};
use crate::shortint::parameters::{OprfParameters, TranscipheringParameters};
use crate::shortint::prelude::LweDimension;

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

/// The pad sent to the client and the one used to transcipher may come from different
/// devices, so a seed must give the same pad on CPU and on GPU, and a pad must follow the
/// server key from one device to the other.
fn test_gpu_one_time_pad_using_oprf_impl(params: TranscipheringParameters) {
    use crate::high_level_api::transciphering::OneTimePadFheSecretMask;
    use crate::prelude::*;
    use crate::{set_server_key, ClientKey, CompressedServerKey, Device, Seed};
    use rand::Rng;

    let mut client_key = ClientKey::generate(classical_config().enable_transciphering(params));
    client_key.tag_mut().set_u64(0x00C0_FFEE);
    let compressed_server_key = CompressedServerKey::new(&client_key);

    let seed = rand::thread_rng().gen();
    set_server_key(compressed_server_key.decompress());
    let mut cpu_mask = OneTimePadFheSecretMask::new_random(Seed(seed), 64).unwrap();
    assert_eq!(cpu_mask.current_device(), Device::Cpu);
    let plain_mask = cpu_mask.decrypt(&client_key);

    set_server_key(compressed_server_key.decompress_to_gpu());
    let mut gpu_mask = OneTimePadFheSecretMask::new_random(Seed(seed), 64).unwrap();
    assert_eq!(gpu_mask.current_device(), Device::CudaGpu);
    assert!(gpu_mask.decrypt(&client_key) == plain_mask);

    cpu_mask.move_to_current_device().unwrap();
    assert_eq!(cpu_mask.current_device(), Device::CudaGpu);
    assert!(cpu_mask.decrypt(&client_key) == plain_mask);

    set_server_key(compressed_server_key.decompress());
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
        FheBool, FheInt16, FheInt64, FheTypes, FheUint128, FheUint160, FheUint2, FheUint256,
        FheUint32, FheUint8,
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
                    .into_raw_parts()],
                FheTypes::Uint2 => radix_blocks!(FheUint2),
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
