use tfhe_safe_serialize::{safe_deserialize, safe_serialize};

use super::{
    classical_config, test_case_empty_stream_ciphertext_list,
    test_case_mixed_stream_ciphertext_list, test_case_one_time_pad_rejected_inputs,
    test_case_one_time_pad_transcipher_from_shared_pad, test_case_one_time_pad_using_oprf,
    test_case_several_stream_ciphertext_lists, test_case_stream_ciphertext_list,
    test_case_stream_ciphertext_list_past_the_pad, test_case_tampered_stream_ciphertext_list,
    SIZE_LIMIT,
};
use crate::shortint::parameters::{OprfParameters, TranscipheringParameters};
use crate::shortint::prelude::LweDimension;
use crate::{FheUint64, HlStreamCipher};

/// Sets a server key of [classical_config] on the CPU and returns its client key
fn set_cpu_server_key() -> crate::ClientKey {
    let (client_key, server_key) = crate::generate_keys(classical_config());
    crate::set_server_key(server_key);
    client_key
}

#[test]
fn test_kreyvium() {
    use crate::high_level_api::transciphering::{
        HlStreamCipher, HlTranscipherer, KreyviumFheKey, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::transciphering::{KreyviumPlainKey, KreyviumPlainState};
    use crate::{generate_keys, set_server_key, ConfigBuilder};
    use rand::Rng;

    let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    set_server_key(server_key);

    // Client: pick a symmetric key + IV and encrypt a u64 with plain Kreyvium.
    let mut rng = rand::thread_rng();
    let key_bits: [bool; 128] = std::array::from_fn(|_| rng.gen());
    let iv_bits: [bool; 128] = std::array::from_fn(|_| rng.gen());
    let mut sym = KreyviumPlainState::new(key_bits, iv_bits);

    let input: u64 = rng.gen();
    let sym_cipher = sym.try_encrypt(input).unwrap();

    // Client → server: ship the FHE-encrypted Kreyvium key (one-time setup).
    let plain_key = KreyviumPlainKey::from(key_bits);
    let fhe_kreyv_key = KreyviumFheKey::encrypt(plain_key, &client_key);

    // The key crosses the wire: round-trip it through versioned serialization.
    let mut serialized = vec![];
    safe_serialize(&fhe_kreyv_key, &mut serialized, SIZE_LIMIT).unwrap();
    let fhe_kreyv_key: KreyviumFheKey =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();

    // Server: warm up the FHE-side Kreyvium stream and transcipher.
    let mut fhe_stream = TranscipherSession::kreyvium(fhe_kreyv_key, iv_bits).unwrap();
    let transciphered: FheUint64 = fhe_stream.transcipher(&sym_cipher).unwrap();

    // Client: decrypt to recover `input`.
    let recovered: u64 = transciphered.decrypt(&client_key);
    assert_eq!(recovered, input);
}

/// Two values packed back-to-back against a single pad: the second input
/// starts at pad bit 64, so client and server must agree on the offset.
#[test]
fn test_one_time_pad() {
    use crate::high_level_api::transciphering::{
        HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use crate::{generate_keys, set_server_key, ConfigBuilder, FheUint32};
    use rand::Rng;

    let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    set_server_key(server_key);

    let mut rng = rand::thread_rng();
    let n_bits = 64 + 32;
    let pad_bytes: Vec<u8> = (0..n_bits / 8).map(|_| rng.gen()).collect();

    // Client → server: ship the FHE-encrypted pad.
    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(
        OneTimePadPlainSecretMask::new(pad_bytes.clone(), n_bits),
        &client_key,
    )
    .unwrap();

    // The pad crosses the wire: round-trip it through versioned serialization.
    let mut serialized = vec![];
    safe_serialize(&fhe_mask, &mut serialized, SIZE_LIMIT).unwrap();
    let fhe_mask: OneTimePadFheSecretMask =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();

    // Client: consume the same pad, in order, for both inputs.
    let mut sym = OneTimePadPlainState::new(OneTimePadPlainSecretMask::new(pad_bytes, n_bits));
    let input_a: u64 = rng.gen();
    let input_b: u32 = rng.gen();
    let sym_a = sym.try_encrypt(input_a).unwrap();
    let sym_b = sym.try_encrypt(input_b).unwrap();

    // Server: transcipher both against the same session.
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
    let transciphered_a: FheUint64 = fhe_stream.transcipher(&sym_a).unwrap();
    let transciphered_b: FheUint32 = fhe_stream.transcipher(&sym_b).unwrap();

    let recovered_a: u64 = transciphered_a.decrypt(&client_key);
    let recovered_b: u32 = transciphered_b.decrypt(&client_key);
    assert_eq!(recovered_a, input_a);
    assert_eq!(recovered_b, input_b);

    // The pad is spent: a further draw must fail rather than reuse bits.
    assert!(sym.try_encrypt(1u8).is_err());
}

/// Squash the noise of a pad and compress it, so that it can be decrypted by the KMS.
#[test]
fn test_one_time_pad_squashed_noise() {
    use crate::conformance::ParameterSetConformant;
    use crate::high_level_api::transciphering::{
        CompressedSquashedNoiseOneTimePadFheSecretMask,
        CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams, OneTimePadFheSecretMask,
    };
    use crate::prelude::*;
    use crate::shortint::parameters::current_params::{
        V1_9_NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        V1_9_NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        V1_9_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };
    use crate::transciphering::{KeyStreamLayout, OneTimePadPlainSecretMask};
    use crate::{
        generate_keys, set_server_key, CompressedSquashedNoiseCiphertextListConformanceParams,
        ConfigBuilder,
    };
    use rand::Rng;

    let config =
        ConfigBuilder::with_custom_parameters(V1_9_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_noise_squashing(
                V1_9_NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .enable_noise_squashing_compression(
                V1_9_NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .build();
    let (client_key, server_key) = generate_keys(config);
    let conformance_params =
        CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams::try_from(&server_key)
            .unwrap();
    // The pad is generated with the full space layout, so another layout is refused
    let single_bit_params = CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams::new(
        CompressedSquashedNoiseCiphertextListConformanceParams::try_from(&server_key).unwrap(),
        KeyStreamLayout::single_bit(),
    );
    set_server_key(server_key);

    let mut rng = rand::thread_rng();
    let n_bits = 64;
    let pad_bytes: Vec<u8> = (0..n_bits / 8).map(|_| rng.gen()).collect();
    let plain_mask = OneTimePadPlainSecretMask::new(pad_bytes, n_bits);

    let squashed = OneTimePadFheSecretMask::try_encrypt(plain_mask.clone(), &client_key)
        .unwrap()
        .squash_noise()
        .unwrap();
    assert!(squashed.decrypt(&client_key) == plain_mask);

    let compressed = squashed.compress().unwrap();

    // The compressed pad crosses the wire to the KMS
    let mut serialized = vec![];
    safe_serialize(&compressed, &mut serialized, SIZE_LIMIT).unwrap();
    let compressed: CompressedSquashedNoiseOneTimePadFheSecretMask =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();
    assert!(compressed.is_conformant(&conformance_params));
    assert!(!compressed.is_conformant(&single_bit_params));
    assert!(compressed.decrypt(&client_key) == plain_mask);

    // Decompression requires no key, and the result is decrypted with the compression key
    let decompressed = compressed.decompress().unwrap();
    assert!(decompressed.decrypt(&client_key) == plain_mask);

    // A decompressed mask is under the compression key, so it cannot be compressed again
    assert!(decompressed.compress().is_err());

    // The pad ciphertexts are squashed by pairs, so the pad must hold a multiple of 4 bits
    let odd_mask = OneTimePadFheSecretMask::try_encrypt(
        OneTimePadPlainSecretMask::new(vec![0; 9], 66),
        &client_key,
    )
    .unwrap();
    assert!(odd_mask.squash_noise().is_err());
}

#[test]
fn test_stream_ciphertext_list() {
    let client_key = set_cpu_server_key();

    test_case_stream_ciphertext_list(&client_key);
}

#[test]
fn test_empty_stream_ciphertext_list() {
    let client_key = set_cpu_server_key();

    test_case_empty_stream_ciphertext_list(&client_key);
}

#[test]
fn test_stream_ciphertext_list_conformance() {
    use crate::conformance::ParameterSetConformant;
    use crate::high_level_api::transciphering::StreamCiphertextList;
    use crate::integer::transciphering::{
        IntegerStreamCiphertextListConformanceParams, IntegerStreamCiphertextPart,
    };
    use crate::shortint::parameters::current_params::V1_9_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    use crate::shortint::MessageModulus;
    use crate::transciphering::{KreyviumPlainKey, KreyviumPlainState, StreamCipherKind};

    let mut cipher = KreyviumPlainState::new(KreyviumPlainKey::from([7u8; 16]), [3u8; 16]);
    let list = StreamCiphertextList::builder()
        .push(42u32)
        .push(true)
        .build(&mut cipher)
        .unwrap();

    let matching = IntegerStreamCiphertextListConformanceParams::from_parameters_and_max_n_bits(
        V1_9_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        StreamCipherKind::Kreyvium,
        40,
    );
    assert!(list.is_conformant(&matching));

    for mismatched in [
        IntegerStreamCiphertextListConformanceParams {
            cipher_kind: StreamCipherKind::OneTimePad,
            ..matching
        },
        IntegerStreamCiphertextListConformanceParams {
            max_n_bits: 39,
            ..matching
        },
        // 32 bits do not fill whole 3-bit blocks
        IntegerStreamCiphertextListConformanceParams {
            message_modulus: MessageModulus(8),
            ..matching
        },
    ] {
        assert!(!list.is_conformant(&mismatched));
    }

    // Simulate an attacker sending parts that do not describe the stream bits
    {
        #[derive(serde::Serialize)]
        struct Tampered {
            inner: crate::transciphering::StreamCiphertext,
            info: Vec<IntegerStreamCiphertextPart>,
        }

        let tampered = bincode::serialize(&Tampered {
            inner: list.integer().inner().clone(),
            info: vec![
                IntegerStreamCiphertextPart::Unsigned(32.try_into().unwrap()),
                IntegerStreamCiphertextPart::Unsigned(16.try_into().unwrap()),
            ],
        })
        .unwrap();
        let tampered: StreamCiphertextList = bincode::deserialize(&tampered).unwrap();

        assert!(!tampered.is_conformant(&matching));
    }
}

#[test]
fn test_stream_ciphertext_conformance() {
    use crate::conformance::ParameterSetConformant;
    use crate::high_level_api::transciphering::HlStreamCipher;
    use crate::integer::transciphering::{
        IntegerStreamCiphertextConformanceParams, IntegerStreamCiphertextKind,
    };
    use crate::transciphering::{KreyviumPlainKey, KreyviumPlainState, StreamCipherKind};

    let mut cipher = KreyviumPlainState::new(KreyviumPlainKey::from([7u8; 16]), [3u8; 16]);
    let ct = cipher.try_encrypt(42u64).unwrap();

    let matching = IntegerStreamCiphertextConformanceParams {
        cipher_kind: StreamCipherKind::Kreyvium,
        kind: IntegerStreamCiphertextKind::Unsigned,
        n_bits: 64,
    };
    assert!(ct.is_conformant(&matching));

    // Simulate an attacker building a tampered ciphertext
    {
        #[derive(serde::Serialize)]
        struct Tampered {
            kind: StreamCipherKind,
            encryption_counter: u64,
            n_bits: usize,
            bytes: Vec<u8>,
        }

        let tampered = bincode::serialize(&Tampered {
            kind: StreamCipherKind::Kreyvium,
            encryption_counter: 0,
            n_bits: 64,
            bytes: vec![0; 4],
        })
        .unwrap();
        let tampered: crate::transciphering::StreamCiphertext =
            bincode::deserialize(&tampered).unwrap();
        let tampered = crate::high_level_api::transciphering::StreamCiphertext::from_raw_parts(
            crate::integer::transciphering::IntegerStreamCiphertext::from_raw_parts(
                tampered,
                IntegerStreamCiphertextKind::Unsigned,
            ),
        );

        assert_eq!(tampered.n_bits(), 64);
        assert!(!tampered.is_conformant(&matching));
    }

    for mismatched in [
        IntegerStreamCiphertextConformanceParams {
            cipher_kind: StreamCipherKind::Aes,
            ..matching
        },
        IntegerStreamCiphertextConformanceParams {
            kind: IntegerStreamCiphertextKind::Signed,
            ..matching
        },
        IntegerStreamCiphertextConformanceParams {
            n_bits: 32,
            ..matching
        },
    ] {
        assert!(!ct.is_conformant(&mismatched), "{mismatched:?}");
    }
}

/// A ciphertext tagged as Boolean but carrying more than 1 bit must be rejected before any
/// keystream is consumed, otherwise the resulting FheBool could encrypt a value > 1.
#[test]
fn test_forged_boolean_is_rejected() {
    use crate::high_level_api::transciphering::{
        HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession,
    };
    use crate::integer::transciphering::{IntegerStreamCiphertext, IntegerStreamCiphertextKind};
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState, StreamCipher};
    use crate::{generate_keys, set_server_key, ConfigBuilder, FheBool};
    use rand::Rng;

    let mut rng = rand::thread_rng();

    let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    set_server_key(server_key);

    let pad_bytes = vec![0b1010_0110u8];
    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(
        OneTimePadPlainSecretMask::new(pad_bytes.clone(), 8),
        &client_key,
    )
    .unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();

    // Malicious client: encrypt 2 bits (value 3) and tag them as a Boolean.
    let mut sym = OneTimePadPlainState::new(OneTimePadPlainSecretMask::new(pad_bytes.clone(), 8));
    let forged = sym.encrypt_bits(&[0b11], 2).unwrap();
    let forged = crate::high_level_api::transciphering::StreamCiphertext::from_raw_parts(
        IntegerStreamCiphertext::from_raw_parts(forged, IntegerStreamCiphertextKind::Boolean),
    );

    let res: crate::Result<FheBool> = fhe_stream.transcipher(&forged);
    assert!(res.is_err());

    // The rejected input must not have consumed keystream: an honest bool at the same
    // position still transciphers.
    let mut sym = OneTimePadPlainState::new(OneTimePadPlainSecretMask::new(pad_bytes, 8));
    let val: bool = rng.gen();
    let honest = sym.try_encrypt(val).unwrap();
    let transciphered: FheBool = fhe_stream.transcipher(&honest).unwrap();
    assert_eq!(val, transciphered.decrypt(&client_key));
}

/// Integers whose bit count does not fill whole blocks are rejected before any keystream is
/// consumed: a partial top block would decode wrongly for signed values.
#[test]
fn test_radix_partial_block_is_rejected() {
    use crate::high_level_api::transciphering::{
        HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use crate::{generate_keys, set_server_key, ConfigBuilder, FheInt14, FheUint14};

    let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    set_server_key(server_key);

    let pad_bytes = vec![0x5a, 0xc3];
    let new_pad = || OneTimePadPlainSecretMask::new(pad_bytes.clone(), 16);
    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(new_pad(), &client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();

    // 13 bits do not fill whole 2-bit blocks with the default parameters
    let mut sym = OneTimePadPlainState::new(new_pad());
    let signed = sym.try_encrypt_with_num_bits(-1i16, 13).unwrap();
    let res: crate::Result<FheInt14> = fhe_stream.transcipher(&signed);
    assert!(res.is_err());

    let mut sym = OneTimePadPlainState::new(new_pad());
    let unsigned = sym.try_encrypt_with_num_bits(100u16, 13).unwrap();
    let res: crate::Result<FheUint14> = fhe_stream.transcipher(&unsigned);
    assert!(res.is_err());

    // The rejected inputs must not have consumed keystream, and a bit count that fills
    // whole blocks keeps its sign.
    let mut sym = OneTimePadPlainState::new(new_pad());
    let signed = sym.try_encrypt_with_num_bits(-1i16, 14).unwrap();
    let transciphered: FheInt14 = fhe_stream.transcipher(&signed).unwrap();
    let recovered: i16 = transciphered.decrypt(&client_key);
    assert_eq!(recovered, -1);
}

/// The pad picks up the tag of the key set it was generated under and keeps it across the
/// wire, and what it transciphers is tagged like any other ciphertext of that key set.
#[test]
fn test_tag_propagation() {
    use crate::high_level_api::transciphering::{
        CompressedOneTimePadFheSecretMask, CompressedSquashedNoiseOneTimePadFheSecretMask,
        HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::safe_serialization::{safe_deserialize, safe_serialize};
    use crate::shortint::parameters::current_params::{
        V1_9_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        V1_9_NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        V1_9_NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        V1_9_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };
    use crate::shortint::parameters::TranscipheringParameters;
    use crate::transciphering::OneTimePadPlainState;
    use crate::{set_server_key, ClientKey, ConfigBuilder, Seed, ServerKey};

    const KEY_SET: u64 = 0x00C0_FFEE;

    let config =
        ConfigBuilder::with_custom_parameters(V1_9_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_noise_squashing(
                V1_9_NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .enable_noise_squashing_compression(
                V1_9_NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            )
            .enable_compression(V1_9_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_transciphering(TranscipheringParameters::SameAsCompute);
    let mut client_key = ClientKey::generate(config);
    client_key.tag_mut().set_u64(KEY_SET);
    let server_key = ServerKey::new(&client_key);
    set_server_key(server_key);

    // Server: the OPRF-generated pad inherits the server key's tag, so a pad travelling on its
    // own still says which key set it belongs to.
    // Do not use static seed in production
    let fhe_mask = OneTimePadFheSecretMask::new_random(Seed(0), 64).unwrap();
    assert_eq!(fhe_mask.tag().as_u64(), KEY_SET);

    // The tag survives the wire.
    let mut serialized = vec![];
    safe_serialize(&fhe_mask, &mut serialized, SIZE_LIMIT).unwrap();
    let fhe_mask: OneTimePadFheSecretMask =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();
    assert_eq!(fhe_mask.tag().as_u64(), KEY_SET);

    // Check that the tag survives noise squashing, compression and decompression
    let squashed = fhe_mask.squash_noise().unwrap();
    assert_eq!(squashed.tag().as_u64(), KEY_SET);

    let compressed = squashed.compress().unwrap();
    assert_eq!(compressed.tag().as_u64(), KEY_SET);

    let mut serialized = vec![];
    safe_serialize(&compressed, &mut serialized, SIZE_LIMIT).unwrap();
    let compressed: CompressedSquashedNoiseOneTimePadFheSecretMask =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();
    assert_eq!(compressed.tag().as_u64(), KEY_SET);

    let decompressed = compressed.decompress().unwrap();
    assert_eq!(decompressed.tag().as_u64(), KEY_SET);

    // Check that the tag survives the compression of the pad for storage
    let stored = fhe_mask.compress().unwrap();
    assert_eq!(stored.tag().as_u64(), KEY_SET);

    let mut serialized = vec![];
    safe_serialize(&stored, &mut serialized, SIZE_LIMIT).unwrap();
    let stored: CompressedOneTimePadFheSecretMask =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();
    assert_eq!(stored.tag().as_u64(), KEY_SET);

    let fhe_mask = stored.decompress().unwrap();
    assert_eq!(fhe_mask.tag().as_u64(), KEY_SET);

    let mut sym = OneTimePadPlainState::new(fhe_mask.decrypt(&client_key));
    let sym_cipher = sym.try_encrypt(42u64).unwrap();

    // The transciphered output is tagged from the server key, like every other HL operation:
    // it is the key set that bootstrapped it that decides which client key decrypts it.
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
    let transciphered: FheUint64 = fhe_stream.transcipher(&sym_cipher).unwrap();
    assert_eq!(transciphered.tag().as_u64(), KEY_SET);

    let recovered: u64 = transciphered.decrypt(&client_key);
    assert_eq!(recovered, 42);
}

/// The pad is generated once server-side by the OPRF, then compressed to be stored. The client
/// gets the decrypted pad and encrypts its input with it. The stored pad is later decompressed
/// to transcipher the input, which is the flow the transciphering protocol uses.
#[test]
fn test_one_time_pad_using_oprf() {
    for params in [
        TranscipheringParameters::SameAsCompute,
        TranscipheringParameters::DedicatedOprf(OprfParameters {
            lwe_dimension: LweDimension(600),
        }),
    ] {
        test_one_time_pad_using_oprf_impl(params)
    }
}

fn test_one_time_pad_using_oprf_impl(params: TranscipheringParameters) {
    use crate::conformance::ParameterSetConformant;
    use crate::high_level_api::transciphering::{
        CompressedOneTimePadFheSecretMask, CompressedOneTimePadFheSecretMaskConformanceParams,
        HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::shortint::parameters::{
        COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use crate::{generate_keys, set_server_key, ConfigBuilder, Seed};
    use rand::Rng;

    let mut rng = rand::thread_rng();

    let config =
        ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_compression(COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_transciphering(params);
    let (client_key, server_key) = generate_keys(config);
    let conformance_params =
        CompressedOneTimePadFheSecretMaskConformanceParams::try_from(&server_key).unwrap();
    set_server_key(server_key);

    // Server: generate a random FHE pad and compress it to store it.
    let fhe_mask = OneTimePadFheSecretMask::new_random(Seed(rng.gen()), 64).unwrap();
    let mut stored = vec![];
    safe_serialize(&fhe_mask.compress().unwrap(), &mut stored, SIZE_LIMIT).unwrap();

    // Client: get the decrypted pad, then encrypt with it.
    let plain_mask: OneTimePadPlainSecretMask = fhe_mask.decrypt(&client_key);
    let mut sym = OneTimePadPlainState::new(plain_mask);

    let input: u64 = rng.gen();
    let sym_cipher = sym.try_encrypt(input).unwrap();

    // Server: load the stored pad, decompress it and transcipher.
    let stored: CompressedOneTimePadFheSecretMask =
        safe_deserialize(stored.as_slice(), SIZE_LIMIT).unwrap();
    assert!(stored.is_conformant(&conformance_params));

    let fhe_mask = stored.decompress().unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
    let transciphered: FheUint64 = fhe_stream.transcipher(&sym_cipher).unwrap();

    let recovered: u64 = transciphered.decrypt(&client_key);
    assert_eq!(recovered, input);

    test_case_one_time_pad_using_oprf(&client_key);
}

#[test]
fn test_one_time_pad_rejected_inputs() {
    let client_key = set_cpu_server_key();

    test_case_one_time_pad_rejected_inputs(&client_key);
}

#[test]
fn test_one_time_pad_transcipher_from_shared_pad() {
    let client_key = set_cpu_server_key();

    test_case_one_time_pad_transcipher_from_shared_pad(&client_key);
}

#[test]
fn test_mixed_stream_ciphertext_list() {
    let client_key = set_cpu_server_key();

    test_case_mixed_stream_ciphertext_list(&client_key);
}

#[test]
fn test_several_stream_ciphertext_lists() {
    let client_key = set_cpu_server_key();

    test_case_several_stream_ciphertext_lists(&client_key);
}

#[test]
fn test_stream_ciphertext_list_past_the_pad() {
    let client_key = set_cpu_server_key();

    test_case_stream_ciphertext_list_past_the_pad(&client_key);
}

#[test]
fn test_tampered_stream_ciphertext_list() {
    let client_key = set_cpu_server_key();

    test_case_tampered_stream_ciphertext_list(&client_key);
}
