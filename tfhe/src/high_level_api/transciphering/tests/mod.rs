use tfhe_safe_serialize::{safe_deserialize, safe_serialize};

use crate::FheUint64;

mod cpu;
#[cfg(feature = "gpu")]
mod gpu;

const SIZE_LIMIT: u64 = 1024 * 1024 * 1024;

/// Production compute parameters. The CPU and GPU runs of a shared case use them both, since
/// the default parameters depend on the `gpu` feature.
fn classical_config() -> crate::ConfigBuilder {
    crate::ConfigBuilder::with_custom_parameters(
        crate::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    )
}

/// [classical_config] with the keys to squash the noise of a pad and compress the result
fn squashed_noise_config() -> crate::ConfigBuilder {
    use crate::shortint::parameters::{
        NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };

    classical_config()
        .enable_noise_squashing(NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
        .enable_noise_squashing_compression(
            NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
}

/// Squash the noise of a pad and compress it on the device of the current server key, so that
/// it can be decrypted by the KMS. The KMS runs on CPU, so it checks the compressed pad against
/// cpu_server_key whichever device compressed it.
fn test_case_one_time_pad_squashed_noise(
    client_key: &crate::ClientKey,
    cpu_server_key: &crate::ServerKey,
) {
    use super::{
        CompressedSquashedNoiseOneTimePadFheSecretMask,
        CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams, OneTimePadFheSecretMask,
    };
    use crate::conformance::ParameterSetConformant;
    use crate::prelude::*;
    use crate::transciphering::{KeyStreamLayout, OneTimePadPlainSecretMask};
    use crate::CompressedSquashedNoiseCiphertextListConformanceParams;
    use rand::RngExt;

    let conformance_params =
        CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams::try_from(cpu_server_key)
            .unwrap();
    // The pad is generated with the full space layout, so another layout is refused
    let single_bit_params = CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams::new(
        CompressedSquashedNoiseCiphertextListConformanceParams::try_from(cpu_server_key).unwrap(),
        KeyStreamLayout::single_bit(),
    );

    let mut rng = rand::rng();
    let n_bits = 64;
    let pad_bytes: Vec<u8> = (0..n_bits / 8).map(|_| rng.random()).collect();
    let plain_mask = OneTimePadPlainSecretMask::new(pad_bytes, n_bits);

    let squashed = OneTimePadFheSecretMask::try_encrypt(plain_mask.clone(), client_key)
        .unwrap()
        .squash_noise()
        .unwrap();
    assert!(squashed.decrypt(client_key) == plain_mask);

    let compressed = squashed.compress().unwrap();

    // The compressed pad crosses the wire to the KMS
    let mut serialized = vec![];
    safe_serialize(&compressed, &mut serialized, SIZE_LIMIT).unwrap();
    let compressed: CompressedSquashedNoiseOneTimePadFheSecretMask =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();
    assert!(compressed.is_conformant(&conformance_params));
    assert!(!compressed.is_conformant(&single_bit_params));
    assert!(compressed.decrypt(client_key) == plain_mask);

    // Decompression requires no key, and the result is decrypted with the compression key
    let decompressed = compressed.decompress().unwrap();
    assert!(decompressed.decrypt(client_key) == plain_mask);

    // A decompressed mask is under the compression key, so it cannot be compressed again
    assert!(decompressed.compress().is_err());

    // The pad ciphertexts are squashed by pairs, so the pad must hold a multiple of 4 bits
    let odd_mask = OneTimePadFheSecretMask::try_encrypt(
        OneTimePadPlainSecretMask::new(vec![0; 9], 66),
        client_key,
    )
    .unwrap();
    assert!(odd_mask.squash_noise().is_err());
}

/// A list of typed values, transciphered on the device of the current server key
fn test_case_stream_ciphertext_list(client_key: &crate::ClientKey) {
    use super::{
        HlTranscipherer, OneTimePadFheSecretMask, StreamCiphertextList, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::transciphering::{
        OneTimePadPlainSecretMask, OneTimePadPlainState, StreamCipherKind,
    };
    use crate::{FheBool, FheInt8, FheUint4};
    use rand::RngExt;

    let mut rng = rand::rng();
    let input_a: u64 = rng.random();
    let input_b: bool = rng.random();
    let input_c: i8 = rng.random();
    let input_d: u8 = rng.random_range(0..16);

    let mut builder = StreamCiphertextList::builder();
    builder
        .push(input_a)
        .push(input_b)
        .push(input_c)
        .push_with_num_bits(input_d, 4);
    // Each value starts on a byte boundary
    let n_bits = builder.n_bits();
    assert_eq!(n_bits, 64 + 8 + 8 + 8);

    let pad_bytes: Vec<u8> = (0..n_bits / 8).map(|_| rng.random()).collect();
    let pad = OneTimePadPlainSecretMask::new(pad_bytes, n_bits);

    // Client: encrypt the values with the pad
    let list = builder
        .build(&mut OneTimePadPlainState::new(pad.clone()))
        .unwrap();

    let mut serialized = vec![];
    safe_serialize(&list, &mut serialized, SIZE_LIMIT).unwrap();
    let list: StreamCiphertextList = safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();

    assert_eq!(list.n_bits(), n_bits);
    assert_eq!(list.encryption_counter(), 0);
    assert_eq!(list.cipher_kind(), StreamCipherKind::OneTimePad);

    // Server: transcipher the whole list with the FHE pad
    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(pad, client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
    let expander = fhe_stream.transcipher_list(&list).unwrap();
    assert_eq!(expander.len(), 4);

    let a: FheUint64 = expander.get(0).unwrap().unwrap();
    let b: FheBool = expander.get(1).unwrap().unwrap();
    let c: FheInt8 = expander.get(2).unwrap().unwrap();
    let d: FheUint4 = expander.get(3).unwrap().unwrap();

    let a: u64 = a.decrypt(client_key);
    let b: bool = b.decrypt(client_key);
    let c: i8 = c.decrypt(client_key);
    let d: u8 = d.decrypt(client_key);
    assert_eq!((a, b, c, d), (input_a, input_b, input_c, input_d));
}

fn test_case_empty_stream_ciphertext_list(client_key: &crate::ClientKey) {
    use super::{
        HlTranscipherer, OneTimePadFheSecretMask, StreamCiphertextList, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use crate::FheBool;

    let pad = OneTimePadPlainSecretMask::new(vec![0x5a], 8);

    let list = StreamCiphertextList::builder()
        .build(&mut OneTimePadPlainState::new(pad.clone()))
        .unwrap();

    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(pad, client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
    let expander = fhe_stream.transcipher_list(&list).unwrap();

    assert!(expander.is_empty());
    assert!(expander.get::<FheBool>(0).unwrap().is_none());
}

/// A pad generated by the OPRF of the current server key, through each of its conversions:
/// decryption, serialization, encryption, then transciphering.
fn test_case_one_time_pad_using_oprf(client_key: &crate::ClientKey) {
    use super::{HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession};
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use crate::Seed;
    use rand::RngExt;

    let mut rng = rand::rng();

    // Server: generate a random FHE pad
    let seed = rng.random();
    let fhe_mask = OneTimePadFheSecretMask::new_random(Seed(seed), 64).unwrap();
    assert_eq!(fhe_mask.tag(), client_key.tag());

    let plain_mask: OneTimePadPlainSecretMask = fhe_mask.decrypt(client_key);

    // Serialization brings the pad back to the CPU
    let mut serialized = vec![];
    safe_serialize(&fhe_mask, &mut serialized, SIZE_LIMIT).unwrap();
    let deserialized: OneTimePadFheSecretMask =
        safe_deserialize(serialized.as_slice(), SIZE_LIMIT).unwrap();
    assert!(deserialized.decrypt(client_key) == plain_mask);
    assert_eq!(deserialized.tag(), client_key.tag());

    // An encrypted pad goes to the device of the server key
    let encrypted = OneTimePadFheSecretMask::try_encrypt(plain_mask.clone(), client_key).unwrap();
    assert!(encrypted.decrypt(client_key) == plain_mask);

    // An empty pad has no ciphertext to copy to this device
    let empty_mask = OneTimePadPlainSecretMask::new(vec![], 0);
    let encrypted = OneTimePadFheSecretMask::try_encrypt(empty_mask.clone(), client_key).unwrap();
    assert!(encrypted.decrypt(client_key) == empty_mask);

    // Client: encrypt with the pad
    let mut sym = OneTimePadPlainState::new(plain_mask);
    let input: u64 = rng.random();
    let sym_cipher = sym.try_encrypt(input).unwrap();

    // Server: transcipher with the pad re-generated from the same seed, then with the
    // deserialized pad, which the session moves to the device of the server key
    let regenerated = OneTimePadFheSecretMask::new_random(Seed(seed), 64).unwrap();
    for fhe_mask in [regenerated, deserialized] {
        let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
        let transciphered: FheUint64 = fhe_stream.transcipher(&sym_cipher).unwrap();
        assert_eq!(transciphered.tag(), client_key.tag());

        let recovered: u64 = transciphered.decrypt(client_key);
        assert_eq!(recovered, input);
    }
}

/// Each input is rejected before drawing any pad bit, so the honest input at the end still
/// gets the start of the pad.
fn test_case_one_time_pad_rejected_inputs(client_key: &crate::ClientKey) {
    use super::{
        HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, StreamCiphertext,
        TranscipherSession,
    };
    use crate::integer::transciphering::{IntegerStreamCiphertext, IntegerStreamCiphertextKind};
    use crate::prelude::*;
    use crate::transciphering::{
        KreyviumPlainKey, KreyviumPlainState, OneTimePadPlainSecretMask, OneTimePadPlainState,
        StreamCipher,
    };
    use crate::{FheBool, FheInt14, FheUint16, FheUint32, FheUint8};
    use rand::RngExt;

    let mut rng = rand::rng();
    let pad_bytes: Vec<u8> = (0..2).map(|_| rng.random()).collect();
    let new_pad = || OneTimePadPlainSecretMask::new(pad_bytes.clone(), 16);

    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(new_pad(), client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();

    // 2 bits tagged as a Boolean
    let forged = OneTimePadPlainState::new(new_pad())
        .encrypt_bits(&[0b11], 2)
        .unwrap();
    let forged = StreamCiphertext::from_raw_parts(IntegerStreamCiphertext::from_raw_parts(
        forged,
        IntegerStreamCiphertextKind::Boolean,
    ));
    assert!(fhe_stream.transcipher::<FheBool>(&forged).is_err());

    // 13 bits do not fill whole 2 bit blocks
    let partial = OneTimePadPlainState::new(new_pad())
        .try_encrypt_with_num_bits(-1i16, 13)
        .unwrap();
    assert!(fhe_stream.transcipher::<FheInt14>(&partial).is_err());

    // Encrypted by another cipher
    let kreyvium = KreyviumPlainState::new(KreyviumPlainKey::from([7u8; 16]), [3u8; 16])
        .try_encrypt(42u16)
        .unwrap();
    assert!(fhe_stream.transcipher::<FheUint16>(&kreyvium).is_err());

    // Encrypted after the counter of the session
    let mut sym = OneTimePadPlainState::new(new_pad());
    sym.try_encrypt(0u8).unwrap();
    let ahead = sym.try_encrypt(1u8).unwrap();
    assert!(fhe_stream.transcipher::<FheUint8>(&ahead).is_err());

    // Longer than the pad of the session
    let mut longer_pad_bytes = pad_bytes.clone();
    longer_pad_bytes.extend([rng.random::<u8>(), rng.random()]);
    let long = OneTimePadPlainState::new(OneTimePadPlainSecretMask::new(longer_pad_bytes, 32))
        .try_encrypt(rng.random::<u32>())
        .unwrap();
    assert!(fhe_stream.transcipher::<FheUint32>(&long).is_err());

    let input: u16 = rng.random();
    let honest = OneTimePadPlainState::new(new_pad())
        .try_encrypt(input)
        .unwrap();
    let transciphered: FheUint16 = fhe_stream.transcipher(&honest).unwrap();
    let recovered: u16 = transciphered.decrypt(client_key);
    assert_eq!(recovered, input);
}

/// Inputs masked by another implementation of the one-time pad are transciphered from a shared
/// pad, each with the pad bits at its own counter, in any order.
fn test_case_one_time_pad_transcipher_from_shared_pad(client_key: &crate::ClientKey) {
    use super::{OneTimePadFheSecretMask, StreamCiphertext};
    use crate::integer::transciphering::IntegerStreamCiphertextKind;
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, StreamCipherKind};
    use crate::{FheBool, FheUint16, FheUint8};
    use rand::RngExt;

    let mut rng = rand::rng();
    let pad_bytes: [u8; 4] = rng.random();
    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(
        OneTimePadPlainSecretMask::new(pad_bytes.to_vec(), 32),
        client_key,
    )
    .unwrap();

    // A u16 at bit 0, a bool at bit 16 and a u8 at bit 24, each XORed with its pad bytes. The
    // bool takes a whole byte, its bits past the first one are left masked.
    let a: u16 = rng.random();
    let b: bool = rng.random();
    let c: u8 = rng.random();
    let masked = [
        a.to_le_bytes()[0] ^ pad_bytes[0],
        a.to_le_bytes()[1] ^ pad_bytes[1],
        u8::from(b) ^ pad_bytes[2],
        c ^ pad_bytes[3],
    ];
    let input_a = StreamCiphertext::try_new(
        IntegerStreamCiphertextKind::Unsigned,
        StreamCipherKind::OneTimePad,
        0,
        16,
        masked[0..2].to_vec(),
    )
    .unwrap();
    let input_b = StreamCiphertext::try_new(
        IntegerStreamCiphertextKind::Boolean,
        StreamCipherKind::OneTimePad,
        16,
        1,
        masked[2..3].to_vec(),
    )
    .unwrap();
    let input_c = StreamCiphertext::try_new(
        IntegerStreamCiphertextKind::Unsigned,
        StreamCipherKind::OneTimePad,
        24,
        8,
        masked[3..4].to_vec(),
    )
    .unwrap();

    // A deserialized pad stays on the CPU, whatever the device of the server key
    let cpu_held_mask: OneTimePadFheSecretMask =
        bincode::deserialize(&bincode::serialize(&fhe_mask).unwrap()).unwrap();

    for fhe_mask in [&fhe_mask, &cpu_held_mask] {
        // Out of order, and the same input twice
        let fhe_c: FheUint8 = fhe_mask.transcipher(&input_c).unwrap();
        let fhe_a: FheUint16 = fhe_mask.transcipher(&input_a).unwrap();
        let fhe_b: FheBool = fhe_mask.transcipher(&input_b).unwrap();
        let fhe_a_again: FheUint16 = fhe_mask.transcipher(&input_a).unwrap();

        let fhe_c: u8 = fhe_c.decrypt(client_key);
        let fhe_a: u16 = fhe_a.decrypt(client_key);
        let fhe_b: bool = fhe_b.decrypt(client_key);
        let fhe_a_again: u16 = fhe_a_again.decrypt(client_key);
        assert_eq!((fhe_a, fhe_b, fhe_c, fhe_a_again), (a, b, c, a));

        // An input past the end of the pad, or starting inside a pad ciphertext, is refused
        let past_end = StreamCiphertext::try_new(
            IntegerStreamCiphertextKind::Unsigned,
            StreamCipherKind::OneTimePad,
            32,
            8,
            masked[3..4].to_vec(),
        )
        .unwrap();
        assert!(fhe_mask.transcipher::<FheUint8>(&past_end).is_err());
        let unaligned = StreamCiphertext::try_new(
            IntegerStreamCiphertextKind::Unsigned,
            StreamCipherKind::OneTimePad,
            1,
            8,
            masked[3..4].to_vec(),
        )
        .unwrap();
        assert!(fhe_mask.transcipher::<FheUint8>(&unaligned).is_err());
    }

    // The bytes must match the bit count
    assert!(StreamCiphertext::try_new(
        IntegerStreamCiphertextKind::Unsigned,
        StreamCipherKind::OneTimePad,
        0,
        16,
        masked[0..1].to_vec(),
    )
    .is_err());
}

/// Clear values of [mixed_stream_ciphertext_list] that are drawn at random
struct MixedClearValues {
    address: crate::integer::U256,
    large: u128,
    wide: crate::integer::U256,
}

/// A list with values of each kind and of several widths: booleans in a row and at the end, a
/// single block integer, negative signed values and integers of more than 128 bits. Returns
/// the list, the pad it is encrypted with and the values drawn at random.
fn mixed_stream_ciphertext_list() -> (
    super::StreamCiphertextList,
    crate::transciphering::OneTimePadPlainSecretMask,
    MixedClearValues,
) {
    use super::StreamCiphertextList;
    use crate::integer::U256;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use rand::RngExt;

    let mut rng = rand::rng();
    let values = MixedClearValues {
        // Below 2^160 - 1, so that adding 1 stays in 160 bits
        address: U256::from((rng.random(), u128::from(rng.random_range(0..u32::MAX)))),
        large: rng.random(),
        wide: U256::from((rng.random(), rng.random())),
    };

    let mut builder = StreamCiphertextList::builder();
    builder
        .push(true)
        .push(u8::MAX)
        .push(-1i16)
        .push(false)
        .push(true)
        .push_with_num_bits(values.address, 160)
        .push(i64::MIN)
        .push_with_num_bits(3u8, 2)
        .push(values.large)
        .push(values.wide)
        .push(0u32)
        .push(false);

    let n_bits = builder.n_bits();
    let pad_bytes: Vec<u8> = (0..n_bits.div_ceil(8)).map(|_| rng.random()).collect();
    let pad = OneTimePadPlainSecretMask::new(pad_bytes, n_bits);
    let list = builder
        .build(&mut OneTimePadPlainState::new(pad.clone()))
        .unwrap();

    (list, pad, values)
}

/// Each value of [mixed_stream_ciphertext_list] is decrypted, then used in an operation, which
/// relies on the info of its blocks and not only on their bits. Asking for another type than
/// the stored one is an error.
fn test_case_mixed_stream_ciphertext_list(client_key: &crate::ClientKey) {
    use super::{HlTranscipherer, OneTimePadFheSecretMask, TranscipherSession};
    use crate::integer::U256;
    use crate::prelude::*;
    use crate::{
        FheBool, FheInt16, FheInt64, FheInt8, FheTypes, FheUint128, FheUint160, FheUint2,
        FheUint256, FheUint32, FheUint8,
    };

    let (list, pad, values) = mixed_stream_ciphertext_list();

    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(pad, client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();
    let expander = fhe_stream.transcipher_list(&list).unwrap();

    let kinds: Vec<_> = (0..expander.len())
        .map(|index| expander.get_kind_of(index).unwrap())
        .collect();
    assert_eq!(
        kinds,
        [
            FheTypes::Bool,
            FheTypes::Uint8,
            FheTypes::Int16,
            FheTypes::Bool,
            FheTypes::Bool,
            FheTypes::Uint160,
            FheTypes::Int64,
            FheTypes::Uint2,
            FheTypes::Uint128,
            FheTypes::Uint256,
            FheTypes::Uint32,
            FheTypes::Bool,
        ]
    );

    let first_bool: FheBool = expander.get(0).unwrap().unwrap();
    let byte: FheUint8 = expander.get(1).unwrap().unwrap();
    let minus_one: FheInt16 = expander.get(2).unwrap().unwrap();
    let false_bool: FheBool = expander.get(3).unwrap().unwrap();
    let true_bool: FheBool = expander.get(4).unwrap().unwrap();
    let address: FheUint160 = expander.get(5).unwrap().unwrap();
    let min: FheInt64 = expander.get(6).unwrap().unwrap();
    let two_bits: FheUint2 = expander.get(7).unwrap().unwrap();
    let large: FheUint128 = expander.get(8).unwrap().unwrap();
    let wide: FheUint256 = expander.get(9).unwrap().unwrap();
    let zero: FheUint32 = expander.get(10).unwrap().unwrap();
    let last_bool: FheBool = expander.get(11).unwrap().unwrap();

    assert!(first_bool.decrypt(client_key));
    assert!(!false_bool.decrypt(client_key));
    assert!(true_bool.decrypt(client_key));
    assert!(!last_bool.decrypt(client_key));
    assert!((&first_bool & &true_bool).decrypt(client_key));
    assert!(!(&false_bool | &last_bool).decrypt(client_key));
    assert!((!&last_bool).decrypt(client_key));

    let decrypted: u8 = byte.decrypt(client_key);
    assert_eq!(decrypted, u8::MAX);
    let decrypted: u8 = (&byte + 1u8).decrypt(client_key);
    assert_eq!(decrypted, 0);

    let decrypted: i16 = minus_one.decrypt(client_key);
    assert_eq!(decrypted, -1);
    let decrypted: i16 = (&minus_one * 3i16).decrypt(client_key);
    assert_eq!(decrypted, -3);

    let decrypted: U256 = address.decrypt(client_key);
    assert_eq!(decrypted, values.address);
    let decrypted: U256 = (&address + U256::ONE).decrypt(client_key);
    assert_eq!(decrypted, values.address + U256::ONE);

    let decrypted: i64 = min.decrypt(client_key);
    assert_eq!(decrypted, i64::MIN);
    let decrypted: i64 = (&min - 1i64).decrypt(client_key);
    assert_eq!(decrypted, i64::MAX);

    let decrypted: u8 = two_bits.decrypt(client_key);
    assert_eq!(decrypted, 3);
    let decrypted: u8 = (&two_bits + 1u8).decrypt(client_key);
    assert_eq!(decrypted, 0);

    let decrypted: u128 = large.decrypt(client_key);
    assert_eq!(decrypted, values.large);
    let decrypted: u128 = (&large + 1u128).decrypt(client_key);
    assert_eq!(decrypted, values.large.wrapping_add(1));

    let decrypted: U256 = wide.decrypt(client_key);
    assert_eq!(decrypted, values.wide);
    assert!(wide.eq(values.wide).decrypt(client_key));

    let decrypted: u32 = zero.decrypt(client_key);
    assert_eq!(decrypted, 0);
    let decrypted: u32 = (&zero - 1u32).decrypt(client_key);
    assert_eq!(decrypted, u32::MAX);

    // Another kind, signedness or width than the stored value, then past the end of the list
    assert!(expander.get::<FheUint8>(0).is_err());
    assert!(expander.get::<FheInt8>(1).is_err());
    assert!(expander.get::<FheBool>(2).is_err());
    assert!(expander.get::<FheUint128>(5).is_err());
    assert!(expander.get::<FheBool>(expander.len()).unwrap().is_none());
}

/// One session transciphers what the client encrypted in a row with the same pad: a list, a
/// single value, an empty list, then another list. A list replayed after its turn is refused
/// and leaves the session where it was.
fn test_case_several_stream_ciphertext_lists(client_key: &crate::ClientKey) {
    use super::{
        HlStreamCipher, HlTranscipherer, OneTimePadFheSecretMask, StreamCiphertextList,
        TranscipherSession,
    };
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
    use crate::{FheBool, FheInt8, FheUint16, FheUint32, FheUint4};
    use rand::RngExt;

    let mut rng = rand::rng();
    let pad_bytes: Vec<u8> = (0..16).map(|_| rng.random()).collect();
    let pad = OneTimePadPlainSecretMask::new(pad_bytes, 128);
    let input_u16: u16 = rng.random();
    let input_i8: i8 = rng.random();
    let input_u32: u32 = rng.random();
    let input_u4: u8 = rng.random_range(0..16);

    // Client
    let mut sym = OneTimePadPlainState::new(pad.clone());
    let first = StreamCiphertextList::builder()
        .push(true)
        .push(input_u16)
        .build(&mut sym)
        .unwrap();
    let single = sym.try_encrypt(input_i8).unwrap();
    let empty = StreamCiphertextList::builder().build(&mut sym).unwrap();
    let second = StreamCiphertextList::builder()
        .push(input_u32)
        .push(false)
        .push_with_num_bits(input_u4, 4)
        .build(&mut sym)
        .unwrap();

    // Server
    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(pad, client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();

    let expander = fhe_stream.transcipher_list(&first).unwrap();
    let a: FheBool = expander.get(0).unwrap().unwrap();
    let b: FheUint16 = expander.get(1).unwrap().unwrap();
    assert!(a.decrypt(client_key));
    let b: u16 = b.decrypt(client_key);
    assert_eq!(b, input_u16);

    let c: FheInt8 = fhe_stream.transcipher(&single).unwrap();
    let c: i8 = c.decrypt(client_key);
    assert_eq!(c, input_i8);

    assert!(fhe_stream.transcipher_list(&empty).unwrap().is_empty());

    assert!(fhe_stream.transcipher_list(&first).is_err());

    let expander = fhe_stream.transcipher_list(&second).unwrap();
    let d: FheUint32 = expander.get(0).unwrap().unwrap();
    let e: FheBool = expander.get(1).unwrap().unwrap();
    let f: FheUint4 = expander.get(2).unwrap().unwrap();
    let d: u32 = d.decrypt(client_key);
    let e: bool = e.decrypt(client_key);
    let f: u8 = f.decrypt(client_key);
    assert_eq!((d, e, f), (input_u32, false, input_u4));
}

/// A list that needs more bits than the session has left is refused without drawing any, so
/// the next list still gets the bits that follow the previous one
fn test_case_stream_ciphertext_list_past_the_pad(client_key: &crate::ClientKey) {
    use super::{
        HlTranscipherer, OneTimePadFheSecretMask, StreamCiphertextList, TranscipherSession,
    };
    use crate::prelude::*;
    use crate::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState, StreamCipher};
    use crate::{FheUint16, FheUint8};
    use rand::RngExt;

    let mut rng = rand::rng();
    let input_a: u8 = rng.random();
    let input_b: u8 = rng.random();
    let input_c: u16 = rng.random();

    // The client has 64 bits of pad, the server the first 32
    let pad_bytes: Vec<u8> = (0..8).map(|_| rng.random()).collect();
    let client_pad = OneTimePadPlainSecretMask::new(pad_bytes.clone(), 64);
    let server_pad = OneTimePadPlainSecretMask::new(pad_bytes[..4].to_vec(), 32);

    // Bits 0 to 16, then 16 to 48
    let mut sym = OneTimePadPlainState::new(client_pad.clone());
    let first = StreamCiphertextList::builder()
        .push(input_a)
        .push(input_b)
        .build(&mut sym)
        .unwrap();
    let too_long = StreamCiphertextList::builder()
        .push(rng.random::<u16>())
        .push(rng.random::<u16>())
        .build(&mut sym)
        .unwrap();

    // Bits 16 to 32, then 32 to 40
    let mut sym = OneTimePadPlainState::new(client_pad);
    sym.seek(16);
    let last = StreamCiphertextList::builder()
        .push(input_c)
        .build(&mut sym)
        .unwrap();
    let past_the_end = StreamCiphertextList::builder()
        .push(true)
        .build(&mut sym)
        .unwrap();

    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(server_pad, client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();

    let expander = fhe_stream.transcipher_list(&first).unwrap();
    let a: FheUint8 = expander.get(0).unwrap().unwrap();
    let b: FheUint8 = expander.get(1).unwrap().unwrap();
    let a: u8 = a.decrypt(client_key);
    let b: u8 = b.decrypt(client_key);
    assert_eq!((a, b), (input_a, input_b));

    assert!(fhe_stream.transcipher_list(&too_long).is_err());

    let expander = fhe_stream.transcipher_list(&last).unwrap();
    let c: FheUint16 = expander.get(0).unwrap().unwrap();
    let c: u16 = c.decrypt(client_key);
    assert_eq!(c, input_c);

    assert!(fhe_stream.transcipher_list(&past_the_end).is_err());
}

/// Lists whose description does not match their bits, or that another cipher encrypted, are
/// refused before drawing any pad bit, so the honest list at the end still gets the start of
/// the pad
fn test_case_tampered_stream_ciphertext_list(client_key: &crate::ClientKey) {
    use super::{
        HlTranscipherer, OneTimePadFheSecretMask, StreamCiphertextList, TranscipherSession,
    };
    use crate::integer::transciphering::IntegerStreamCiphertextPart;
    use crate::prelude::*;
    use crate::transciphering::{
        KreyviumPlainKey, KreyviumPlainState, OneTimePadPlainSecretMask, OneTimePadPlainState,
        StreamCipherKind, StreamCiphertext,
    };
    use crate::FheUint16;
    use rand::RngExt;

    #[derive(serde::Serialize)]
    struct StreamFields {
        kind: StreamCipherKind,
        encryption_counter: u64,
        n_bits: usize,
        bytes: Vec<u8>,
    }

    #[derive(serde::Serialize)]
    struct ListFields {
        inner: StreamCiphertext,
        info: Vec<IntegerStreamCiphertextPart>,
    }

    // A one time pad list at counter 0. The constructors refuse it, so it is built from its
    // serialized fields.
    let tampered = |n_bits: usize, n_bytes: usize, info: Vec<IntegerStreamCiphertextPart>| {
        let inner = StreamFields {
            kind: StreamCipherKind::OneTimePad,
            encryption_counter: 0,
            n_bits,
            bytes: vec![0; n_bytes],
        };
        let inner: StreamCiphertext =
            bincode::deserialize(&bincode::serialize(&inner).unwrap()).unwrap();
        let list = ListFields { inner, info };
        let list: StreamCiphertextList =
            bincode::deserialize(&bincode::serialize(&list).unwrap()).unwrap();
        list
    };
    let unsigned = |n_bits: u32| IntegerStreamCiphertextPart::Unsigned(n_bits.try_into().unwrap());

    let mut rng = rand::rng();
    let pad_bytes: Vec<u8> = (0..4).map(|_| rng.random()).collect();
    let new_pad = || OneTimePadPlainSecretMask::new(pad_bytes.clone(), 32);

    let fhe_mask = OneTimePadFheSecretMask::try_encrypt(new_pad(), client_key).unwrap();
    let mut fhe_stream = TranscipherSession::one_time_pad(fhe_mask).unwrap();

    for (description, list) in [
        (
            "more bits described than stored",
            tampered(16, 2, vec![unsigned(16), unsigned(8)]),
        ),
        (
            "fewer bits described than stored",
            tampered(16, 2, vec![unsigned(8)]),
        ),
        ("no value for the bits", tampered(16, 2, vec![])),
        ("bytes missing", tampered(16, 1, vec![unsigned(16)])),
        ("bytes in excess", tampered(16, 3, vec![unsigned(16)])),
    ] {
        assert!(fhe_stream.transcipher_list(&list).is_err(), "{description}");
    }

    let mut kreyvium = KreyviumPlainState::new(KreyviumPlainKey::from([7u8; 16]), [3u8; 16]);
    let kreyvium_list = StreamCiphertextList::builder()
        .push(42u16)
        .build(&mut kreyvium)
        .unwrap();
    assert!(fhe_stream.transcipher_list(&kreyvium_list).is_err());

    let input: u16 = rng.random();
    let honest = StreamCiphertextList::builder()
        .push(input)
        .build(&mut OneTimePadPlainState::new(new_pad()))
        .unwrap();
    let expander = fhe_stream.transcipher_list(&honest).unwrap();
    let recovered: FheUint16 = expander.get(0).unwrap().unwrap();
    let recovered: u16 = recovered.decrypt(client_key);
    assert_eq!(recovered, input);
}
