use crate::integer::key_switching_key::KeySwitchingKey;
use crate::integer::keycache::KEY_CACHE;
use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
use crate::integer::{
    ClientKey, CompactPrivateKey, CompactPublicKey, IntegerCiphertext, RadixCiphertext,
    RadixClientKey, ServerKey,
};
use crate::shortint::parameters::test_params::{
    TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use crate::shortint::parameters::{
    ClassicPBSParameters, CompactPublicKeyEncryptionParameters, ShortintKeySwitchingParameters,
};

#[test]
fn gen_multi_keys_test_rdxinteger_to_rdxinteger() {
    let num_block = 4;

    let client_key_1 = RadixClientKey::new(
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128,
        num_block,
    );

    // We generate a set of client/server keys, using the default parameters:
    let (client_key_2, server_key_2) =
        KEY_CACHE.get_from_params(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128);
    let client_key_2 = RadixClientKey::from((client_key_2, num_block));

    assert_eq!(
        client_key_1.parameters().encryption_key_choice(),
        client_key_2.parameters().encryption_key_choice(),
        "This test requires the same encryption key choice"
    );

    // Get casting key
    let ksk_params = ShortintKeySwitchingParameters::new(
        client_key_2.parameters().ks_base_log(),
        client_key_2.parameters().ks_level(),
        client_key_2.parameters().encryption_key_choice(),
    );
    let ksk = KeySwitchingKey::new(
        (&client_key_1, None),
        (&client_key_2, &server_key_2),
        ksk_params,
    );

    // Encrypt a value and cast
    let ct1 = client_key_1.encrypt(228u8);
    let ct2 = ksk.cast(&ct1);

    // High level decryption and test
    let clear: u64 = client_key_2.decrypt(&ct2);
    assert_eq!(clear, 228);
}

#[test]
#[should_panic(
    expected = "Attempt to build a KeySwitchingKey between integer key pairs with different message modulus and carry"
)]
fn gen_multi_keys_test_rdxinteger_to_rdxinteger_fail() {
    let (client_key_1, server_key_1) =
        KEY_CACHE.get_from_params(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128);

    let (client_key_2, server_key_2) =
        KEY_CACHE.get_from_params(TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128);

    assert_eq!(
        client_key_1.parameters().encryption_key_choice(),
        client_key_2.parameters().encryption_key_choice(),
        "This test requires the same encryption key choice"
    );

    // Get casting key
    let ksk_params = ShortintKeySwitchingParameters::new(
        client_key_2.parameters().ks_base_log(),
        client_key_2.parameters().ks_level(),
        client_key_2.parameters().encryption_key_choice(),
    );
    let _ = KeySwitchingKey::new(
        (&client_key_1, Some(&server_key_1)),
        (&client_key_2, &server_key_2),
        ksk_params,
    );
}

#[test]
fn gen_multi_keys_test_integer_to_integer() {
    // We generate a set of client keys, using the default parameters:
    let client_key_1 = ClientKey::new(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128);

    // We generate a set of client/server keys, using the default parameters:
    let (client_key_2, server_key_2) =
        KEY_CACHE.get_from_params(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128);

    assert_eq!(
        client_key_1.parameters().encryption_key_choice(),
        client_key_2.parameters().encryption_key_choice(),
        "This test requires the same encryption key choice"
    );

    // Get casting key
    let ksk_params = ShortintKeySwitchingParameters::new(
        client_key_2.parameters().ks_base_log(),
        client_key_2.parameters().ks_level(),
        client_key_2.parameters().encryption_key_choice(),
    );
    let ksk = KeySwitchingKey::new(
        (&client_key_1, None),
        (&client_key_2, &server_key_2),
        ksk_params,
    );

    // Encrypt a value and cast
    let ct1 = client_key_1.encrypt_radix(228u8, 4);
    let ct2 = ksk.cast(&ct1);

    // High level decryption and test
    let clear: u8 = client_key_2.decrypt_radix(&ct2);
    assert_eq!(clear, 228);
}

fn test_case_cpk_encrypt_cast_compute(
    param_pke_only: CompactPublicKeyEncryptionParameters,
    param_fhe: ClassicPBSParameters,
    param_ksk: ShortintKeySwitchingParameters,
) {
    let num_block = 4usize;

    assert_eq!(param_pke_only.message_modulus, param_fhe.message_modulus);
    assert_eq!(param_pke_only.carry_modulus, param_fhe.carry_modulus);

    let modulus = param_fhe.message_modulus.0.pow(num_block as u32);

    let compact_private_key = CompactPrivateKey::new(param_pke_only);
    let pk = CompactPublicKey::new(&compact_private_key);

    let cks_fhe = ClientKey::new(param_fhe);
    let sks_fhe = ServerKey::new_radix_server_key(&cks_fhe);

    // We do not need the sks_pke for the input here
    let ksk = KeySwitchingKey::new(
        (&compact_private_key, None),
        (&cks_fhe, &sks_fhe),
        param_ksk,
    );

    use rand::Rng;
    let mut rng = rand::thread_rng();

    let input_msg: u64 = rng.gen_range(0..modulus);

    // Encrypt a value and cast
    let ct1 = pk.encrypt_radix_compact(input_msg, num_block);
    let expander = ct1
        .expand(IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()))
        .unwrap();
    let mut ct1_extracted_and_cast = expander.get::<RadixCiphertext>(0).unwrap().unwrap();

    assert!(ct1_extracted_and_cast
        .blocks()
        .iter()
        .all(|x| x.degree.get() == sks_fhe.message_modulus().0 - 1));

    let sanity_pbs: u64 = cks_fhe.decrypt_radix(&ct1_extracted_and_cast);
    assert_eq!(sanity_pbs, input_msg);

    let multiplier = rng.gen_range(0..modulus);

    // Classical AP: DP, KS, PBS
    sks_fhe.scalar_mul_assign_parallelized(&mut ct1_extracted_and_cast, multiplier);

    {
        let acc = sks_fhe.key.generate_lookup_table(|x| x);
        let mut input_fresh = cks_fhe.encrypt_radix(input_msg, num_block);
        for ct in input_fresh.blocks_mut() {
            sks_fhe.key.apply_lookup_table_assign(ct, &acc);
        }
        sks_fhe.scalar_mul_assign_parallelized(&mut input_fresh, multiplier);
        // High level decryption and test
        let clear_fresh = cks_fhe.decrypt_radix::<u64>(&input_fresh) % modulus;
        assert_eq!(clear_fresh, (input_msg * multiplier) % modulus);
    }

    // High level decryption and test
    let clear = cks_fhe.decrypt_radix::<u64>(&ct1_extracted_and_cast) % modulus;
    assert_eq!(clear, (input_msg * multiplier) % modulus);

    #[cfg(feature = "gpu")]
    {
        use crate::core_crypto::gpu::CudaStreams;
        use crate::integer::ciphertext::CompactCiphertextList;
        use crate::integer::gpu::ciphertext::compact_list::CudaFlattenedVecCompactCiphertextList;
        use crate::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
        use crate::integer::gpu::key_switching_key::{
            CudaKeySwitchingKey, CudaKeySwitchingKeyMaterial,
        };
        use crate::integer::gpu::{CudaServerKey, ZKType};

        let streams = CudaStreams::new_multi_gpu();
        let gpu_sks = CudaServerKey::new(&cks_fhe, &streams);
        let d_ksk_material = CudaKeySwitchingKeyMaterial::from_key_switching_key(&ksk, &streams);
        let d_ksk =
            CudaKeySwitchingKey::from_cuda_key_switching_key_material(&d_ksk_material, &gpu_sks);

        // The GPU expands only packed lists
        let list = CompactCiphertextList::builder(&pk)
            .push_with_num_blocks(input_msg, num_block)
            .build_packed()
            .unwrap();
        let d_list = CudaFlattenedVecCompactCiphertextList::from_integer_compact_ciphertext_list(
            &list, &streams,
        )
        .unwrap();
        let expander = d_list.expand(&d_ksk, ZKType::Casting, &streams).unwrap();
        let mut d_value: CudaUnsignedRadixCiphertext = expander.get(0, &streams).unwrap().unwrap();

        let value = d_value.to_radix_ciphertext(&streams);
        assert_eq!(value.blocks.len(), num_block);
        assert!(value
            .blocks
            .iter()
            .all(|x| x.degree.get() == sks_fhe.message_modulus().0 - 1));
        assert_eq!(cks_fhe.decrypt_radix::<u64>(&value), input_msg);

        gpu_sks.scalar_mul_assign(&mut d_value, multiplier, &streams);
        let clear = cks_fhe.decrypt_radix::<u64>(&d_value.to_radix_ciphertext(&streams)) % modulus;
        assert_eq!(clear, (input_msg * multiplier) % modulus);
    }
}

#[test]
fn test_cpk_encrypt_cast_to_small_compute_big() {
    test_case_cpk_encrypt_cast_compute(
        TEST_PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    )
}

#[test]
fn test_cpk_encrypt_cast_to_big_compute_big() {
    test_case_cpk_encrypt_cast_compute(
        TEST_PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    )
}
