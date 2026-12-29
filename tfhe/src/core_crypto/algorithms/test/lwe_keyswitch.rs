use super::*;
use crate::core_crypto::algorithms::lwe_keyswitch::lwe_keyswitch_list_max_group_size;

const NB_TESTS: usize = 10;

fn lwe_encrypt_ks_decrypt_custom_mod<Scalar: UnsignedTorus + Send + Sync>(
    params: ClassicTestParams<Scalar>,
) {
    let lwe_dimension = params.lwe_dimension;
    let lwe_noise_distribution = params.lwe_noise_distribution;
    let glwe_noise_distribution = params.glwe_noise_distribution;
    let ciphertext_modulus = params.ciphertext_modulus;
    let message_modulus_log = params.message_modulus_log;
    let encoding_with_padding = get_encoding_with_padding(ciphertext_modulus);
    let glwe_dimension = params.glwe_dimension;
    let polynomial_size = params.polynomial_size;
    let ks_decomp_base_log = params.ks_base_log;
    let ks_decomp_level_count = params.ks_level;

    let mut rsc = TestResources::new();

    let msg_modulus = Scalar::ONE.shl(message_modulus_log.0);
    let mut msg = msg_modulus;
    let delta: Scalar = encoding_with_padding / msg_modulus;

    while msg != Scalar::ZERO {
        msg = msg.wrapping_sub(Scalar::ONE);
        for _ in 0..NB_TESTS {
            let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key(
                lwe_dimension,
                &mut rsc.secret_random_generator,
            );

            let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
                glwe_dimension,
                polynomial_size,
                &mut rsc.secret_random_generator,
            );

            let big_lwe_sk = glwe_sk.into_lwe_secret_key();

            let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
                &big_lwe_sk,
                &lwe_sk,
                ks_decomp_base_log,
                ks_decomp_level_count,
                lwe_noise_distribution,
                ciphertext_modulus,
                &mut rsc.encryption_random_generator,
            );

            assert!(check_encrypted_content_respects_mod(
                &ksk_big_to_small,
                ciphertext_modulus
            ));

            let plaintext = Plaintext(msg * delta);

            let ct = allocate_and_encrypt_new_lwe_ciphertext(
                &big_lwe_sk,
                plaintext,
                glwe_noise_distribution,
                ciphertext_modulus,
                &mut rsc.encryption_random_generator,
            );

            assert!(check_encrypted_content_respects_mod(
                &ct,
                ciphertext_modulus
            ));

            let mut output_ct = LweCiphertext::new(
                Scalar::ZERO,
                lwe_sk.lwe_dimension().to_lwe_size(),
                ciphertext_modulus,
            );

            let mut output_ct_parallel = LweCiphertext::new(
                Scalar::ZERO,
                lwe_sk.lwe_dimension().to_lwe_size(),
                ciphertext_modulus,
            );

            keyswitch_lwe_ciphertext(&ksk_big_to_small, &ct, &mut output_ct);

            assert!(check_encrypted_content_respects_mod(
                &output_ct,
                ciphertext_modulus
            ));

            par_keyswitch_lwe_ciphertext(&ksk_big_to_small, &ct, &mut output_ct_parallel);
            assert_eq!(output_ct.as_ref(), output_ct_parallel.as_ref());

            let decrypted = decrypt_lwe_ciphertext(&lwe_sk, &output_ct);

            let decoded = round_decode(decrypted.0, delta) % msg_modulus;

            assert_eq!(msg, decoded);
        }
    }
}

create_parameterized_test_with_non_native_parameters!(lwe_encrypt_ks_decrypt_custom_mod);

#[test]
fn test_lwe_encrypt_ks_switch_mod_decrypt_custom_mod() {
    let params = super::TEST_PARAMS_4_BITS_NATIVE_U64;

    let lwe_dimension = params.lwe_dimension;
    let lwe_noise_distribution = params.lwe_noise_distribution;
    let input_ciphertext_modulus = params.ciphertext_modulus;
    let message_modulus_log = params.message_modulus_log;
    let input_encoding_with_padding = get_encoding_with_padding(input_ciphertext_modulus);
    let glwe_dimension = params.glwe_dimension;
    let polynomial_size = params.polynomial_size;
    let ks_decomp_base_log = params.ks_base_log;
    let ks_decomp_level_count = params.ks_level;

    let output_ciphertext_modulus = CiphertextModulus::<u64>::try_new_power_of_2(32).unwrap();
    let output_encoding_with_padding = get_encoding_with_padding(output_ciphertext_modulus);

    // Try to have a 32 bits modulus for the output
    assert!(ks_decomp_base_log.0 * ks_decomp_level_count.0 <= 32);

    let mut rsc = TestResources::new();

    let msg_modulus = 1u64 << message_modulus_log.0;
    let mut msg = msg_modulus;
    let input_delta = input_encoding_with_padding / msg_modulus;
    let output_delta = output_encoding_with_padding / msg_modulus;

    while msg != 0 {
        msg -= 1;
        for _ in 0..NB_TESTS {
            let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key(
                lwe_dimension,
                &mut rsc.secret_random_generator,
            );

            let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
                glwe_dimension,
                polynomial_size,
                &mut rsc.secret_random_generator,
            );

            let big_lwe_sk = glwe_sk.into_lwe_secret_key();

            let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
                &big_lwe_sk,
                &lwe_sk,
                ks_decomp_base_log,
                ks_decomp_level_count,
                lwe_noise_distribution,
                output_ciphertext_modulus,
                &mut rsc.encryption_random_generator,
            );

            assert!(check_encrypted_content_respects_mod(
                &ksk_big_to_small,
                output_ciphertext_modulus
            ));

            let plaintext = Plaintext(msg * input_delta);

            let ct = allocate_and_encrypt_new_lwe_ciphertext(
                &big_lwe_sk,
                plaintext,
                lwe_noise_distribution,
                input_ciphertext_modulus,
                &mut rsc.encryption_random_generator,
            );

            assert!(check_encrypted_content_respects_mod(
                &ct,
                input_ciphertext_modulus
            ));

            let mut output_ct = LweCiphertext::new(
                0u64,
                lwe_sk.lwe_dimension().to_lwe_size(),
                output_ciphertext_modulus,
            );

            let mut output_ct_parallel = LweCiphertext::new(
                0u64,
                lwe_sk.lwe_dimension().to_lwe_size(),
                output_ciphertext_modulus,
            );

            keyswitch_lwe_ciphertext(&ksk_big_to_small, &ct, &mut output_ct);

            assert!(check_encrypted_content_respects_mod(
                &output_ct,
                output_ciphertext_modulus
            ));

            par_keyswitch_lwe_ciphertext(&ksk_big_to_small, &ct, &mut output_ct_parallel);
            assert_eq!(output_ct.as_ref(), output_ct_parallel.as_ref());

            let decrypted = decrypt_lwe_ciphertext(&lwe_sk, &output_ct);

            let decoded = round_decode(decrypted.0, output_delta) % msg_modulus;

            assert_eq!(msg, decoded);
        }
    }
}

#[test]
fn test_lwe_encrypt_ks_switch_mod_switch_scalar_decrypt_custom_mod() {
    let params = super::TEST_PARAMS_4_BITS_NATIVE_U64;

    let lwe_dimension = params.lwe_dimension;
    let lwe_noise_distribution_u64 = params.lwe_noise_distribution;
    // DICLAIMER: This is just for demonstration purposes, parameters are not guaranteed to be
    // secure or yield correct computations.
    let lwe_noise_distribution_u32 =
        DynamicDistribution::new_gaussian(lwe_noise_distribution_u64.gaussian_std_dev());
    let input_ciphertext_modulus = params.ciphertext_modulus;
    let message_modulus_log = params.message_modulus_log;
    let input_encoding_with_padding = get_encoding_with_padding(input_ciphertext_modulus);
    let glwe_dimension = params.glwe_dimension;
    let polynomial_size = params.polynomial_size;
    let ks_decomp_base_log = params.ks_base_log;
    let ks_decomp_level_count = params.ks_level;

    let output_ciphertext_modulus = CiphertextModulus::<u32>::new_native();
    let output_encoding_with_padding = get_encoding_with_padding(output_ciphertext_modulus);

    // Try to have a 32 bits modulus for the output
    assert!(ks_decomp_base_log.0 * ks_decomp_level_count.0 <= 32);

    let mut rsc = TestResources::new();

    let input_msg_modulus = 1u64 << message_modulus_log.0;
    let output_msg_modulus = 1u32 << message_modulus_log.0;
    let mut msg = input_msg_modulus;
    let input_delta = input_encoding_with_padding / input_msg_modulus;
    let output_delta = output_encoding_with_padding / output_msg_modulus;

    while msg != 0 {
        msg -= 1;
        for _ in 0..NB_TESTS {
            let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<u32, _>(
                lwe_dimension,
                &mut rsc.secret_random_generator,
            );

            let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
                glwe_dimension,
                polynomial_size,
                &mut rsc.secret_random_generator,
            );

            let big_lwe_sk_u64 = glwe_sk.as_lwe_secret_key();

            let big_lwe_sk_u32 = LweSecretKey::from_container(
                glwe_sk
                    .as_ref()
                    .iter()
                    .copied()
                    .map(|x| x as u32)
                    .collect::<Vec<_>>(),
            );

            let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
                &big_lwe_sk_u32,
                &lwe_sk,
                ks_decomp_base_log,
                ks_decomp_level_count,
                lwe_noise_distribution_u32,
                output_ciphertext_modulus,
                &mut rsc.encryption_random_generator,
            );

            assert!(check_encrypted_content_respects_mod(
                &ksk_big_to_small,
                output_ciphertext_modulus
            ));

            let plaintext = Plaintext(msg * input_delta);

            let ct = allocate_and_encrypt_new_lwe_ciphertext(
                &big_lwe_sk_u64,
                plaintext,
                lwe_noise_distribution_u64,
                input_ciphertext_modulus,
                &mut rsc.encryption_random_generator,
            );

            assert!(check_encrypted_content_respects_mod(
                &ct,
                input_ciphertext_modulus
            ));

            let mut output_ct = LweCiphertext::new(
                0u32,
                lwe_sk.lwe_dimension().to_lwe_size(),
                output_ciphertext_modulus,
            );

            keyswitch_lwe_ciphertext_with_scalar_change(&ksk_big_to_small, &ct, &mut output_ct);

            assert!(check_encrypted_content_respects_mod(
                &output_ct,
                output_ciphertext_modulus
            ));

            let decrypted = decrypt_lwe_ciphertext(&lwe_sk, &output_ct);

            let decoded = round_decode(decrypted.0, output_delta) % output_msg_modulus;

            assert_eq!(msg as u32, decoded);
        }
    }
}

/// The sizes of the lists in the tests of the list keyswitches into ciphertexts of
/// `output_lwe_size`: empty, a single ciphertext, a single group and several groups.
fn ks_list_ciphertext_counts<OutputScalar>(output_lwe_size: LweSize) -> [usize; 4] {
    let max_group_size = lwe_keyswitch_list_max_group_size::<OutputScalar>(output_lwe_size);
    [0, 1, 5, 2 * max_group_size + 3]
}

/// The messages encrypted in the tests of the list keyswitches.
fn ks_list_messages<Scalar: UnsignedInteger>(
    ciphertext_count: usize,
    msg_modulus: Scalar,
) -> Vec<Scalar> {
    (0..ciphertext_count)
        .map(|index| Scalar::cast_from(index as u128) % msg_modulus)
        .collect()
}

/// Encrypt each message times `delta`, the first one trivially so that all its digits are zero.
fn encrypt_ks_list_inputs<Scalar: UnsignedTorus>(
    lwe_secret_key: &LweSecretKey<impl Container<Element = Scalar>>,
    msgs: &[Scalar],
    delta: Scalar,
    noise_distribution: DynamicDistribution<Scalar>,
    ciphertext_modulus: CiphertextModulus<Scalar>,
    rsc: &mut TestResources,
) -> LweCiphertextListOwned<Scalar> {
    let mut input_list = LweCiphertextList::new(
        Scalar::ZERO,
        lwe_secret_key.lwe_dimension().to_lwe_size(),
        LweCiphertextCount(msgs.len()),
        ciphertext_modulus,
    );

    for (index, (mut input, &msg)) in input_list.iter_mut().zip(msgs.iter()).enumerate() {
        if index == 0 {
            trivially_encrypt_lwe_ciphertext(&mut input, Plaintext(msg * delta));
        } else {
            encrypt_lwe_ciphertext(
                lwe_secret_key,
                &mut input,
                Plaintext(msg * delta),
                noise_distribution,
                &mut rsc.encryption_random_generator,
            );
        }
    }

    input_list
}

/// Keyswitch each ciphertext of `input_list` with `keyswitch_lwe`, then the whole list with
/// `keyswitch_list` and with `par_keyswitch_list` (in rayon's global pool and in a pool of two
/// threads): check that the list keyswitches give the same ciphertexts, bit for bit, and return
/// them.
fn assert_ks_list_matches_lwe_ks<
    InputScalar,
    OutputScalar,
    KeyswitchLwe,
    KeyswitchList,
    ParKeyswitchList,
>(
    input_list: &LweCiphertextListOwned<InputScalar>,
    output_lwe_size: LweSize,
    output_ciphertext_modulus: CiphertextModulus<OutputScalar>,
    keyswitch_lwe: KeyswitchLwe,
    keyswitch_list: KeyswitchList,
    par_keyswitch_list: ParKeyswitchList,
) -> LweCiphertextListOwned<OutputScalar>
where
    InputScalar: UnsignedInteger,
    OutputScalar: UnsignedInteger,
    KeyswitchLwe:
        Fn(&LweCiphertextView<'_, InputScalar>, &mut LweCiphertextMutView<'_, OutputScalar>),
    KeyswitchList:
        Fn(&LweCiphertextListOwned<InputScalar>, &mut LweCiphertextListOwned<OutputScalar>),
    ParKeyswitchList:
        Fn(&LweCiphertextListOwned<InputScalar>, &mut LweCiphertextListOwned<OutputScalar>) + Sync,
{
    // Outputs filled with non zero values, which the keyswitches must overwrite
    let new_output_list = || {
        LweCiphertextList::new(
            OutputScalar::MAX,
            output_lwe_size,
            input_list.lwe_ciphertext_count(),
            output_ciphertext_modulus,
        )
    };

    let mut expected = new_output_list();
    for (input, mut output) in input_list.iter().zip(expected.iter_mut()) {
        keyswitch_lwe(&input, &mut output);
    }

    let mut output_list = new_output_list();
    keyswitch_list(input_list, &mut output_list);
    assert_eq!(output_list, expected);

    let mut par_output_list = new_output_list();
    par_keyswitch_list(input_list, &mut par_output_list);
    assert_eq!(par_output_list, expected);

    let two_thread_pool = rayon::ThreadPoolBuilder::new()
        .num_threads(2)
        .build()
        .unwrap();
    let mut par_output_list = new_output_list();
    two_thread_pool.install(|| par_keyswitch_list(input_list, &mut par_output_list));
    assert_eq!(par_output_list, expected);

    output_list
}

fn lwe_encrypt_ks_list_decrypt_custom_mod<Scalar: UnsignedTorus + Send + Sync>(
    params: ClassicTestParams<Scalar>,
) {
    let lwe_dimension = params.lwe_dimension;
    let lwe_noise_distribution = params.lwe_noise_distribution;
    let glwe_noise_distribution = params.glwe_noise_distribution;
    let ciphertext_modulus = params.ciphertext_modulus;
    let message_modulus_log = params.message_modulus_log;
    let encoding_with_padding = get_encoding_with_padding(ciphertext_modulus);
    let glwe_dimension = params.glwe_dimension;
    let polynomial_size = params.polynomial_size;
    let ks_decomp_base_log = params.ks_base_log;
    let ks_decomp_level_count = params.ks_level;

    let mut rsc = TestResources::new();

    let msg_modulus = Scalar::ONE.shl(message_modulus_log.0);
    let delta: Scalar = encoding_with_padding / msg_modulus;

    let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key(
        lwe_dimension,
        &mut rsc.secret_random_generator,
    );

    let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
        glwe_dimension,
        polynomial_size,
        &mut rsc.secret_random_generator,
    );

    let big_lwe_sk = glwe_sk.into_lwe_secret_key();

    let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
        &big_lwe_sk,
        &lwe_sk,
        ks_decomp_base_log,
        ks_decomp_level_count,
        lwe_noise_distribution,
        ciphertext_modulus,
        &mut rsc.encryption_random_generator,
    );

    for ciphertext_count in
        ks_list_ciphertext_counts::<Scalar>(lwe_sk.lwe_dimension().to_lwe_size())
    {
        let msgs = ks_list_messages(ciphertext_count, msg_modulus);

        let input_list = encrypt_ks_list_inputs(
            &big_lwe_sk,
            &msgs,
            delta,
            glwe_noise_distribution,
            ciphertext_modulus,
            &mut rsc,
        );

        let output_list = assert_ks_list_matches_lwe_ks(
            &input_list,
            lwe_sk.lwe_dimension().to_lwe_size(),
            ciphertext_modulus,
            |input, output| keyswitch_lwe_ciphertext(&ksk_big_to_small, input, output),
            |input, output| keyswitch_lwe_ciphertext_list(&ksk_big_to_small, input, output),
            |input, output| par_keyswitch_lwe_ciphertext_list(&ksk_big_to_small, input, output),
        );

        assert!(check_encrypted_content_respects_mod(
            &output_list,
            ciphertext_modulus
        ));

        for (output_ct, &msg) in output_list.iter().zip(msgs.iter()) {
            let decrypted = decrypt_lwe_ciphertext(&lwe_sk, &output_ct);

            let decoded = round_decode(decrypted.0, delta) % msg_modulus;

            assert_eq!(msg, decoded);
        }
    }
}

create_parameterized_test_with_non_native_parameters!(lwe_encrypt_ks_list_decrypt_custom_mod);

#[test]
fn test_lwe_encrypt_ks_list_switch_mod_decrypt_custom_mod() {
    let params = super::TEST_PARAMS_4_BITS_NATIVE_U64;

    let lwe_dimension = params.lwe_dimension;
    let lwe_noise_distribution = params.lwe_noise_distribution;
    let input_ciphertext_modulus = params.ciphertext_modulus;
    let message_modulus_log = params.message_modulus_log;
    let input_encoding_with_padding = get_encoding_with_padding(input_ciphertext_modulus);
    let glwe_dimension = params.glwe_dimension;
    let polynomial_size = params.polynomial_size;
    let ks_decomp_base_log = params.ks_base_log;
    let ks_decomp_level_count = params.ks_level;

    let output_ciphertext_modulus = CiphertextModulus::<u64>::try_new_power_of_2(32).unwrap();
    let output_encoding_with_padding = get_encoding_with_padding(output_ciphertext_modulus);

    // Try to have a 32 bits modulus for the output
    assert!(ks_decomp_base_log.0 * ks_decomp_level_count.0 <= 32);

    let mut rsc = TestResources::new();

    let msg_modulus = 1u64 << message_modulus_log.0;
    let input_delta = input_encoding_with_padding / msg_modulus;
    let output_delta = output_encoding_with_padding / msg_modulus;

    let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key(
        lwe_dimension,
        &mut rsc.secret_random_generator,
    );

    let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
        glwe_dimension,
        polynomial_size,
        &mut rsc.secret_random_generator,
    );

    let big_lwe_sk = glwe_sk.into_lwe_secret_key();

    let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
        &big_lwe_sk,
        &lwe_sk,
        ks_decomp_base_log,
        ks_decomp_level_count,
        lwe_noise_distribution,
        output_ciphertext_modulus,
        &mut rsc.encryption_random_generator,
    );

    for ciphertext_count in ks_list_ciphertext_counts::<u64>(lwe_sk.lwe_dimension().to_lwe_size()) {
        let msgs = ks_list_messages(ciphertext_count, msg_modulus);

        let input_list = encrypt_ks_list_inputs(
            &big_lwe_sk,
            &msgs,
            input_delta,
            lwe_noise_distribution,
            input_ciphertext_modulus,
            &mut rsc,
        );

        let output_list = assert_ks_list_matches_lwe_ks(
            &input_list,
            lwe_sk.lwe_dimension().to_lwe_size(),
            output_ciphertext_modulus,
            |input, output| keyswitch_lwe_ciphertext(&ksk_big_to_small, input, output),
            |input, output| keyswitch_lwe_ciphertext_list(&ksk_big_to_small, input, output),
            |input, output| par_keyswitch_lwe_ciphertext_list(&ksk_big_to_small, input, output),
        );

        assert!(check_encrypted_content_respects_mod(
            &output_list,
            output_ciphertext_modulus
        ));

        for (output_ct, &msg) in output_list.iter().zip(msgs.iter()) {
            let decrypted = decrypt_lwe_ciphertext(&lwe_sk, &output_ct);

            let decoded = round_decode(decrypted.0, output_delta) % msg_modulus;

            assert_eq!(msg, decoded);
        }
    }
}

#[test]
fn test_lwe_encrypt_ks_list_switch_mod_switch_scalar_decrypt_custom_mod() {
    let params = super::TEST_PARAMS_4_BITS_NATIVE_U64;

    let lwe_dimension = params.lwe_dimension;
    let lwe_noise_distribution_u64 = params.lwe_noise_distribution;
    // DISCLAIMER: This is just for demonstration purposes, parameters are not guaranteed to be
    // secure or yield correct computations.
    let lwe_noise_distribution_u32 =
        DynamicDistribution::new_gaussian(lwe_noise_distribution_u64.gaussian_std_dev());
    let input_ciphertext_modulus = params.ciphertext_modulus;
    let message_modulus_log = params.message_modulus_log;
    let input_encoding_with_padding = get_encoding_with_padding(input_ciphertext_modulus);
    let glwe_dimension = params.glwe_dimension;
    let polynomial_size = params.polynomial_size;
    let ks_decomp_base_log = params.ks_base_log;
    let ks_decomp_level_count = params.ks_level;

    let mut rsc = TestResources::new();

    let input_msg_modulus = 1u64 << message_modulus_log.0;
    let output_msg_modulus = 1u32 << message_modulus_log.0;
    let input_delta = input_encoding_with_padding / input_msg_modulus;

    // The native modulus of the output scalar, and a power of two below it
    for output_ciphertext_modulus in [
        CiphertextModulus::<u32>::new_native(),
        CiphertextModulus::<u32>::try_new_power_of_2(31).unwrap(),
    ] {
        let output_encoding_with_padding = get_encoding_with_padding(output_ciphertext_modulus);
        let output_delta = output_encoding_with_padding / output_msg_modulus;

        assert!(
            ks_decomp_base_log.0 * ks_decomp_level_count.0
                <= output_ciphertext_modulus.into_modulus_log().0
        );

        let lwe_sk = allocate_and_generate_new_binary_lwe_secret_key::<u32, _>(
            lwe_dimension,
            &mut rsc.secret_random_generator,
        );

        let glwe_sk = allocate_and_generate_new_binary_glwe_secret_key(
            glwe_dimension,
            polynomial_size,
            &mut rsc.secret_random_generator,
        );

        let big_lwe_sk_u64 = glwe_sk.as_lwe_secret_key();

        let big_lwe_sk_u32 = LweSecretKey::from_container(
            glwe_sk
                .as_ref()
                .iter()
                .copied()
                .map(|x| x as u32)
                .collect::<Vec<_>>(),
        );

        let ksk_big_to_small = allocate_and_generate_new_lwe_keyswitch_key(
            &big_lwe_sk_u32,
            &lwe_sk,
            ks_decomp_base_log,
            ks_decomp_level_count,
            lwe_noise_distribution_u32,
            output_ciphertext_modulus,
            &mut rsc.encryption_random_generator,
        );

        for ciphertext_count in
            ks_list_ciphertext_counts::<u32>(lwe_sk.lwe_dimension().to_lwe_size())
        {
            let msgs = ks_list_messages(ciphertext_count, input_msg_modulus);

            let input_list = encrypt_ks_list_inputs(
                &big_lwe_sk_u64,
                &msgs,
                input_delta,
                lwe_noise_distribution_u64,
                input_ciphertext_modulus,
                &mut rsc,
            );

            let output_list = assert_ks_list_matches_lwe_ks(
                &input_list,
                lwe_sk.lwe_dimension().to_lwe_size(),
                output_ciphertext_modulus,
                |input, output| {
                    keyswitch_lwe_ciphertext_with_scalar_change(&ksk_big_to_small, input, output)
                },
                |input, output| {
                    keyswitch_lwe_ciphertext_list_with_scalar_change(
                        &ksk_big_to_small,
                        input,
                        output,
                    )
                },
                |input, output| {
                    par_keyswitch_lwe_ciphertext_list_with_scalar_change(
                        &ksk_big_to_small,
                        input,
                        output,
                    )
                },
            );

            assert!(check_encrypted_content_respects_mod(
                &output_list,
                output_ciphertext_modulus
            ));

            for (output_ct, &msg) in output_list.iter().zip(msgs.iter()) {
                let decrypted = decrypt_lwe_ciphertext(&lwe_sk, &output_ct);

                let decoded = round_decode(decrypted.0, output_delta) % output_msg_modulus;

                assert_eq!(msg as u32, decoded);
            }
        }
    }
}

/// Keyswitches a list of 2 ciphertexts to a list of 3 with `keyswitch_list`.
fn ks_list_with_mismatched_ciphertext_counts(
    keyswitch_list: impl Fn(
        &LweKeyswitchKeyOwned<u64>,
        &LweCiphertextListOwned<u64>,
        &mut LweCiphertextListOwned<u64>,
    ),
) {
    let (input_lwe_dimension, output_lwe_dimension) = (LweDimension(16), LweDimension(8));
    let ciphertext_modulus = CiphertextModulus::new_native();

    let ksk = LweKeyswitchKey::new(
        0,
        DecompositionBaseLog(3),
        DecompositionLevelCount(2),
        input_lwe_dimension,
        output_lwe_dimension,
        ciphertext_modulus,
    );
    let new_list = |lwe_dimension: LweDimension, ciphertext_count| {
        LweCiphertextList::new(
            0,
            lwe_dimension.to_lwe_size(),
            LweCiphertextCount(ciphertext_count),
            ciphertext_modulus,
        )
    };

    keyswitch_list(
        &ksk,
        &new_list(input_lwe_dimension, 2),
        &mut new_list(output_lwe_dimension, 3),
    );
}

#[test]
#[should_panic(expected = "Mismatched LweCiphertextCount")]
fn test_ks_list_mismatched_ciphertext_counts() {
    ks_list_with_mismatched_ciphertext_counts(|ksk, input, output| {
        keyswitch_lwe_ciphertext_list(ksk, input, output)
    });
}

#[test]
#[should_panic(expected = "Mismatched LweCiphertextCount")]
fn test_par_ks_list_mismatched_ciphertext_counts() {
    ks_list_with_mismatched_ciphertext_counts(|ksk, input, output| {
        par_keyswitch_lwe_ciphertext_list(ksk, input, output)
    });
}
