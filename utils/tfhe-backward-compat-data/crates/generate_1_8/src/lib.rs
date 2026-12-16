mod utils;
use utils::*;

use std::borrow::Cow;
use std::fs::create_dir_all;
use std::num::NonZeroU64;
use std::path::Path;

use tfhe::boolean::engine::BooleanEngine;
use tfhe::core_crypto::commons::generators::DeterministicSeeder;
use tfhe::core_crypto::prelude::DefaultRandomGenerator;
use tfhe::prelude::*;
use tfhe::shortint::engine::ShortintEngine;
use tfhe::transciphering::{
    AesPlainKey, KreyviumPlainKey, KreyviumPlainState, OneTimePadPlainSecretMask,
};
use tfhe::{
    AesFheKey, ClientKey, CompressedServerKey, FheBool, FheInt32, FheUint16, FheUint64,
    HlStreamCipher, KreyviumFheKey, OneTimePadFheSecretMask, RangeForRandom, Seed, ServerKey,
    set_server_key,
};
use tfhe_backward_compat_data::generate::*;
use tfhe_backward_compat_data::*;

const TRANSCIPHERING_CLIENT_KEY_FILENAME: &str = "transciphering_client_key";
const TRANSCIPHERING_CLIENT_KEY_DEDICATED_FILENAME: &str =
    "transciphering_client_key_dedicated_params";
const TRANSCIPHERING_TAG: &[u8] = &[0xC0, 0xFF, 0xEE, 0x00];
const KREYVIUM_PLAIN_KEY: [u8; 16] = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
const KREYVIUM_IV: [u8; 16] = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];
const AES_PLAIN_KEY: [u8; 16] = [
    0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C,
];
const ONE_TIME_PAD: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];

const HL_TRANSCIPHERING_CLIENT_KEY_TEST: HlClientKeyTest = HlClientKeyTest {
    test_filename: Cow::Borrowed(TRANSCIPHERING_CLIENT_KEY_FILENAME),
    parameters: INSECURE_SMALL_TEST_PARAMS_MS_MEAN_COMPENSATION_LWE_DIM_64,
};

const HL_TRANSCIPHERING_DEDICATED_PARAMS_CLIENT_KEY_TEST: HlClientKeyTest = HlClientKeyTest {
    test_filename: Cow::Borrowed(TRANSCIPHERING_CLIENT_KEY_DEDICATED_FILENAME),
    parameters: INSECURE_SMALL_TEST_PARAMS_MS_MEAN_COMPENSATION_LWE_DIM_64,
};

const HL_KREYVIUM_FHE_KEY_TEST: HlKreyviumFheKeyTest = HlKreyviumFheKeyTest {
    test_filename: Cow::Borrowed("kreyvium_fhe_key"),
    key_filename: Cow::Borrowed(TRANSCIPHERING_CLIENT_KEY_FILENAME),
    plain_key: Cow::Borrowed(&KREYVIUM_PLAIN_KEY),
};

const HL_AES_FHE_KEY_TEST: HlAesFheKeyTest = HlAesFheKeyTest {
    test_filename: Cow::Borrowed("aes_fhe_key"),
    key_filename: Cow::Borrowed(TRANSCIPHERING_CLIENT_KEY_FILENAME),
    plain_key: Cow::Borrowed(&AES_PLAIN_KEY),
};

const HL_ONE_TIME_PAD_FHE_SECRET_MASK_TEST: HlOneTimePadFheSecretMaskTest =
    HlOneTimePadFheSecretMaskTest {
        test_filename: Cow::Borrowed("one_time_pad_fhe_secret_mask"),
        key_filename: Cow::Borrowed(TRANSCIPHERING_CLIENT_KEY_FILENAME),
        pad: Cow::Borrowed(&ONE_TIME_PAD),
        n_bits: 64,
    };

const HL_COMPRESSED_SERVER_KEY_TEST: HlServerKeyTest = HlServerKeyTest {
    test_filename: Cow::Borrowed("compressed_server_key_transciphering"),
    client_key_filename: Cow::Borrowed(TRANSCIPHERING_CLIENT_KEY_FILENAME),
    rerand_cpk_filename: None,
    compressed: true,
};

const HL_SERVER_KEY_TEST: HlServerKeyTest = HlServerKeyTest {
    test_filename: Cow::Borrowed("server_key_transciphering"),
    client_key_filename: Cow::Borrowed(TRANSCIPHERING_CLIENT_KEY_FILENAME),
    rerand_cpk_filename: None,
    compressed: false,
};

const HL_STREAM_CIPHERTEXT_TEST: HlStreamCiphertextTest = HlStreamCiphertextTest {
    test_filename: Cow::Borrowed("stream_ciphertext"),
    plain_key: Cow::Borrowed(&KREYVIUM_PLAIN_KEY),
    iv: Cow::Borrowed(&KREYVIUM_IV),
    clear_value: 0xDEAD_BEEF_CAFE_BABE,
    n_bits: 64,
};

pub struct V1_8;

impl TfhersVersion for V1_8 {
    const VERSION_NUMBER: &'static str = "1.8";

    fn seed_prng(seed: u128) {
        let mut seeder = DeterministicSeeder::<DefaultRandomGenerator>::new(Seed(seed));
        let shortint_engine = ShortintEngine::new_from_seeder(&mut seeder);
        ShortintEngine::with_thread_local_mut(|local_engine| {
            let _ = std::mem::replace(local_engine, shortint_engine);
        });

        let boolean_engine = BooleanEngine::new_from_seeder(&mut seeder);
        BooleanEngine::replace_thread_local(boolean_engine);
    }

    fn gen_shortint_data<P: AsRef<Path>>(_base_data_dir: P) -> Vec<TestMetadata> {
        Vec::new()
    }

    fn gen_hl_data<P: AsRef<Path>>(base_data_dir: P) -> Vec<TestMetadata> {
        let dir = Self::data_dir(base_data_dir).join(HL_MODULE_NAME);
        create_dir_all(&dir).unwrap();

        // Also used to generate the OPRF test, at the end so that it does not change the other data
        let (oprf_client_key, oprf_server_key) = {
            let mut client_key =
                ClientKey::generate(INSECURE_TEST_TRANSCIPHERING_META_PARAMS.convert());
            client_key.tag_mut().set_data(TRANSCIPHERING_TAG);

            store_versioned_test(
                &client_key,
                &dir,
                &HL_TRANSCIPHERING_CLIENT_KEY_TEST.test_filename(),
            );

            let compressed_server_key = CompressedServerKey::new(&client_key);
            store_versioned_test(
                &compressed_server_key,
                &dir,
                &HL_COMPRESSED_SERVER_KEY_TEST.test_filename(),
            );

            let server_key = ServerKey::new(&client_key);
            store_versioned_test(&server_key, &dir, &HL_SERVER_KEY_TEST.test_filename());

            let kreyvium_key = KreyviumFheKey::try_encrypt(
                KreyviumPlainKey::from(KREYVIUM_PLAIN_KEY),
                &client_key,
            )
            .unwrap();
            store_versioned_test(
                &kreyvium_key,
                &dir,
                &HL_KREYVIUM_FHE_KEY_TEST.test_filename(),
            );

            let aes_key =
                AesFheKey::try_encrypt(AesPlainKey::from(AES_PLAIN_KEY), &client_key).unwrap();
            store_versioned_test(&aes_key, &dir, &HL_AES_FHE_KEY_TEST.test_filename());

            let mask = OneTimePadFheSecretMask::try_encrypt(
                OneTimePadPlainSecretMask::new(
                    ONE_TIME_PAD.to_vec(),
                    HL_ONE_TIME_PAD_FHE_SECRET_MASK_TEST.n_bits as usize,
                ),
                &client_key,
            )
            .unwrap();
            store_versioned_test(
                &mask,
                &dir,
                &HL_ONE_TIME_PAD_FHE_SECRET_MASK_TEST.test_filename(),
            );

            (client_key, compressed_server_key)
        };

        {
            let mut cipher =
                KreyviumPlainState::new(KreyviumPlainKey::from(KREYVIUM_PLAIN_KEY), KREYVIUM_IV);
            let stream_ciphertext = cipher
                .try_encrypt(HL_STREAM_CIPHERTEXT_TEST.clear_value)
                .unwrap();
            store_versioned_test(
                &stream_ciphertext,
                &dir,
                &HL_STREAM_CIPHERTEXT_TEST.test_filename(),
            );
        }

        {
            let client_key =
                ClientKey::generate(INSECURE_TEST_TRANSCIPHERING_DEDICATED_META_PARAMS.convert());

            store_versioned_test(
                &client_key,
                &dir,
                &HL_TRANSCIPHERING_DEDICATED_PARAMS_CLIENT_KEY_TEST.test_filename(),
            );
        }

        let hl_oprf_test = HlOprfTest {
            test_filename: HL_COMPRESSED_SERVER_KEY_TEST.test_filename.clone(),
            client_key_filename: HL_COMPRESSED_SERVER_KEY_TEST.client_key_filename.clone(),
            cases: gen_hl_oprf_cases(&oprf_client_key, &oprf_server_key),
        };

        vec![
            TestMetadata::HlClientKey(HL_TRANSCIPHERING_CLIENT_KEY_TEST),
            TestMetadata::HlKreyviumFheKey(HL_KREYVIUM_FHE_KEY_TEST),
            TestMetadata::HlAesFheKey(HL_AES_FHE_KEY_TEST),
            TestMetadata::HlOneTimePadFheSecretMask(HL_ONE_TIME_PAD_FHE_SECRET_MASK_TEST),
            TestMetadata::HlStreamCiphertext(HL_STREAM_CIPHERTEXT_TEST),
            TestMetadata::HlServerKey(HL_COMPRESSED_SERVER_KEY_TEST),
            TestMetadata::HlServerKey(HL_SERVER_KEY_TEST),
            TestMetadata::HlClientKey(HL_TRANSCIPHERING_DEDICATED_PARAMS_CLIENT_KEY_TEST),
            TestMetadata::HlOprf(hl_oprf_test),
        ]
    }
}

/// Generates the [`HL_OPRF_CASES`] with the given keys.
///
/// The OPRF does not draw from the thread local engines, so this does not change the data
/// generated after it.
fn gen_hl_oprf_cases(client_key: &ClientKey, server_key: &CompressedServerKey) -> Vec<HlOprfCases> {
    set_server_key(server_key.decompress());

    hl_oprf_cases(|operation, seed| {
        let seed = Seed(seed);
        match *operation {
            HlOprfOperation::FheUint64 => {
                let value: u64 =
                    FheUint64::generate_oblivious_pseudo_random(seed).decrypt(client_key);
                value.into()
            }
            HlOprfOperation::FheInt32 => {
                let value: i32 =
                    FheInt32::generate_oblivious_pseudo_random(seed).decrypt(client_key);
                value.into()
            }
            HlOprfOperation::FheUint16Bounded { random_bits_count } => {
                let value: u16 =
                    FheUint16::generate_oblivious_pseudo_random_bounded(seed, random_bits_count)
                        .decrypt(client_key);
                value.into()
            }
            HlOprfOperation::FheUint16CustomRange {
                excluded_upper_bound,
            } => {
                let range = RangeForRandom::new_from_excluded_upper_bound(
                    NonZeroU64::new(excluded_upper_bound).unwrap(),
                );
                let value: u16 =
                    FheUint16::generate_oblivious_pseudo_random_custom_range(seed, &range, None)
                        .decrypt(client_key);
                value.into()
            }
            HlOprfOperation::FheBool => {
                let value: bool =
                    FheBool::generate_oblivious_pseudo_random(seed).decrypt(client_key);
                value.into()
            }
        }
    })
}
