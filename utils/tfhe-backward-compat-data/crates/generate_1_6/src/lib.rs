mod utils;
use utils::*;

use std::borrow::Cow;
use std::fs::create_dir_all;
use std::num::NonZeroU64;
use std::path::Path;

use tfhe::boolean::engine::BooleanEngine;
use tfhe::core_crypto::commons::generators::DeterministicSeeder;
use tfhe::core_crypto::prelude::{DefaultRandomGenerator, NormalizedHammingWeightBound};
use tfhe::prelude::*;
use tfhe::shortint::engine::ShortintEngine;
use tfhe::xof_key_set::CompressedXofKeySet;
use tfhe::{
    ClientKey, CompressedCompactPublicKey, CompressedServerKey, FheBool, FheInt32, FheUint16,
    FheUint64, RangeForRandom, Seed, Tag, set_server_key,
};
use tfhe_backward_compat_data::generate::*;
use tfhe_backward_compat_data::*;

const HL_COMPRESSED_XOF_KEY_SET_TEST: HlCompressedXofKeySetTest = HlCompressedXofKeySetTest {
    compressed_xof_key_set_file_name: Cow::Borrowed("compressed_xof_key_set"),
    client_key_file_name: Cow::Borrowed("xof_client_key"),
};

const HL_SERVER_KEY_TEST: HlServerKeyTest = HlServerKeyTest {
    test_filename: Cow::Borrowed("server_key_complete"),
    client_key_filename: Cow::Borrowed("client_key_complete"),
    rerand_cpk_filename: Some(Cow::Borrowed("cpk_rerand_complete")),
    compressed: true,
};

pub struct V1_6;

impl TfhersVersion for V1_6 {
    const VERSION_NUMBER: &'static str = "1.6";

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

        {
            let seed_bytes = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
            let security_bits = 128;
            let max_norm_hwt = NormalizedHammingWeightBound::new(0.8).unwrap();
            let (hl_client_key, hl_xof_key_set) = CompressedXofKeySet::generate(
                INSECURE_TEST_NO_KS_RERAND_META_PARAMS.convert().into(),
                seed_bytes,
                security_bits,
                max_norm_hwt,
                Tag::default(),
            )
            .expect("Failed to generate xof key set");

            store_versioned_auxiliary(
                &hl_client_key,
                &dir,
                &HL_COMPRESSED_XOF_KEY_SET_TEST.client_key_file_name,
            );
            store_versioned_test(
                &hl_xof_key_set,
                &dir,
                &HL_COMPRESSED_XOF_KEY_SET_TEST.test_filename(),
            );
        }

        // Also used to generate the OPRF test, at the end so that it does not change the other data
        let (oprf_client_key, oprf_server_key) = {
            // The CSPRNG had a bug fix in 1.6, so we generate a complete ServerKey
            let meta_params = INSECURE_TEST_NO_KS_RERAND_META_PARAMS.convert();
            let client_key = ClientKey::generate(meta_params);
            let compressed_server_key = CompressedServerKey::new(&client_key);
            let cpk = CompressedCompactPublicKey::new(&client_key);

            store_versioned_auxiliary(&client_key, &dir, &HL_SERVER_KEY_TEST.client_key_filename);
            store_versioned_auxiliary(&cpk, &dir, &HL_SERVER_KEY_TEST.rerand_cpk_filename.unwrap());
            store_versioned_test(
                &compressed_server_key,
                &dir,
                &HL_SERVER_KEY_TEST.test_filename(),
            );

            (client_key, compressed_server_key)
        };

        let hl_oprf_test = HlOprfTest {
            test_filename: HL_SERVER_KEY_TEST.test_filename.clone(),
            client_key_filename: HL_SERVER_KEY_TEST.client_key_filename.clone(),
            cases: gen_hl_oprf_cases(&oprf_client_key, &oprf_server_key),
        };

        vec![
            TestMetadata::HlCompressedXofKeySet(HL_COMPRESSED_XOF_KEY_SET_TEST),
            TestMetadata::HlServerKey(HL_SERVER_KEY_TEST),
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
