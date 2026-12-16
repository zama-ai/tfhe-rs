mod utils;
use utils::*;

use std::borrow::Cow;
use std::fs::create_dir_all;
use std::num::NonZeroU64;
use std::path::Path;

use tfhe::core_crypto::commons::generators::DeterministicSeeder;
use tfhe::core_crypto::prelude::{DefaultRandomGenerator, NormalizedHammingWeightBound};
use tfhe::prelude::*;
use tfhe::shortint::engine::ShortintEngine;
use tfhe::transciphering::{OneTimePadPlainSecretMask, OneTimePadPlainState};
use tfhe::xof_key_set::{CompressedXofKeySet, XofDerivationMode};
use tfhe::zk::{CompactPkeCrs, ZkComputeLoad};
use tfhe::{
    ClientKey, CompactCiphertextList, CompactPublicKey, CompressedServerKey, FheBool, FheInt32,
    FheUint16, FheUint64, OneTimePadFheSecretMask, ProvenCompactCiphertextList, RangeForRandom,
    Seed, ServerKey, StreamCiphertextList, Tag, set_server_key,
};
use tfhe_backward_compat_data::generate::*;
use tfhe_backward_compat_data::*;

const TRANSCIPHERING_TAG: &[u8] = &[0xC0, 0xFF, 0xEE, 0x00];
const ONE_TIME_PAD: [u8; 8] = [0xDE, 0xAD, 0xBE, 0xEF, 0xCA, 0xFE, 0xBA, 0xBE];
const OPRF_SERVER_KEY_FILENAME: &str = "oprf_compressed_server_key";

const HL_COMPRESSED_SQUASHED_NOISE_ONE_TIME_PAD_FHE_SECRET_MASK_TEST:
    HlCompressedSquashedNoiseOneTimePadFheSecretMaskTest =
    HlCompressedSquashedNoiseOneTimePadFheSecretMaskTest {
        test_filename: Cow::Borrowed("compressed_squashed_noise_one_time_pad_fhe_secret_mask"),
        key_filename: Cow::Borrowed("client_key_with_noise_squashing"),
        pad: Cow::Borrowed(&ONE_TIME_PAD),
        n_bits: 64,
    };

const HL_COMPRESSED_ONE_TIME_PAD_FHE_SECRET_MASK_TEST: HlCompressedOneTimePadFheSecretMaskTest =
    HlCompressedOneTimePadFheSecretMaskTest {
        test_filename: Cow::Borrowed("compressed_one_time_pad_fhe_secret_mask"),
        key_filename: Cow::Borrowed("client_key_with_noise_squashing"),
        pad: Cow::Borrowed(&ONE_TIME_PAD),
        n_bits: 64,
    };

const HL_STREAM_CIPHERTEXT_LIST_TEST: HlStreamCiphertextListTest = HlStreamCiphertextListTest {
    test_filename: Cow::Borrowed("stream_ciphertext_list"),
    key_filename: Cow::Borrowed("client_key_with_noise_squashing"),
    pad: Cow::Borrowed(&ONE_TIME_PAD),
    clear_values: Cow::Borrowed(&[42, 1, -12]),
    data_kinds: Cow::Borrowed(&[DataKind::Unsigned, DataKind::Bool, DataKind::Signed]),
};

// 1.9 changed `CompressedXofKeySet` to use AES-256 based random generator
const HL_COMPRESSED_XOF_KEY_SET_TEST: HlCompressedXofKeySetTest = HlCompressedXofKeySetTest {
    compressed_xof_key_set_file_name: Cow::Borrowed("compressed_xof_key_set"),
    client_key_file_name: Cow::Borrowed("xof_client_key"),
};

// 1.9 changed seeded public key encryption to use an AES-256 based XOF, which needs 32 bytes seeds
const SEEDED_COMPACT_LIST_SEED: &[u8] = &[
    118, 186, 98, 213, 214, 178, 211, 188, 98, 151, 50, 179, 196, 32, 210, 171, 44, 177, 168, 228,
    187, 83, 72, 111, 57, 138, 170, 33, 119, 217, 18, 185,
];

const HL_SEEDED_COMPACT_LIST_TEST: HlSeededCompactCiphertextListTest =
    HlSeededCompactCiphertextListTest {
        test_filename: Cow::Borrowed("hl_seeded_compact_list"),
        key_filename: Cow::Borrowed("seeded_client_key"),
        public_key_filename: Cow::Borrowed("seeded_compact_public_key"),
        proof_info: None,
        clear_values: Cow::Borrowed(&[17, -1, 0]),
        data_kinds: Cow::Borrowed(&[DataKind::Unsigned, DataKind::Signed, DataKind::Bool]),
        seed: Cow::Borrowed(SEEDED_COMPACT_LIST_SEED),
        encryption_mode: TestSeededEncryptionMode::Aes256,
    };

const HL_SEEDED_PROVEN_COMPACT_LIST_TEST: HlSeededCompactCiphertextListTest =
    HlSeededCompactCiphertextListTest {
        test_filename: Cow::Borrowed("hl_seeded_proven_compact_list"),
        key_filename: Cow::Borrowed("seeded_proven_client_key"),
        public_key_filename: Cow::Borrowed("seeded_proven_compact_public_key"),
        proof_info: Some(ZkProofAuxiliaryInfo {
            params_filename: Cow::Borrowed("seeded_proven_zk_pke_crs"),
            metadata: Cow::Borrowed("backward_compat_seeded"),
        }),
        clear_values: Cow::Borrowed(&[17, -1, 0]),
        data_kinds: Cow::Borrowed(&[DataKind::Unsigned, DataKind::Signed, DataKind::Bool]),
        seed: Cow::Borrowed(SEEDED_COMPACT_LIST_SEED),
        encryption_mode: TestSeededEncryptionMode::Aes256,
    };

pub struct V1_9;

impl TfhersVersion for V1_9 {
    const VERSION_NUMBER: &'static str = "1.9";

    fn seed_prng(seed: u128) {
        let mut seeder = DeterministicSeeder::<DefaultRandomGenerator>::new(Seed(seed));
        let shortint_engine = ShortintEngine::new_from_seeder(&mut seeder);
        ShortintEngine::with_thread_local_mut(|local_engine| {
            let _ = std::mem::replace(local_engine, shortint_engine);
        });
    }

    fn gen_shortint_data<P: AsRef<Path>>(_base_data_dir: P) -> Vec<TestMetadata> {
        Vec::new()
    }

    fn gen_hl_data<P: AsRef<Path>>(base_data_dir: P) -> Vec<TestMetadata> {
        let dir = Self::data_dir(base_data_dir).join(HL_MODULE_NAME);
        create_dir_all(&dir).unwrap();

        // Also used to generate the OPRF test, at the end so that it does not change the other data
        let (oprf_client_key, oprf_server_key) = {
            let mut client_key = ClientKey::generate(INSECURE_TEST_META_PARAMS.convert());
            client_key.tag_mut().set_data(TRANSCIPHERING_TAG);
            set_server_key(ServerKey::new(&client_key));

            store_versioned_auxiliary(
                &client_key,
                &dir,
                &HL_COMPRESSED_SQUASHED_NOISE_ONE_TIME_PAD_FHE_SECRET_MASK_TEST.key_filename,
            );

            let mask = OneTimePadFheSecretMask::try_encrypt(
                OneTimePadPlainSecretMask::new(
                    ONE_TIME_PAD.to_vec(),
                    HL_COMPRESSED_SQUASHED_NOISE_ONE_TIME_PAD_FHE_SECRET_MASK_TEST.n_bits as usize,
                ),
                &client_key,
            )
            .unwrap();
            let compressed_mask = mask.squash_noise().unwrap().compress().unwrap();
            store_versioned_test(
                &compressed_mask,
                &dir,
                &HL_COMPRESSED_SQUASHED_NOISE_ONE_TIME_PAD_FHE_SECRET_MASK_TEST.test_filename(),
            );

            let stored_mask = mask.compress().unwrap();
            store_versioned_test(
                &stored_mask,
                &dir,
                &HL_COMPRESSED_ONE_TIME_PAD_FHE_SECRET_MASK_TEST.test_filename(),
            );

            let list = StreamCiphertextList::builder()
                .push(HL_STREAM_CIPHERTEXT_LIST_TEST.clear_values[0] as u8)
                .push(HL_STREAM_CIPHERTEXT_LIST_TEST.clear_values[1] != 0)
                .push(HL_STREAM_CIPHERTEXT_LIST_TEST.clear_values[2] as i8)
                .build(&mut OneTimePadPlainState::new(
                    OneTimePadPlainSecretMask::new(ONE_TIME_PAD.to_vec(), ONE_TIME_PAD.len() * 8),
                ))
                .unwrap();
            store_versioned_test(&list, &dir, &HL_STREAM_CIPHERTEXT_LIST_TEST.test_filename());

            // Generated last, so that the data above does not change
            let compressed_server_key = CompressedServerKey::new(&client_key);
            store_versioned_test(&compressed_server_key, &dir, OPRF_SERVER_KEY_FILENAME);

            (client_key, compressed_server_key)
        };

        // The XOF and seeded compact-list fixtures were generated in a separate run.
        Self::seed_prng(PRNG_SEED);
        {
            let seed_bytes = vec![1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16];
            let security_bits = 128;
            let max_norm_hwt = NormalizedHammingWeightBound::new(0.8).unwrap();
            let (hl_client_key, hl_xof_key_set) = CompressedXofKeySet::generate(
                INSECURE_TEST_NO_KS_RERAND_META_PARAMS.convert().into(),
                seed_bytes,
                XofDerivationMode::Aes256,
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

        // Generate seeded compact ciphertext list (no proof)
        {
            let config = tfhe::ConfigBuilder::with_custom_parameters(
                INSECURE_SMALL_TEST_PARAMS_MS_MEAN_COMPENSATION_LWE_DIM_64.convert(),
            )
            .build();
            let hl_client_key = ClientKey::generate(config);
            let hl_server_key = ServerKey::new(&hl_client_key);
            set_server_key(hl_server_key);
            let compact_pub_key = CompactPublicKey::new(&hl_client_key);

            store_versioned_auxiliary(
                &hl_client_key,
                &dir,
                &HL_SEEDED_COMPACT_LIST_TEST.key_filename,
            );
            store_versioned_auxiliary(
                &compact_pub_key,
                &dir,
                &HL_SEEDED_COMPACT_LIST_TEST.public_key_filename,
            );

            let mut builder = CompactCiphertextList::builder(&compact_pub_key);
            for (value, kind) in HL_SEEDED_COMPACT_LIST_TEST
                .clear_values
                .iter()
                .zip(HL_SEEDED_COMPACT_LIST_TEST.data_kinds.iter())
            {
                match kind {
                    DataKind::Unsigned => {
                        builder.push(*value as u8);
                    }
                    DataKind::Signed => {
                        builder.push(*value as i8);
                    }
                    DataKind::Bool => {
                        builder.push(*value != 0);
                    }
                }
            }

            let list = builder
                .build_packed_seeded(
                    &HL_SEEDED_COMPACT_LIST_TEST.seed,
                    HL_SEEDED_COMPACT_LIST_TEST.encryption_mode.convert(),
                )
                .unwrap();
            store_versioned_test(&list, &dir, &HL_SEEDED_COMPACT_LIST_TEST.test_filename());
        }

        // Generate seeded proven compact ciphertext list
        {
            let config = tfhe::ConfigBuilder::with_custom_parameters(
                INSECURE_SMALL_TEST_PARAMS_MS_MEAN_COMPENSATION_LWE_DIM_64.convert(),
            )
            .use_dedicated_compact_public_key_parameters((
                INSECURE_DEDICATED_CPK_TEST_PARAMS.convert(),
                KS_TO_SMALL_TEST_PARAMS.convert(),
            ))
            .build();
            let hl_client_key = ClientKey::generate(config);
            let hl_server_key = ServerKey::new(&hl_client_key);
            set_server_key(hl_server_key);
            let compact_pub_key = CompactPublicKey::new(&hl_client_key);
            let crs = CompactPkeCrs::from_config(config, 64).unwrap();

            store_versioned_auxiliary(
                &hl_client_key,
                &dir,
                &HL_SEEDED_PROVEN_COMPACT_LIST_TEST.key_filename,
            );
            store_versioned_auxiliary(
                &compact_pub_key,
                &dir,
                &HL_SEEDED_PROVEN_COMPACT_LIST_TEST.public_key_filename,
            );
            store_versioned_auxiliary(
                &crs,
                &dir,
                &HL_SEEDED_PROVEN_COMPACT_LIST_TEST
                    .proof_info
                    .unwrap()
                    .params_filename,
            );

            let mut proven_builder = ProvenCompactCiphertextList::builder(&compact_pub_key);
            for (value, kind) in HL_SEEDED_PROVEN_COMPACT_LIST_TEST
                .clear_values
                .iter()
                .zip(HL_SEEDED_PROVEN_COMPACT_LIST_TEST.data_kinds.iter())
            {
                match kind {
                    DataKind::Unsigned => {
                        proven_builder.push(*value as u8);
                    }
                    DataKind::Signed => {
                        proven_builder.push(*value as i8);
                    }
                    DataKind::Bool => {
                        proven_builder.push(*value != 0);
                    }
                }
            }

            let proven_list = proven_builder
                .build_with_proof_packed_seeded(
                    &crs,
                    HL_SEEDED_PROVEN_COMPACT_LIST_TEST
                        .proof_info
                        .unwrap()
                        .metadata
                        .as_bytes(),
                    ZkComputeLoad::Proof,
                    &HL_SEEDED_PROVEN_COMPACT_LIST_TEST.seed,
                    HL_SEEDED_PROVEN_COMPACT_LIST_TEST.encryption_mode.convert(),
                )
                .unwrap();

            store_versioned_test(
                &proven_list,
                &dir,
                &HL_SEEDED_PROVEN_COMPACT_LIST_TEST.test_filename(),
            );
        }

        let hl_oprf_test = HlOprfTest {
            test_filename: Cow::Borrowed(OPRF_SERVER_KEY_FILENAME),
            client_key_filename: HL_COMPRESSED_SQUASHED_NOISE_ONE_TIME_PAD_FHE_SECRET_MASK_TEST
                .key_filename
                .clone(),
            cases: gen_hl_oprf_cases(&oprf_client_key, &oprf_server_key),
        };

        vec![
            TestMetadata::HlCompressedXofKeySet(HL_COMPRESSED_XOF_KEY_SET_TEST),
            TestMetadata::HlSeededCompactCiphertextList(HL_SEEDED_COMPACT_LIST_TEST),
            TestMetadata::HlSeededCompactCiphertextList(HL_SEEDED_PROVEN_COMPACT_LIST_TEST),
            TestMetadata::HlCompressedSquashedNoiseOneTimePadFheSecretMask(
                HL_COMPRESSED_SQUASHED_NOISE_ONE_TIME_PAD_FHE_SECRET_MASK_TEST,
            ),
            TestMetadata::HlStreamCiphertextList(HL_STREAM_CIPHERTEXT_LIST_TEST),
            TestMetadata::HlCompressedOneTimePadFheSecretMask(
                HL_COMPRESSED_ONE_TIME_PAD_FHE_SECRET_MASK_TEST,
            ),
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
