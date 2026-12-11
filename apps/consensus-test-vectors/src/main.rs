use serde::Serialize;
use std::fs::{File, create_dir_all, read_to_string};
use std::io::Write;
use std::path::{Path, PathBuf};

use tfhe::core_crypto::commons::generators::DeterministicSeeder;
use tfhe::core_crypto::commons::math::random::Seed;
use tfhe::safe_serialization::{safe_deserialize, safe_serialize};
use tfhe::shortint::engine::ShortintEngine;
use tfhe::shortint::parameters::meta::ReRandomizationChoice;
use tfhe::shortint::parameters::v1_9::meta::cpu::V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
use tfhe::shortint::parameters::{
    Backend, CompactPkeZkSchemeChoice, CompressionParameters, Constraint, DedicatedPublicKeyChoice,
    Log2PFail, MetaParameters, MetaParametersFinder, NoiseSquashingChoice,
    PkeKeyswitchTargetChoice, SupportedCompactPkeZkScheme, TranscipheringParameters,
};
use tfhe::shortint::{AtomicPatternParameters, EncryptionKeyChoice};
use tfhe::{ClientKey, CompressedServerKey, ConfigBuilder, set_server_key};
use tfhe_csprng::generators::SoftwareRandomGenerator;

mod otp;

const RAND_SEED: u128 = 0x74666865;

/// Parameters used in production by the KMS and the coprocessor, with the name of the folder
/// holding their keys
const PINNED_PARAMETERS: (&str, MetaParameters) = (
    "v1_9_meta_param_cpu_2_2_ks_pbs_pke_to_small_zkv2_tuniform_2m128",
    V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128,
);

const KEYS_DIR: &str = "./keys";
const DATA_DIR: &str = "./data";

const PARAMETERS_FILE: &str = "parameters.ron";
const CLIENT_KEY_FILE: &str = "client_key.bin";
const SERVER_KEY_FILE: &str = "compressed_server_key.bin";

const SERIALIZATION_SIZE_LIMIT: u64 = 1 << 30;

/// The parameters of the keys used to generate the test vectors
#[derive(Copy, Clone, Serialize)]
struct KeyParameters {
    compute: AtomicPatternParameters,
    compression: CompressionParameters,
    transciphering: TranscipheringParameters,
}

impl KeyParameters {
    fn from_meta(meta_params: MetaParameters) -> Self {
        Self {
            compute: meta_params.compute_parameters,
            compression: meta_params
                .compression_parameters
                .expect("The meta parameters do not enable compression"),
            transciphering: meta_params
                .transciphering_parameters
                .expect("The meta parameters do not enable transciphering"),
        }
    }
}

/// Parameters of the current tfhe-rs version, selected with the same choices as the
/// [`PINNED_PARAMETERS`]
fn current_parameters() -> KeyParameters {
    let meta_params = MetaParametersFinder::new(
        Constraint::LessThanOrEqual(Log2PFail(-128.0)),
        Backend::Cpu,
    )
    .with_dedicated_compact_public_key(Some(
        DedicatedPublicKeyChoice::new()
            .with_zk_scheme(CompactPkeZkSchemeChoice::new().allow(SupportedCompactPkeZkScheme::V2))
            .with_pke_switch(PkeKeyswitchTargetChoice::new().allow(EncryptionKeyChoice::Small)),
    ))
    .with_compression(true)
    .with_noise_squashing(NoiseSquashingChoice::Yes {
        with_compression: true,
    })
    .with_re_randomization(ReRandomizationChoice::YesWithoutKeySwitch)
    .find()
    .expect("No meta parameters found for the current version");

    KeyParameters::from_meta(meta_params)
}

/// Only the keys needed by the test vectors are generated
fn generate_keys(params: KeyParameters) -> (ClientKey, CompressedServerKey) {
    let config = ConfigBuilder::with_custom_parameters(params.compute)
        .enable_compression(params.compression)
        .enable_transciphering(params.transciphering)
        .build();

    let client_key = ClientKey::generate_with_seed(config, Seed(RAND_SEED));

    let mut seeder = DeterministicSeeder::<SoftwareRandomGenerator>::new(Seed(RAND_SEED));
    let engine = ShortintEngine::new_from_seeder(&mut seeder);
    ShortintEngine::with_thread_local_mut(|local_engine| *local_engine = engine);
    let server_key = CompressedServerKey::new(&client_key);

    (client_key, server_key)
}

fn to_ron<T: Serialize>(value: &T) -> String {
    ron::ser::to_string_pretty(value, ron::ser::PrettyConfig::default()).unwrap()
}

fn pinned_keys_dir() -> PathBuf {
    Path::new(KEYS_DIR).join(PINNED_PARAMETERS.0)
}

fn store_pinned_keys() {
    let dir = pinned_keys_dir();
    create_dir_all(&dir).unwrap();

    let parameters = KeyParameters::from_meta(PINNED_PARAMETERS.1);
    let (client_key, server_key) = generate_keys(parameters);

    let mut file = File::create(dir.join(PARAMETERS_FILE)).unwrap();
    writeln!(file, "{}", to_ron(&parameters)).unwrap();

    let file = File::create(dir.join(CLIENT_KEY_FILE)).unwrap();
    safe_serialize(&client_key, file, SERIALIZATION_SIZE_LIMIT).unwrap();

    let file = File::create(dir.join(SERVER_KEY_FILE)).unwrap();
    safe_serialize(&server_key, file, SERIALIZATION_SIZE_LIMIT).unwrap();
}

fn load_pinned_keys() -> (ClientKey, CompressedServerKey) {
    let dir = pinned_keys_dir();

    let stored_parameters = read_to_string(dir.join(PARAMETERS_FILE)).unwrap_or_else(|e| {
        panic!(
            "Failed to read the keys in {}: {e}, see README.md",
            dir.display()
        )
    });
    assert_eq!(
        stored_parameters.trim_end(),
        to_ron(&KeyParameters::from_meta(PINNED_PARAMETERS.1)),
        "The keys in {} do not match the pinned parameters, see README.md",
        dir.display()
    );

    let file = File::open(dir.join(CLIENT_KEY_FILE)).unwrap();
    let client_key: ClientKey = safe_deserialize(file, SERIALIZATION_SIZE_LIMIT).unwrap();

    let file = File::open(dir.join(SERVER_KEY_FILE)).unwrap();
    let server_key: CompressedServerKey = safe_deserialize(file, SERIALIZATION_SIZE_LIMIT).unwrap();

    (client_key, server_key)
}

/// Stores the test vectors of `kind` generated with the keys of `group` (pinned or current)
fn store_test_vectors<T: Serialize>(kind: &str, group: &str, test_vectors: &T) {
    let dir = Path::new(DATA_DIR).join(kind);
    create_dir_all(&dir).unwrap();

    let mut file = File::create(dir.join(format!("{group}.ron"))).unwrap();
    writeln!(file, "{}", to_ron(test_vectors)).unwrap();
}

/// Generates all the test vectors with the keys of `group`
fn generate_test_vectors(
    group: &str,
    parameters: KeyParameters,
    client_key: &ClientKey,
    server_key: &CompressedServerKey,
) {
    set_server_key(server_key.decompress());

    store_test_vectors(
        "otp",
        group,
        &otp::generate_test_vectors(parameters, client_key),
    );
}

fn main() {
    match std::env::args().nth(1).as_deref() {
        None => {
            let (client_key, server_key) = load_pinned_keys();
            generate_test_vectors(
                "pinned",
                KeyParameters::from_meta(PINNED_PARAMETERS.1),
                &client_key,
                &server_key,
            );

            let parameters = current_parameters();
            let (client_key, server_key) = generate_keys(parameters);
            generate_test_vectors("current", parameters, &client_key, &server_key);
        }
        Some("gen-keys") => store_pinned_keys(),
        Some(arg) => panic!("Unknown argument {arg}, expected no argument or `gen-keys`"),
    }
}
