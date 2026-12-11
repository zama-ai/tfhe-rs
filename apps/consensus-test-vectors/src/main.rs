use serde::Serialize;
use std::fs::{File, create_dir_all};
use std::io::Write;
use std::path::{Path, PathBuf};

use tfhe::core_crypto::commons::generators::DeterministicSeeder;
use tfhe::core_crypto::commons::math::random::Seed;
use tfhe::safe_serialization::{safe_deserialize, safe_serialize};
use tfhe::shortint::EncryptionKeyChoice;
use tfhe::shortint::engine::ShortintEngine;
use tfhe::shortint::parameters::meta::ReRandomizationChoice;
use tfhe::shortint::parameters::v1_9::meta::cpu::V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
use tfhe::shortint::parameters::{
    Backend, CompactPkeZkSchemeChoice, Constraint, DedicatedPublicKeyChoice, Log2PFail,
    MetaParameters, MetaParametersFinder, NoiseSquashingChoice, PkeKeyswitchTargetChoice,
    SupportedCompactPkeZkScheme,
};
use tfhe::{ClientKey, CompressedServerKey, Config, set_server_key};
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

const CLIENT_KEY_FILE: &str = "client_key.bcode";
const SERVER_KEY_FILE: &str = "compressed_server_key.bcode";

const SERIALIZATION_SIZE_LIMIT: u64 = 1 << 30;

/// Removes the parameters of the keys that are not needed by the test vectors
fn restrict_to_used_keys(meta_params: MetaParameters) -> MetaParameters {
    MetaParameters {
        dedicated_compact_public_key_parameters: None,
        noise_squashing_parameters: None,
        rerand_configuration: None,
        ..meta_params
    }
}

/// Parameters of the keys of `client_key`, in the form returned by [`restrict_to_used_keys`]
fn client_key_parameters(client_key: &ClientKey) -> MetaParameters {
    let (key, _, compression_key, _, _, _, _, transciphering_key, _) =
        client_key.clone().into_raw_parts();

    MetaParameters {
        backend: Backend::Cpu,
        compute_parameters: key.parameters(),
        dedicated_compact_public_key_parameters: None,
        compression_parameters: compression_key.map(|key| key.into_raw_parts().params),
        noise_squashing_parameters: None,
        rerand_configuration: None,
        transciphering_parameters: transciphering_key.map(|key| key.params()),
    }
}

/// Parameters of the current tfhe-rs version, selected with the same choices as the
/// [`PINNED_PARAMETERS`]
fn current_parameters() -> MetaParameters {
    let meta_params =
        MetaParametersFinder::new(Constraint::LessThanOrEqual(Log2PFail(-128.0)), Backend::Cpu)
            .with_dedicated_compact_public_key(Some(
                DedicatedPublicKeyChoice::new()
                    .with_zk_scheme(
                        CompactPkeZkSchemeChoice::new().allow(SupportedCompactPkeZkScheme::V2),
                    )
                    .with_pke_switch(
                        PkeKeyswitchTargetChoice::new().allow(EncryptionKeyChoice::Small),
                    ),
            ))
            .with_compression(true)
            .with_noise_squashing(NoiseSquashingChoice::Yes {
                with_compression: true,
            })
            .with_re_randomization(ReRandomizationChoice::YesWithoutKeySwitch)
            .find()
            .expect("No meta parameters found for the current version");

    restrict_to_used_keys(meta_params)
}

fn generate_keys(meta_params: MetaParameters) -> (ClientKey, CompressedServerKey) {
    let client_key = ClientKey::generate_with_seed(Config::from(meta_params), Seed(RAND_SEED));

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

    let (client_key, server_key) = generate_keys(restrict_to_used_keys(PINNED_PARAMETERS.1));

    let file = File::create(dir.join(CLIENT_KEY_FILE)).unwrap();
    safe_serialize(&client_key, file, SERIALIZATION_SIZE_LIMIT).unwrap();

    let file = File::create(dir.join(SERVER_KEY_FILE)).unwrap();
    safe_serialize(&server_key, file, SERIALIZATION_SIZE_LIMIT).unwrap();
}

fn load_pinned_keys() -> (ClientKey, CompressedServerKey) {
    let dir = pinned_keys_dir();

    let file = File::open(dir.join(CLIENT_KEY_FILE)).unwrap_or_else(|e| {
        panic!(
            "Failed to open the keys in {}: {e}, see README.md",
            dir.display()
        )
    });
    let client_key: ClientKey = safe_deserialize(file, SERIALIZATION_SIZE_LIMIT).unwrap();

    assert_eq!(
        client_key_parameters(&client_key),
        restrict_to_used_keys(PINNED_PARAMETERS.1),
        "The keys in {} do not match the pinned parameters, see README.md",
        dir.display()
    );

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
fn generate_test_vectors(group: &str, client_key: &ClientKey, server_key: &CompressedServerKey) {
    let parameters = client_key_parameters(client_key);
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
            generate_test_vectors("pinned", &client_key, &server_key);

            let (client_key, server_key) = generate_keys(current_parameters());
            generate_test_vectors("current", &client_key, &server_key);
        }
        Some("gen-keys") => store_pinned_keys(),
        Some(arg) => panic!("Unknown argument {arg}, expected no argument or `gen-keys`"),
    }
}
