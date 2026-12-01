//! Checks that the GPU verifier gives the same verdicts as the CPU verifier on proofs stored by
//! older versions of TFHE-rs.
//!
//! The current prover always uses the newest hash configuration. Only stored proofs make the GPU
//! verifier read the older configurations. The proofs come from the backward compatibility data,
//! which is stored with Git LFS: run `make pull_backward_compat_data` before this test.

use super::{CompactPkeCrs, CompactPkeProof};
use crate::{CompactPublicKey, ProvenCompactCiphertextList};
use std::path::{Path, PathBuf};
use tfhe_versionable::Unversionize;
use tfhe_zk_pok::curve_api::Bls12_446;
use tfhe_zk_pok::gpu::pke_v2::verify as gpu_verify;
use tfhe_zk_pok::proofs::pke_v2::{
    verify as cpu_verify, PkeV2SupportedHashConfig, PublicCommit, VerificationPairingMode,
};

/// The metadata that the stored proofs were made with
const STORED_METADATA: &[u8] = b"2vdrawkcab";

struct StoredProvenList {
    version_dir: &'static str,
    list_file: &'static str,
    hash_config: PkeV2SupportedHashConfig,
}

// The ZK_STORED_PROOFS_FILES list of the Makefile pulls these files: the two lists must agree.
const STORED_PROVEN_LISTS: [StoredProvenList; 3] = [
    StoredProvenList {
        version_dir: "0_11",
        list_file: "hl_proven_heterogeneous_list_zkv2.cbor",
        hash_config: PkeV2SupportedHashConfig::V0_4_0,
    },
    StoredProvenList {
        version_dir: "1_3",
        list_file: "hl_proven_heterogeneous_list_zkv2_fasthash.cbor",
        hash_config: PkeV2SupportedHashConfig::V0_7_0,
    },
    StoredProvenList {
        version_dir: "1_5",
        list_file: "hl_proven_list_zkv2_1_5.cbor",
        hash_config: PkeV2SupportedHashConfig::V0_8_0,
    },
];

fn backward_compat_data_dir() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../utils/tfhe-backward-compat-data/data")
}

fn load_versioned_cbor<T: Unversionize>(path: &Path) -> T {
    let bytes =
        std::fs::read(path).unwrap_or_else(|e| panic!("Failed to read {}: {e}", path.display()));
    assert!(
        !bytes.starts_with(b"version https://git-lfs"),
        "{} is a Git LFS pointer, run `make pull_backward_compat_data` first",
        path.display()
    );
    let versioned: T::VersionedOwned = ciborium::de::from_reader(bytes.as_slice())
        .unwrap_or_else(|e| panic!("Failed to parse {}: {e}", path.display()));
    T::unversionize(versioned)
        .unwrap_or_else(|e| panic!("Failed to unversionize {}: {e}", path.display()))
}

#[test]
fn gpu_verifier_agrees_with_cpu_verifier_on_stored_proofs() {
    let data_dir = backward_compat_data_dir();

    for stored in &STORED_PROVEN_LISTS {
        let dir = data_dir.join(stored.version_dir).join("high_level_api");

        let crs: CompactPkeCrs = load_versioned_cbor(&dir.join("zk_pke_crs.cbor"));
        let CompactPkeCrs::PkeV2(public_params) = &crs else {
            panic!("{}: expected a PkeV2 CRS", stored.version_dir);
        };

        let public_key: CompactPublicKey = load_versioned_cbor(&dir.join("public_key.cbor"));
        let public_key = public_key.into_raw_parts().0.key.key;
        let key_mask: Vec<i64> = public_key
            .get_mask()
            .as_ref()
            .iter()
            .map(|&x| x as i64)
            .collect();
        let key_body: Vec<i64> = public_key
            .get_body()
            .as_ref()
            .iter()
            .map(|&x| x as i64)
            .collect();

        let list: ProvenCompactCiphertextList = load_versioned_cbor(&dir.join(stored.list_file));
        let proved_lists = &list.inner.on_cpu().ct_list.proved_lists;
        assert!(
            !proved_lists.is_empty(),
            "{}: the stored list has no proof",
            stored.version_dir
        );

        for (ct_list, proof) in proved_lists {
            let CompactPkeProof::PkeV2(proof) = proof else {
                panic!("{}: expected a PkeV2 proof", stored.version_dir);
            };
            // Make sure that the test still covers the hash configuration of this version
            assert_eq!(
                proof.hash_config(),
                stored.hash_config,
                "{}: unexpected hash configuration in the stored proof",
                stored.version_dir
            );

            let ct_mask: Vec<i64> = ct_list
                .ct_list
                .get_mask_list()
                .as_ref()
                .iter()
                .map(|&x| x as i64)
                .collect();
            let ct_body: Vec<i64> = ct_list
                .ct_list
                .get_body_list()
                .as_ref()
                .iter()
                .map(|&x| x as i64)
                .collect();

            let mut changed_ct_body = ct_body.clone();
            changed_ct_body[0] = changed_ct_body[0].wrapping_add(1);

            let commit = |body: Vec<i64>| {
                PublicCommit::<Bls12_446>::new(
                    key_mask.clone(),
                    key_body.clone(),
                    ct_mask.clone(),
                    body,
                )
            };
            let valid_commit = commit(ct_body);
            let changed_commit = commit(changed_ct_body);

            // (case name, commit, metadata, expected verdict)
            let cases = [
                ("valid", &valid_commit, STORED_METADATA, true),
                (
                    "other metadata",
                    &valid_commit,
                    b"other metadata".as_slice(),
                    false,
                ),
                (
                    "changed ciphertext body",
                    &changed_commit,
                    STORED_METADATA,
                    false,
                ),
            ];

            for pairing_mode in [
                VerificationPairingMode::TwoSteps,
                VerificationPairingMode::Batched,
            ] {
                for (case, public_commit, metadata, expected) in cases {
                    let public = (public_params, public_commit);
                    let cpu_valid = cpu_verify(proof, public, metadata, pairing_mode).is_ok();
                    let gpu_valid = gpu_verify(proof, public, metadata, pairing_mode).is_ok();

                    assert_eq!(
                        cpu_valid, expected,
                        "{} {case} {pairing_mode:?}: unexpected CPU verdict",
                        stored.version_dir
                    );
                    assert_eq!(
                        gpu_valid, cpu_valid,
                        "{} {case} {pairing_mode:?}: the GPU verdict differs from the CPU verdict",
                        stored.version_dir
                    );
                }
            }
        }
    }
}
