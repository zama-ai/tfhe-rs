//! Stress tests comparing GPU and CPU prove/verify for PKE v2.
//!
//! These tests mirror the `test_pke()` function in `proofs/pke_v2/mod.rs`,
//! running GPU prove/verify alongside CPU to verify that:
//!   - Serialized proofs are byte-identical between CPU and GPU.
//!   - CPU and GPU verifiers agree on accept/reject for every input.
//!   - Three directions are covered: GPU-prove→CPU-verify, GPU-prove→GPU-verify, and
//!     CPU-prove→GPU-verify.
//!
//! Each test iterates over 3 CRS variants (original, compressed, not-compressed)
//! × 32 combinations of valid/invalid inputs (e1, e2, r, m, metadata) × 2 compute
//! loads (Proof, Verify) × the hash configs given to the round × 2 pairing modes
//! (TwoSteps, Batched). `test_pke_v2_gpu_cpu_equivalence` gives all the hash configs.
//! `test_pke_v2_long_run` gives only the default hash config, because the hash config does
//! not depend on the seed.

#![allow(non_snake_case)]

use crate::curve_api::bls12_446::{G1, G2};
use crate::curve_api::Bls12_446;
use crate::gpu::pke_v2 as gpu_pke_v2;
use crate::proofs::pke_v2::{PkeV2SupportedHashConfig, VerificationPairingMode};
use crate::proofs::test::*;
use crate::proofs::{pke_v2, ComputeLoad, ProofSanityCheckMode};
use rand::rngs::StdRng;
use rand::{thread_rng, Rng, SeedableRng};

type Curve = Bls12_446;

const NB_ZK_PKE_V2_EQ_ROUNDS: usize = 20;
const NB_ZK_PKE_V2_EQ_ROUNDS_MINIMAL: usize = 3;

fn get_zk_long_run_rounds() -> usize {
    if let Ok(val) = std::env::var("TFHE_RS_ZK_GPU_LONGRUN_ROUNDS") {
        return val.parse::<usize>().unwrap_or_else(|e| {
            panic!("TFHE_RS_ZK_GPU_LONGRUN_ROUNDS={val:?} is not a valid usize: {e}")
        });
    }

    if is_minimal_sweep() {
        NB_ZK_PKE_V2_EQ_ROUNDS_MINIMAL
    } else {
        NB_ZK_PKE_V2_EQ_ROUNDS
    }
}

fn is_minimal_sweep() -> bool {
    match std::env::var("TFHE_RS_TEST_LONG_TESTS_MINIMAL") {
        Ok(val) if val.to_uppercase() == "TRUE" => true,
        Ok(val) => {
            panic!("TFHE_RS_TEST_LONG_TESTS_MINIMAL={val:?} is not valid, expected \"TRUE\"")
        }
        Err(_) => false,
    }
}

fn get_zk_long_run_base_seed() -> u64 {
    if let Ok(val) = std::env::var("TFHE_RS_LONGRUN_TESTS_SEED") {
        if let Ok(s) = val.parse::<u128>() {
            return s as u64;
        }
    }
    thread_rng().gen()
}

/// Exhaustive GPU-vs-CPU equivalence test for PKE v2.
///
///   - Uses `PKEV2_TEST_PARAMS` and `pke_v2::*` functions.
///   - Seed bytes are little-endian (`to_le_bytes`) per v2 convention.
///   - Verify takes a `VerificationPairingMode`; we test both `TwoSteps` and `Batched` and assert
///     they agree.
fn run_pke_v2_gpu_cpu_equivalence_round(seed: u64, hash_configs: &[PkeV2SupportedHashConfig]) {
    let params = crate::proofs::pke_v2::tests::PKEV2_TEST_PARAMS;
    let PkeTestParameters {
        d,
        k,
        B,
        q,
        t,
        msbs_zero_padding_bit_count,
    } = params;

    let rng = &mut StdRng::seed_from_u64(seed);

    let testcase = PkeTestcase::gen(rng, params);
    let ct = testcase.encrypt(params);

    // Independent witnesses for rejection testing. The values are
    // in-range (same distribution as `testcase`), but they are the *wrong*
    // witnesses for `ct` — proving with them produces a proof that does not
    // satisfy the ciphertext-witness relation, so verification must reject.
    let invalid_testcase = PkeTestcase::gen(rng, params);

    // CRS k > message count k exercises the path where the CRS is larger
    // than strictly needed, as happens in production
    let crs_k = k + 1 + (rng.gen::<usize>() % (d - k));

    // Same three CRS variants as in `test_pke()`: original, round-tripped
    // through compressed serde, and round-tripped through uncompressed serde.
    let original_public_param =
        pke_v2::crs_gen::<Curve>(d, crs_k, B, q, t, msbs_zero_padding_bit_count, rng);
    let public_param_that_was_compressed =
        serialize_then_deserialize(&original_public_param, Compress::Yes).unwrap();
    let public_param_that_was_not_compressed =
        serialize_then_deserialize(&original_public_param, Compress::No).unwrap();

    // Sweep all combinations: 3 CRS variants × 32 invalid-witness flags
    let cases: Vec<_> = if is_minimal_sweep() {
        [
            (false, false, false, false, false),
            (true, false, false, false, false),
        ]
        .into_iter()
        .map(|(r, e1, e2, m, metadata)| {
            (
                public_param_that_was_compressed.clone(),
                r,
                e1,
                e2,
                m,
                metadata,
            )
        })
        .collect()
    } else {
        itertools::iproduct!(
            [
                original_public_param,
                public_param_that_was_compressed,
                public_param_that_was_not_compressed
            ],
            [false, true], // r
            [false, true], // e1
            [false, true], // e2
            [false, true], // m
            [false, true]  // metadata
        )
        .collect()
    };

    for (
        public_param,
        use_invalid_r,
        use_invalid_e1,
        use_invalid_e2,
        use_invalid_m,
        use_invalid_metadata,
    ) in cases
    {
        let (public_commit, private_commit) = pke_v2::commit(
            testcase.a.clone(),
            testcase.b.clone(),
            ct.c1.clone(),
            ct.c2.clone(),
            (if use_invalid_r {
                &invalid_testcase.r
            } else {
                &testcase.r
            })
            .clone(),
            (if use_invalid_e1 {
                &invalid_testcase.e1
            } else {
                &testcase.e1
            })
            .clone(),
            (if use_invalid_m {
                &invalid_testcase.m
            } else {
                &testcase.m
            })
            .clone(),
            (if use_invalid_e2 {
                &invalid_testcase.e2
            } else {
                &testcase.e2
            })
            .clone(),
            &public_param,
        );

        // ComputeLoad::Proof shifts work to the prover; ComputeLoad::Verify
        // shifts it to the verifier. Both must yield identical results.
        for load in [ComputeLoad::Proof, ComputeLoad::Verify] {
            for &hash_config in hash_configs {
                // v2 convention: seed bytes are little-endian (to_le_bytes).
                let cpu_proof = pke_v2::prove_impl(
                    (&public_param, &public_commit),
                    &private_commit,
                    &testcase.metadata,
                    load,
                    &seed.to_le_bytes(),
                    hash_config,
                    ProofSanityCheckMode::Panic,
                );

                let gpu_proof = gpu_pke_v2::prove_impl(
                    (&public_param, &public_commit),
                    &private_commit,
                    &testcase.metadata,
                    load,
                    &seed.to_le_bytes(),
                    hash_config,
                    ProofSanityCheckMode::Panic,
                );

                // GPU MSM is exact integer arithmetic, so the serialized proofs
                // must be byte-for-byte identical
                assert_eq!(
                    bincode::serialize(&cpu_proof).unwrap(),
                    bincode::serialize(&gpu_proof).unwrap(),
                    "v2 proof mismatch: seed={seed:#x}, load={load}, \
                     hash_config={hash_config:?}, invalid_r={use_invalid_r}, \
                     invalid_e1={use_invalid_e1}, invalid_e2={use_invalid_e2}, \
                     invalid_m={use_invalid_m}",
                );

                // When invalid metadata is used at verification time (but not at
                // proving time), the proof is valid but Fiat-Shamir binding fails
                let verify_metadata = if use_invalid_metadata {
                    &invalid_testcase.metadata
                } else {
                    &testcase.metadata
                };

                let should_fail = use_invalid_e1
                    || use_invalid_e2
                    || use_invalid_r
                    || use_invalid_m
                    || use_invalid_metadata;

                // v2 supports two pairing strategies for verification:
                //   - TwoSteps: two independent pairing checks
                //   - Batched: single batched pairing check (faster but same result)
                // Both must agree with each other and with the CPU verifier.
                for pairing_mode in [
                    VerificationPairingMode::TwoSteps,
                    VerificationPairingMode::Batched,
                ] {
                    // --- Verify GPU proof on CPU ---
                    let cpu_verify_result = pke_v2::verify(
                        &gpu_proof,
                        (&public_param, &public_commit),
                        verify_metadata,
                        pairing_mode,
                    );
                    assert_eq!(
                        cpu_verify_result.is_err(),
                        should_fail,
                        "v2 CPU verify mismatch: seed={seed:#x}, load={load}, \
                         hash_config={hash_config:?}, mode={pairing_mode:?}, \
                         should_fail={should_fail}",
                    );

                    // --- Verify GPU proof on GPU ---
                    let gpu_verify_result = gpu_pke_v2::verify(
                        &gpu_proof,
                        (&public_param, &public_commit),
                        verify_metadata,
                        pairing_mode,
                    );
                    assert_eq!(
                        gpu_verify_result.is_err(),
                        should_fail,
                        "v2 GPU verify mismatch: seed={seed:#x}, load={load}, \
                         hash_config={hash_config:?}, mode={pairing_mode:?}, \
                         should_fail={should_fail}",
                    );

                    assert_eq!(
                        cpu_verify_result, gpu_verify_result,
                        "v2 CPU/GPU verify disagree: seed={seed:#x}, load={load}, \
                         hash_config={hash_config:?}, mode={pairing_mode:?}",
                    );

                    // --- Cross-direction: GPU verify of CPU-produced proof ---
                    // Although proofs are byte-identical, this exercises
                    // gpu_pke_v2::verify with a proof object constructed entirely
                    // on the CPU side, ensuring the GPU verifier does not depend
                    // on any GPU-side proof metadata.
                    let gpu_verify_cpu_proof = gpu_pke_v2::verify(
                        &cpu_proof,
                        (&public_param, &public_commit),
                        verify_metadata,
                        pairing_mode,
                    );
                    assert_eq!(
                        gpu_verify_cpu_proof, cpu_verify_result,
                        "v2 GPU-verify-of-CPU-proof disagrees with CPU-verify: \
                         seed={seed:#x}, load={load}, hash_config={hash_config:?}, \
                         mode={pairing_mode:?}",
                    );
                }
            }
        }
    }
}

#[test]
fn test_pke_v2_gpu_cpu_equivalence() {
    let seed: u64 = get_zk_long_run_base_seed();
    println!("test_pke_v2_gpu_cpu_equivalence seed: {seed:#x}");
    run_pke_v2_gpu_cpu_equivalence_round(
        seed,
        &[
            PkeV2SupportedHashConfig::V0_4_0,
            PkeV2SupportedHashConfig::V0_7_0,
            PkeV2SupportedHashConfig::V0_8_0,
        ],
    );
}

#[test]
fn test_pke_v2_long_run() {
    let base_seed = get_zk_long_run_base_seed();
    let rounds = get_zk_long_run_rounds();

    println!("test_pke_v2_long_run: base_seed={base_seed:#x}, rounds={rounds}");

    // Derive better quality per-round seeds from the base seed.
    let mut seed_rng = StdRng::seed_from_u64(base_seed);
    for round in 0..rounds {
        let round_seed: u64 = seed_rng.gen();
        println!("  round {round}/{rounds}: seed={round_seed:#x}");
        run_pke_v2_gpu_cpu_equivalence_round(round_seed, &[PkeV2SupportedHashConfig::default()]);
    }
}

#[test]
fn test_pke_v2_gpu_verify_rejects_identity_commitment() {
    let params = crate::proofs::pke_v2::tests::PKEV2_TEST_PARAMS;
    let PkeTestParameters {
        d,
        k,
        B,
        q,
        t,
        msbs_zero_padding_bit_count,
    } = params;

    let seed: u64 = thread_rng().gen();
    println!("test_pke_v2_gpu_verify_rejects_identity_commitment seed: {seed:#x}");
    let rng = &mut StdRng::seed_from_u64(seed);

    let testcase = PkeTestcase::gen(rng, params);
    let ct = testcase.encrypt(params);

    // A CRS with k_max = k, and a CRS with k_max > k as in the CPU test `test_proof_usable`
    let crs_k_values = [k, k + 1 + (rng.gen::<usize>() % (d - k))];

    let set_identity: [fn(&mut pke_v2::Proof<Curve>); 11] = [
        |proof| proof.C_hat_bin = G2::ZERO,
        |proof| proof.C_hat_e = G2::ZERO,
        |proof| proof.C_hat_t = G2::ZERO,
        |proof| proof.C_R = G1::ZERO,
        |proof| proof.C_r_tilde = G1::ZERO,
        |proof| proof.C_e = G1::ZERO,
        |proof| proof.C_y = G1::ZERO,
        |proof| proof.C_h1 = G1::ZERO,
        |proof| proof.C_h2 = G1::ZERO,
        |proof| proof.pi = G1::ZERO,
        |proof| proof.pi_kzg = G1::ZERO,
    ];
    let set_compute_load_identity: [fn(&mut pke_v2::ComputeLoadProofFields<Curve>); 2] = [
        |fields| fields.C_hat_h3 = G2::ZERO,
        |fields| fields.C_hat_w = G2::ZERO,
    ];

    for crs_k in crs_k_values {
        let public_param =
            pke_v2::crs_gen::<Curve>(d, crs_k, B, q, t, msbs_zero_padding_bit_count, rng);
        let (public_commit, private_commit) = pke_v2::commit(
            testcase.a.clone(),
            testcase.b.clone(),
            ct.c1.clone(),
            ct.c2.clone(),
            testcase.r.clone(),
            testcase.e1.clone(),
            testcase.m.clone(),
            testcase.e2.clone(),
            &public_param,
        );

        for load in [ComputeLoad::Proof, ComputeLoad::Verify] {
            let valid_proof = gpu_pke_v2::prove(
                (&public_param, &public_commit),
                &private_commit,
                &testcase.metadata,
                load,
                &seed.to_le_bytes(),
            );

            let assert_verify = |proof: &pke_v2::Proof<Curve>, should_fail: bool| {
                for pairing_mode in [
                    VerificationPairingMode::TwoSteps,
                    VerificationPairingMode::Batched,
                ] {
                    let public = (&public_param, &public_commit);
                    let cpu_result =
                        pke_v2::verify(proof, public, &testcase.metadata, pairing_mode);
                    let gpu_result =
                        gpu_pke_v2::verify(proof, public, &testcase.metadata, pairing_mode);
                    assert_eq!(
                        cpu_result.is_err(),
                        should_fail,
                        "CPU verify: crs_k={crs_k}, load={load}, mode={pairing_mode:?}"
                    );
                    assert_eq!(
                        gpu_result.is_err(),
                        should_fail,
                        "GPU verify: crs_k={crs_k}, load={load}, mode={pairing_mode:?}"
                    );
                }
            };

            assert_verify(&valid_proof, false);

            for set in set_identity {
                let mut proof = valid_proof.clone();
                set(&mut proof);
                assert_verify(&proof, true);
            }

            // Only ComputeLoad::Proof proofs contain the compute load fields. Check it, so that the
            // loop below cannot skip its cases without notice.
            assert_eq!(
                valid_proof.compute_load_proof_fields.is_some(),
                load == ComputeLoad::Proof,
                "crs_k={crs_k}, load={load}"
            );

            for set in set_compute_load_identity {
                let mut proof = valid_proof.clone();
                // Only ComputeLoad::Proof proofs contain these fields.
                if let Some(fields) = proof.compute_load_proof_fields.as_mut() {
                    set(fields);
                    assert_verify(&proof, true);
                }
            }
        }
    }
}
