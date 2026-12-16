use super::shortint::load_params;
use crate::{load_and_unversionize, load_client_key, TestedModule};
use std::num::NonZeroU64;
use std::path::Path;
#[cfg(feature = "zk-pok")]
use tfhe::integer::parameters::DynamicDistribution;
use tfhe::prelude::*;
#[cfg(feature = "zk-pok")]
use tfhe::shortint::parameters::{
    CompactCiphertextListExpansionKind, CompactPublicKeyEncryptionParameters,
};
#[cfg(feature = "zk-pok")]
use tfhe::shortint::prelude::LweDimension;
use tfhe::shortint::{CarryModulus, CiphertextModulus, MessageModulus};
use tfhe::transciphering::{
    AesPlainKey, AesPlainState, KreyviumPlainKey, KreyviumPlainState, OneTimePadPlainSecretMask,
    OneTimePadPlainState,
};
use tfhe::xof_key_set::CompressedXofKeySet;
#[cfg(feature = "zk-pok")]
use tfhe::zk::new_compact_pke_crs_conformance_params;
#[cfg(feature = "zk-pok")]
use tfhe::zk::CompactPkeCrs;
#[cfg(feature = "zk-pok")]
use tfhe::ProvenCompactCiphertextList;
use tfhe::{
    set_server_key, AesFheKey, ClientKey, CompactCiphertextList, CompactCiphertextListBuilder,
    CompactPublicKey, CompressedCiphertextList, CompressedCiphertextListBuilder,
    CompressedCompactPublicKey, CompressedFheBool, CompressedFheInt8, CompressedFheUint8,
    CompressedKVStore, CompressedOneTimePadFheSecretMask, CompressedServerKey,
    CompressedSquashedNoiseCiphertextList, CompressedSquashedNoiseCiphertextListBuilder,
    CompressedSquashedNoiseOneTimePadFheSecretMask, FheBool, FheInt32, FheInt8, FheUint16,
    FheUint32, FheUint64, FheUint8, HlStreamCipher, HlTranscipherer, KreyviumFheKey,
    OneTimePadFheSecretMask, OprfVersion, RangeForRandom, ReRandomizationContext,
    ReRandomizationMode, ReRandomizationSupport, Seed, SeededEncryptionMode, ServerKey,
    SquashedNoiseFheBool, SquashedNoiseFheInt, SquashedNoiseFheUint, StreamCiphertext,
    StreamCiphertextList, TranscipherSession, VersionedOprfSeed,
};
use tfhe_backward_compat_data::load::{
    load_versioned_auxiliary, DataFormat, TestFailure, TestResult, TestSuccess,
};
use tfhe_backward_compat_data::{
    hl_oprf_outputs_digest, DataKind, HlAesFheKeyTest, HlBoolCiphertextTest, HlCiphertextTest,
    HlClientKeyTest, HlCompressedKVStoreTest, HlCompressedOneTimePadFheSecretMaskTest,
    HlCompressedSquashedNoiseCiphertextListTest,
    HlCompressedSquashedNoiseOneTimePadFheSecretMaskTest, HlCompressedXofKeySetTest,
    HlHeterogeneousCiphertextListTest, HlKreyviumFheKeyTest, HlOneTimePadFheSecretMaskTest,
    HlOprfOperation, HlOprfTest, HlPublicKeyTest, HlSeededCompactCiphertextListTest,
    HlServerKeyTest, HlSignedCiphertextTest, HlSquashedNoiseBoolCiphertextTest,
    HlSquashedNoiseSignedCiphertextTest, HlSquashedNoiseUnsignedCiphertextTest,
    HlStreamCiphertextListTest, HlStreamCiphertextTest, TestMetadata, TestType, TestWithClientKey,
    Testcase, ZkPkePublicParamsTest, ZkProofAuxiliaryInfo,
};
use tfhe_versionable::Unversionize;

/// Test HL ciphertext: loads the ciphertext and compare the decrypted value to the one in the
/// metadata.
pub fn test_hl_ciphertext(
    dir: &Path,
    test: &HlCiphertextTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let server_key = key.generate_server_key();
    set_server_key(server_key);

    let ct = if test.compressed {
        let compressed: CompressedFheUint8 = load_and_unversionize(dir, test, format)?;
        compressed.decompress()
    } else {
        load_and_unversionize(dir, test, format)?
    };

    let clear: u8 = ct.decrypt(&key);

    if clear != (test.clear_value as u8) {
        Err(test.failure(
            format!(
                "Invalid {} decrypted cleartext:\n Expected :\n{:?}\nGot:\n{:?}",
                format, clear, test.clear_value
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL signed ciphertext: loads the ciphertext and compare the decrypted value to the one in
/// the metadata.
pub fn test_hl_signed_ciphertext(
    dir: &Path,
    test: &HlSignedCiphertextTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let server_key = key.generate_server_key();
    set_server_key(server_key);

    let ct = if test.compressed {
        let compressed: CompressedFheInt8 = load_and_unversionize(dir, test, format)?;
        compressed.decompress()
    } else {
        load_and_unversionize(dir, test, format)?
    };

    let clear: i8 = ct.decrypt(&key);

    if clear != (test.clear_value as i8) {
        Err(test.failure(
            format!(
                "Invalid {} decrypted cleartext:\n Expected :\n{:?}\nGot:\n{:?}",
                format, clear, test.clear_value
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL bool ciphertext: loads the ciphertext and compare the decrypted value to the one in the
/// metadata.
pub fn test_hl_bool_ciphertext(
    dir: &Path,
    test: &HlBoolCiphertextTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let server_key = key.generate_server_key();
    set_server_key(server_key);

    let ct = if test.compressed {
        let compressed: CompressedFheBool = load_and_unversionize(dir, test, format)?;
        compressed.decompress()
    } else {
        load_and_unversionize(dir, test, format)?
    };

    let clear = ct.decrypt(&key);

    if clear != test.clear_value {
        Err(test.failure(
            format!(
                "Invalid {} decrypted cleartext:\n Expected :\n{:?}\nGot:\n{:?}",
                format, clear, test.clear_value
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test Zk Public params
pub fn test_zk_params(
    dir: &Path,
    test: &ZkPkePublicParamsTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    #[cfg(feature = "zk-pok")]
    {
        let loaded_crs: CompactPkeCrs = load_and_unversionize(dir, test, format)?;
        let modulus = (test.plaintext_modulus / 2).isqrt();
        let pke_params = CompactPublicKeyEncryptionParameters {
            encryption_lwe_dimension: LweDimension(test.lwe_dimension),
            encryption_noise_distribution: DynamicDistribution::new_t_uniform(
                test.noise_bound as u32,
            ),
            message_modulus: MessageModulus(modulus as u64),
            carry_modulus: CarryModulus(modulus as u64),
            ciphertext_modulus: CiphertextModulus::try_new(test.ciphertext_modulus).unwrap(),
            expansion_kind: CompactCiphertextListExpansionKind::RequiresCasting,
            zk_scheme: loaded_crs.scheme_version().into(),
        };
        let conformance_params =
            new_compact_pke_crs_conformance_params(pke_params, loaded_crs.max_num_messages())
                .unwrap();

        loaded_crs.is_conformant(&conformance_params);
    }

    #[cfg(not(feature = "zk-pok"))]
    let _ = dir;

    Ok(test.success(format))
}

/// Test HL ciphertext list: loads the ciphertext list and compare the decrypted values to the ones
///  in the metadata.
pub fn test_hl_heterogeneous_ciphertext_list(
    dir: &Path,
    test: &HlHeterogeneousCiphertextListTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let server_key = key.generate_server_key();
    set_server_key(server_key);

    if test.compressed {
        let list: CompressedCiphertextList = load_and_unversionize(dir, test, format)?;
        test_hl_heterogeneous_ciphertext_list_elements(list, &key, test)
    } else if let Some(zk_info) = &test.proof_info {
        #[cfg(feature = "zk-pok")]
        {
            let crs_file = dir.join(&*zk_info.params_filename);
            let crs = CompactPkeCrs::unversionize(
                load_versioned_auxiliary(crs_file).map_err(|e| test.failure(e, format))?,
            )
            .map_err(|e| test.failure(e, format))?;

            let pubkey_file = dir.join(&*zk_info.public_key_filename);
            let pubkey = CompactPublicKey::unversionize(
                load_versioned_auxiliary(pubkey_file).map_err(|e| test.failure(e, format))?,
            )
            .map_err(|e| test.failure(e, format))?;

            let list: ProvenCompactCiphertextList = load_and_unversionize(dir, test, format)?;
            test_hl_heterogeneous_ciphertext_list_elements(
                list.verify_and_expand(&crs, &pubkey, zk_info.metadata.as_bytes())
                    .map_err(|msg| test.failure(msg, format))?,
                &key,
                test,
            )
        }
        #[cfg(not(feature = "zk-pok"))]
        {
            let _ = zk_info;
            Ok(())
        }
    } else {
        let list: CompactCiphertextList = load_and_unversionize(dir, test, format)?;
        test_hl_heterogeneous_ciphertext_list_elements(
            list.expand().map_err(|msg| test.failure(msg, format))?,
            &key,
            test,
        )
    }
    .map(|_| test.success(format))
    .map_err(|msg| test.failure(msg, format))
}

pub fn test_hl_heterogeneous_ciphertext_list_elements<CtList: CiphertextList>(
    list: CtList,
    key: &ClientKey,
    test: &HlHeterogeneousCiphertextListTest,
) -> Result<(), String> {
    verify_expanded_values(&list, &test.clear_values, &test.data_kinds, key)
}

fn verify_expanded_values<CtList>(
    list: &CtList,
    clear_values: &[i64],
    data_kinds: &[DataKind],
    key: &ClientKey,
) -> Result<(), String>
where
    CtList: CiphertextList,
{
    if clear_values.len() != data_kinds.len() {
        return Err(format!(
            "Number of clear values ({}) is not the same as the number of data kind ({})",
            clear_values.len(),
            data_kinds.len(),
        ));
    }

    if clear_values.len() != list.len() {
        return Err(format!(
            "Number of clear values ({}) is not the same as the number of values in the expander({})",
            clear_values.len(),
            list.len(),
        ));
    }

    for (idx, (value, kind)) in clear_values.iter().zip(data_kinds.iter()).enumerate() {
        match kind {
            DataKind::Bool => {
                let ct: FheBool = list
                    .get(idx)
                    .map_err(|e| format!("Failed to get bool at index {idx}: {e}"))?
                    .ok_or_else(|| format!("No value at index {idx}"))?;
                let clear = ct.decrypt(key);
                if clear != (*value != 0) {
                    return Err(format!(
                        "Invalid decrypted bool at index {idx}: expected {:?}, got {clear:?}",
                        *value != 0
                    ));
                }
            }
            DataKind::Signed => {
                let ct: FheInt8 = list
                    .get(idx)
                    .map_err(|e| format!("Failed to get signed at index {idx}: {e}"))?
                    .ok_or_else(|| format!("No value at index {idx}"))?;
                let clear: i8 = ct.decrypt(key);
                if clear != *value as i8 {
                    return Err(format!(
                        "Invalid decrypted signed at index {idx}: expected {:?}, got {clear:?}",
                        *value as i8
                    ));
                }
            }
            DataKind::Unsigned => {
                let ct: FheUint8 = list
                    .get(idx)
                    .map_err(|e| format!("Failed to get unsigned at index {idx}: {e}"))?
                    .ok_or_else(|| format!("No value at index {idx}"))?;
                let clear: u8 = ct.decrypt(key);
                if clear != *value as u8 {
                    return Err(format!(
                        "Invalid decrypted unsigned at index {idx}: expected {:?}, got {clear:?}",
                        *value as u8
                    ));
                }
            }
        }
    }
    Ok(())
}

/// Shared core for seeded compact ciphertext list backward compat tests.
/// When `zk_proof_info` is `Some`, operates in ZK (proven) mode; otherwise plain mode.
#[allow(clippy::too_many_arguments)]
fn test_hl_seeded_compact_list_core<T: TestWithClientKey>(
    dir: &Path,
    test: &T,
    format: DataFormat,
    public_key_filename: &str,
    clear_values: &[i64],
    data_kinds: &[DataKind],
    seed: &[u8],
    zk_proof_info: Option<&ZkProofAuxiliaryInfo>,
) -> Result<TestSuccess, TestFailure> {
    #[cfg(not(feature = "zk-pok"))]
    if zk_proof_info.is_some() {
        return Ok(test.success(format));
    }

    let key: ClientKey = load_client_key(dir, test, format)?;

    let server_key = key.generate_server_key();
    set_server_key(server_key);

    let pubkey_file = dir.join(public_key_filename);
    let pubkey = CompactPublicKey::unversionize(
        load_versioned_auxiliary(pubkey_file).map_err(|e| test.failure(e, format))?,
    )
    .map_err(|e| test.failure(e, format))?;

    let mut builder = CompactCiphertextList::builder(&pubkey);
    for (value, kind) in clear_values.iter().zip(data_kinds.iter()) {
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

    if let Some(_proof_info) = zk_proof_info {
        #[cfg(feature = "zk-pok")]
        {
            use tfhe::zk::ZkComputeLoad;

            let crs_file = dir.join(&*_proof_info.params_filename);
            let crs = CompactPkeCrs::unversionize(
                load_versioned_auxiliary(crs_file).map_err(|e| test.failure(e, format))?,
            )
            .map_err(|e| test.failure(e, format))?;

            let pregenerated: ProvenCompactCiphertextList =
                load_and_unversionize(dir, test, format)?;

            let rebuilt = builder
                .build_with_proof_packed_seeded(
                    &crs,
                    _proof_info.metadata.as_bytes(),
                    ZkComputeLoad::Proof,
                    seed,
                    SeededEncryptionMode::Aes256,
                )
                .map_err(|e| test.failure(e, format))?;

            if pregenerated != rebuilt {
                return Err(test.failure(
                    "Seeded proven compact list rebuilt from values/seed does not match pregenerated",
                    format,
                ));
            }

            let expanded = pregenerated
                .verify_and_expand(&crs, &pubkey, _proof_info.metadata.as_bytes())
                .map_err(|e| test.failure(e, format))?;
            verify_expanded_values(&expanded, clear_values, data_kinds, &key)
                .map_err(|e| test.failure(e, format))?;
        }
    } else {
        let pregenerated: CompactCiphertextList = load_and_unversionize(dir, test, format)?;

        let rebuilt = builder
            .build_packed_seeded(seed, SeededEncryptionMode::Aes256)
            .unwrap();

        if pregenerated != rebuilt {
            return Err(test.failure(
                "Seeded compact list rebuilt from values/seed does not match pregenerated",
                format,
            ));
        }

        let expanded = pregenerated.expand().map_err(|e| test.failure(e, format))?;
        verify_expanded_values(&expanded, clear_values, data_kinds, &key)
            .map_err(|e| test.failure(e, format))?;
    }

    Ok(test.success(format))
}

/// Test seeded compact ciphertext list: loads pregenerated list, rebuilds from
/// stored values/seed, asserts they match via PartialEq.
pub fn test_hl_seeded_compact_ciphertext_list(
    dir: &Path,
    test: &HlSeededCompactCiphertextListTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    test_hl_seeded_compact_list_core(
        dir,
        test,
        format,
        &test.public_key_filename,
        &test.clear_values,
        &test.data_kinds,
        &test.seed,
        test.proof_info.as_ref(),
    )
}

/// Test HL client key: loads the key and checks the parameters using the values stored in
/// the test metadata.
pub fn test_hl_clientkey(
    dir: &Path,
    test: &HlClientKeyTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let test_params = load_params(&test.parameters);

    let key: ClientKey = load_and_unversionize(dir, test, format)?;
    let key_params = key.computation_parameters();

    if test_params != key_params {
        Err(test.failure(
            format!(
                "Invalid {format} parameters:\n Expected :\n{test_params:?}\nGot:\n{key_params:?}",
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL public key: encrypt a number with the pubkey and tries to decrypt it using
/// the associated client key.
pub fn test_hl_pubkey(
    dir: &Path,
    test: &HlPublicKeyTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let value = 113u8;

    let public_key = if test.compressed {
        let compressed: CompressedCompactPublicKey = load_and_unversionize(dir, test, format)?;
        compressed.decompress()
    } else {
        load_and_unversionize(dir, test, format)?
    };
    set_server_key(client_key.generate_server_key());

    let ct_list = CompactCiphertextList::builder(&public_key)
        .push(value)
        .build();
    let encrypted: FheUint8 = ct_list.expand().unwrap().get(0).unwrap().unwrap();

    let decrypted: u8 = encrypted.decrypt(&client_key);

    if decrypted != value {
        Err(test.failure(
            format!(
                "Failed to decrypt value encrypted with public key, got {decrypted} expected {value}",
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

enum CPKWithReRandMode<'a> {
    /// Used for legacy test which interpreted the presence of CPK as making rerand test necessary
    ExpectsLegacyReRand(&'a CompactPublicKey),
    /// Use for other cases, the rerand support is checked
    NoLegacyReRandExpectation(&'a CompactPublicKey),
}

/// Shared feature-testing logic for server keys: computation, re-randomization, noise squashing,
/// compression, and compressed noise-squashed lists.
fn test_hl_key_features(
    client_key: &ClientKey,
    server_key: ServerKey,
    compact_public_key: Option<CPKWithReRandMode<'_>>,
    test: &impl TestType,
    format: DataFormat,
) -> Result<(), TestFailure> {
    set_server_key(server_key.clone());

    let rerand_support = ServerKey::current_server_key_re_randomization_support().map_err(|e| {
        test.failure(
            format!("Test encountered an error while querying rerand support: {e}"),
            format,
        )
    })?;

    // Legacy tests for rerand were deriving needing rerandomization capability from the presence of
    // a CompactPublicKey, this is now captured by the rerand mode to indicate whether it was such
    // a legacy test, the order of the tests is important here
    if matches!(
        compact_public_key,
        Some(CPKWithReRandMode::ExpectsLegacyReRand(_))
    ) {
        // Nested ifs to capture the original logic
        if !matches!(
            rerand_support,
            ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch
        ) {
            return Err(test.failure(
                "Test requires legacy rerand support but ServerKey does not have it".to_string(),
                format,
            ));
        }
    }

    // Remove the rerand mode check to keep logic simpler moving forward
    let compact_public_key = compact_public_key.map(|pk| match pk {
        CPKWithReRandMode::ExpectsLegacyReRand(compact_public_key) => compact_public_key,
        CPKWithReRandMode::NoLegacyReRandExpectation(compact_public_key) => compact_public_key,
    });

    let clear_a = 278120u32;
    let clear_b = 839412u32;

    let (mut a, mut b) = match compact_public_key {
        Some(pk) => {
            let compact_list = CompactCiphertextListBuilder::new(pk)
                .push(clear_a)
                .push(clear_b)
                .build_packed();

            let expanded = compact_list
                .expand()
                .map_err(|e| test.failure(format!("Failed to expand: {e}"), format))?;
            let a: FheUint32 = expanded.get(0).unwrap().unwrap();
            let b: FheUint32 = expanded.get(1).unwrap().unwrap();
            (a, b)
        }
        None => {
            let a = FheUint32::encrypt(clear_a, client_key);
            let b = FheUint32::encrypt(clear_b, client_key);
            (a, b)
        }
    };

    match rerand_support {
        ReRandomizationSupport::LegacyDedicatedCPKWithKeySwitch => {
            let Some(cpk) = compact_public_key else {
                return Err(test.failure(
                    "Found ServerKey with legacy rerand support but no associated CPK was provided",
                    format,
                ));
            };

            let nonce: [u8; 256 / 8] = core::array::from_fn(|i| i as u8);
            let mut re_rand_context = ReRandomizationContext::new(
                *b"TFHE_Rrd",
                [b"FheUint32 bin ops".as_slice(), nonce.as_slice()],
                *b"TFHE_Enc",
            );

            re_rand_context.add_ciphertext(&a);
            re_rand_context.add_ciphertext(&b);

            let mut seed_gen = re_rand_context.finalize();

            a.re_randomize(
                ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                seed_gen.next_seed().unwrap(),
            )
            .map_err(|e| test.failure(format!("Failed to re-randomize a: {e}"), format))?;
            b.re_randomize(
                ReRandomizationMode::UseLegacyCPKIfNeeded { cpk },
                seed_gen.next_seed().unwrap(),
            )
            .map_err(|e| test.failure(format!("Failed to re-randomize b: {e}"), format))?;
        }
        ReRandomizationSupport::DerivedCPKWithoutKeySwitch => {
            let nonce: [u8; 256 / 8] = core::array::from_fn(|i| i as u8);
            let mut re_rand_context = ReRandomizationContext::new(
                *b"TFHE_Rrd",
                [b"FheUint32 bin ops".as_slice(), nonce.as_slice()],
                *b"TFHE_Enc",
            );

            re_rand_context.add_ciphertext(&a);
            re_rand_context.add_ciphertext(&b);

            let mut seed_gen = re_rand_context.finalize();

            a.re_randomize(
                ReRandomizationMode::UseAvailableMode,
                seed_gen.next_seed().unwrap(),
            )
            .map_err(|e| test.failure(format!("Failed to re-randomize a: {e}"), format))?;
            b.re_randomize(
                ReRandomizationMode::UseAvailableMode,
                seed_gen.next_seed().unwrap(),
            )
            .map_err(|e| test.failure(format!("Failed to re-randomize b: {e}"), format))?;
        }
        ReRandomizationSupport::NoSupport => (),
    }

    // Computation
    let c = &a + &b;
    let d = &a & &b;

    let expected_c = clear_a.wrapping_add(clear_b);
    let expected_d = clear_a & clear_b;

    for (val, expected) in [&c, &d].iter().zip([expected_c, expected_d]) {
        let dec: u32 = val.decrypt(client_key);
        if dec != expected {
            return Err(test.failure(
                format!("Invalid decryption: expected {expected}, got {dec}"),
                format,
            ));
        }
    }

    // Noise squashing
    if server_key.supports_noise_squashing() {
        let ns_c = c
            .squash_noise()
            .map_err(|e| test.failure(format!("Failed to squash noise: {e}"), format))?;
        let ns_d = d
            .squash_noise()
            .map_err(|e| test.failure(format!("Failed to squash noise: {e}"), format))?;

        for (ns_val, expected) in [&ns_c, &ns_d].iter().zip([expected_c, expected_d]) {
            let dec: u32 = ns_val.decrypt(client_key);
            if dec != expected {
                return Err(test.failure(
                    format!("Invalid noise-squashed decryption: expected {expected}, got {dec}"),
                    format,
                ));
            }
        }

        if server_key.supports_noise_squashing_compression() {
            // Compressed noise-squashed ciphertext list
            let ns_compressed_list = CompressedSquashedNoiseCiphertextListBuilder::new()
                .push(ns_c)
                .push(ns_d)
                .build()
                .map_err(|e| {
                    test.failure(
                        format!("Failed to build compressed squashed noise list: {e}"),
                        format,
                    )
                })?;

            for (i, expected) in [expected_c, expected_d].iter().enumerate() {
                let val: SquashedNoiseFheUint = ns_compressed_list.get(i).unwrap().unwrap();
                let dec: u32 = val.decrypt(client_key);
                if dec != *expected {
                    return Err(test.failure(
                        format!(
                            "Invalid compressed noise-squashed[{i}]: \
                             expected {expected}, got {dec}"
                        ),
                        format,
                    ));
                }
            }
        }
    }

    // Compression / decompression
    if server_key.supports_compression() {
        let compressed_list = CompressedCiphertextListBuilder::new()
            .push(a)
            .push(b)
            .push(c)
            .push(d)
            .build()
            .map_err(|e| test.failure(format!("Failed to build compressed list: {e}"), format))?;

        let expected_values = [clear_a, clear_b, expected_c, expected_d];
        for (i, expected) in expected_values.iter().enumerate() {
            let val: FheUint32 = compressed_list.get(i).unwrap().unwrap();
            let dec: u32 = val.decrypt(client_key);
            if dec != *expected {
                return Err(test.failure(
                    format!("Invalid decompressed[{i}]: expected {expected}, got {dec}"),
                    format,
                ));
            }
        }
    }

    // OPRF: check that oblivious pseudo-random generation works with the dedicated key.
    // The decrypted values only need to be within range; the seed is deterministic but we
    // don't compare to specific bit values (those are validated in the unit tests).
    if server_key.supports_oprf() {
        let seed = Seed(42u128);

        let rand_bool = FheBool::generate_oblivious_pseudo_random(seed);
        let _: bool = rand_bool.decrypt(client_key);

        let rand_uint = FheUint8::generate_oblivious_pseudo_random(seed);
        let _: u8 = rand_uint.decrypt(client_key);

        let rand_int = FheInt8::generate_oblivious_pseudo_random(seed);
        let _: i8 = rand_int.decrypt(client_key);
    }

    // Transciphering: turn a stream ciphertext produced by the plain cipher into an FheUint,
    // using an FHE-encrypted copy of the symmetric key.
    if server_key.has_transciphering_key() {
        const N_BITS: usize = u64::BITS as usize;
        let pad_bytes = [0xA5u8; N_BITS / 8];
        let clear_transciphered = 0x0123_4567_89AB_CDEFu64;

        let pad = OneTimePadPlainSecretMask::new(pad_bytes.to_vec(), N_BITS);
        let stream_ct = OneTimePadPlainState::new(pad.clone())
            .try_encrypt(clear_transciphered)
            .map_err(|e| {
                test.failure(
                    format!("Failed to encrypt with the plain one-time pad: {e}"),
                    format,
                )
            })?;

        let fhe_mask = OneTimePadFheSecretMask::try_encrypt(pad, client_key).map_err(|e| {
            test.failure(format!("Failed to encrypt the one-time pad: {e}"), format)
        })?;

        let mut session = TranscipherSession::one_time_pad(fhe_mask).map_err(|e| {
            test.failure(
                format!("Failed to open a one-time pad transcipher session: {e}"),
                format,
            )
        })?;

        let transciphered: FheUint64 = session
            .transcipher(&stream_ct)
            .map_err(|e| test.failure(format!("Failed to transcipher: {e}"), format))?;

        let dec: u64 = transciphered.decrypt(client_key);
        if dec != clear_transciphered {
            return Err(test.failure(
                format!("Invalid transciphered value: expected {clear_transciphered}, got {dec}"),
                format,
            ));
        }
    }

    Ok(())
}

/// Test HL server key: encrypt two values with a client key, add them using the server key and
/// check that the decrypted sum is valid.
pub fn test_hl_serverkey(
    dir: &Path,
    test: &HlServerKeyTest,
    format: DataFormat,
    test_version: &semver::Version,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let key = if test.compressed {
        let compressed: CompressedServerKey = load_and_unversionize(dir, test, format)?;
        compressed.decompress()
    } else {
        load_and_unversionize(dir, test, format)?
    };

    let compact_public_key = test
        .rerand_cpk_filename
        .as_ref()
        .map(|filename| {
            let cpk_file = dir.join(filename.to_string());
            CompressedCompactPublicKey::unversionize(
                load_versioned_auxiliary(cpk_file).map_err(|e| test.failure(e, format))?,
            )
            .map_err(|e| test.failure(e, format))
            .map(|cpk| cpk.decompress())
        })
        .transpose()?;

    const SINCE_VERSION_1_6_0: &str = ">=1.6.0";

    // This test previously took the presence of the rerand cpk as a signal to indicate rerand test
    // had to run, since 1.6.0 it's not mandatory anymore
    let compact_public_key = compact_public_key.as_ref().map(|cpk| {
        if semver::VersionReq::parse(SINCE_VERSION_1_6_0)
            .unwrap()
            .matches(test_version)
        {
            // Since 1.6.0 having a CompactPublicKey does not make legacy rerand mandatory
            CPKWithReRandMode::NoLegacyReRandExpectation(cpk)
        } else {
            // Before 1.6.0 having a CPK made legacy rerand mandatory
            CPKWithReRandMode::ExpectsLegacyReRand(cpk)
        }
    });

    test_hl_key_features(&client_key, key, compact_public_key, test, format)?;

    Ok(test.success(format))
}

/// Test HL ciphertext: loads the ciphertext and compare the decrypted value to the one in the
/// metadata.
pub fn test_hl_squashed_noise_unsigned_ciphertext(
    dir: &Path,
    test: &HlSquashedNoiseUnsignedCiphertextTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let ct: SquashedNoiseFheUint = load_and_unversionize(dir, test, format)?;

    let clear: u64 = ct.decrypt(&key);

    if clear != (test.clear_value) {
        Err(test.failure(
            format!(
                "Invalid {} decrypted cleartext:\n Expected :\n{:?}\nGot:\n{:?}",
                format, clear, test.clear_value
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL signed ciphertext: loads the ciphertext and compare the decrypted value to the one in
/// the metadata.
pub fn test_hl_squashed_noise_signed_ciphertext(
    dir: &Path,
    test: &HlSquashedNoiseSignedCiphertextTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let ct: SquashedNoiseFheInt = load_and_unversionize(dir, test, format)?;

    let clear: i64 = ct.decrypt(&key);

    if clear != (test.clear_value) {
        Err(test.failure(
            format!(
                "Invalid {} decrypted cleartext:\n Expected :\n{:?}\nGot:\n{:?}",
                format, clear, test.clear_value
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL bool ciphertext: loads the ciphertext and compare the decrypted value to the one in the
/// metadata.
pub fn test_hl_squashed_noise_bool_ciphertext(
    dir: &Path,
    test: &HlSquashedNoiseBoolCiphertextTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let ct: SquashedNoiseFheBool = load_and_unversionize(dir, test, format)?;

    let clear: bool = ct.decrypt(&key);

    if clear != (test.clear_value) {
        Err(test.failure(
            format!(
                "Invalid {} decrypted cleartext:\n Expected :\n{:?}\nGot:\n{:?}",
                format, clear, test.clear_value
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL compressed squashed noise ciphertext list:
/// loads the ciphertext list and compare the decrypted value to the one in the
/// metadata.
pub fn test_hl_compressed_squashed_noise_ciphertext_list(
    dir: &Path,
    test: &HlCompressedSquashedNoiseCiphertextListTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;

    let list: CompressedSquashedNoiseCiphertextList = load_and_unversionize(dir, test, format)
        .map_err(|e| test.failure(format!("Failed to load list file: {e}"), format))?;

    if list.len() != test.clear_values.len() || list.len() != test.data_kinds.len() {
        return Err(test.failure(
            format!(
                "Invalid len for the compressed list, expected {} elements, got {}",
                test.clear_values.len(),
                list.len()
            ),
            format,
        ));
    }

    for i in 0..list.len() {
        let decrypted: i64 = match test.data_kinds[i] {
            DataKind::Unsigned => {
                let ct: SquashedNoiseFheUint = list.get(i).unwrap().unwrap();
                let clear: u64 = ct.decrypt(&key);
                clear as i64
            }
            DataKind::Signed => {
                let ct: SquashedNoiseFheInt = list.get(i).unwrap().unwrap();
                ct.decrypt(&key)
            }
            DataKind::Bool => {
                let ct: SquashedNoiseFheBool = list.get(i).unwrap().unwrap();
                let clear: bool = ct.decrypt(&key);
                clear as i64
            }
        };

        let expected = test.clear_values[i];
        if decrypted != expected {
            return Err(test.failure(
                format!(
                    "Invalid decryption at index {i}:\n Expected :{expected:?} Got: {decrypted:?}",
                ),
                format,
            ));
        }
    }

    Ok(test.success(format))
}

fn test_hl_compressed_kv_store_test(
    dir: &Path,
    test: &HlCompressedKVStoreTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let server_key_file = dir.join(&*test.server_key_file_name);
    let server_key = ServerKey::unversionize(
        load_versioned_auxiliary(server_key_file).map_err(|e| test.failure(e, format))?,
    )
    .map_err(|e| test.failure(format!("Failed to load server key file: {e}"), format))?;

    let file = dir.join(&*test.kv_store_file_name);
    let compressed_kv_store = CompressedKVStore::<u32, FheUint64>::unversionize(
        load_versioned_auxiliary(file).map_err(|e| test.failure(e, format))?,
    )
    .map_err(|e| {
        test.failure(
            format!("Failed to load compressed kvstore file: {e}"),
            format,
        )
    })?;

    set_server_key(server_key);
    let kv_store = compressed_kv_store.decompress().unwrap();
    for key in 0..test.num_elements as u32 {
        if let Some(encrypted_value) = kv_store.get_with_clear_key(&key) {
            let value: u64 = encrypted_value.decrypt(&client_key);
            let expected = u64::MAX - u64::from(key);
            if value != expected {
                return Err(test.failure(
                    format!("Expected value for key {key} to be {expected}, got {value} instead"),
                    format,
                ));
            }
        } else {
            return Err(test.failure(format!("Expected an entry for key {key}"), format));
        }
    }

    Ok(test.success(format))
}

fn test_hl_compressed_xof_key_set_test(
    dir: &Path,
    test: &HlCompressedXofKeySetTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let compressed_xof_key_set_file = dir.join(&*test.compressed_xof_key_set_file_name);
    let compressed_xof_key_set = CompressedXofKeySet::unversionize(
        load_versioned_auxiliary(compressed_xof_key_set_file)
            .map_err(|e| test.failure(e, format))?,
    )
    .map_err(|e| {
        test.failure(
            format!("Failed to load compressed xof key set file: {e}"),
            format,
        )
    })?;

    let xof_key_set = compressed_xof_key_set.decompress();

    let (pk, server_key) = xof_key_set.into_raw_parts();

    test_hl_key_features(
        &client_key,
        server_key,
        Some(CPKWithReRandMode::NoLegacyReRandExpectation(&pk)),
        test,
        format,
    )?;

    Ok(test.success(format))
}

const RECOVERED_KEY_CHECK_VALUE: u64 = 0x0123_4567_89AB_CDEF;
const RECOVERED_KEY_CHECK_IV: [u8; 16] = [16, 15, 14, 13, 12, 11, 10, 9, 8, 7, 6, 5, 4, 3, 2, 1];

/// Checks that a symmetric key matches the one in the metadata.
/// The comparison is done by encrypting a value with one key and decrypting it with the other one.
fn check_recovered_key<C: HlStreamCipher, T: TestType>(
    expected: &mut C,
    recovered: &mut C,
    test: &T,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let ct = expected
        .try_encrypt(RECOVERED_KEY_CHECK_VALUE)
        .map_err(|e| test.failure(e, format))?;
    let clear: u64 = recovered
        .try_decrypt(&ct)
        .map_err(|e| test.failure(e, format))?;

    if clear != RECOVERED_KEY_CHECK_VALUE {
        Err(test.failure(
            format!(
                "Invalid {format} recovered key:\n Expected :\n{RECOVERED_KEY_CHECK_VALUE:?}\nGot:\n{clear:?}"
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL Kreyvium key: loads the key and checks that it matches the one in the metadata.
fn test_hl_kreyvium_fhe_key(
    dir: &Path,
    test: &HlKreyviumFheKeyTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let fhe_key: KreyviumFheKey = load_and_unversionize(dir, test, format)?;

    if fhe_key.tag() != client_key.tag() {
        return Err(test.failure(
            format!(
                "Invalid {} tag:\n Expected :\n{:?}\nGot:\n{:?}",
                format,
                client_key.tag(),
                fhe_key.tag()
            ),
            format,
        ));
    }

    let plain_key = KreyviumPlainKey::from(
        <[u8; 16]>::try_from(&*test.plain_key).map_err(|e| test.failure(e, format))?,
    );

    check_recovered_key(
        &mut KreyviumPlainState::new(plain_key, RECOVERED_KEY_CHECK_IV),
        &mut KreyviumPlainState::new(fhe_key.decrypt(&client_key), RECOVERED_KEY_CHECK_IV),
        test,
        format,
    )
}

/// Test HL AES key: loads the key and checks that it matches the one in the metadata.
fn test_hl_aes_fhe_key(
    dir: &Path,
    test: &HlAesFheKeyTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let fhe_key: AesFheKey = load_and_unversionize(dir, test, format)?;

    if fhe_key.tag() != client_key.tag() {
        return Err(test.failure(
            format!(
                "Invalid {} tag:\n Expected :\n{:?}\nGot:\n{:?}",
                format,
                client_key.tag(),
                fhe_key.tag()
            ),
            format,
        ));
    }

    let plain_key = AesPlainKey::from(
        <[u8; 16]>::try_from(&*test.plain_key).map_err(|e| test.failure(e, format))?,
    );

    check_recovered_key(
        &mut AesPlainState::new(plain_key, RECOVERED_KEY_CHECK_IV),
        &mut AesPlainState::new(fhe_key.decrypt(&client_key), RECOVERED_KEY_CHECK_IV),
        test,
        format,
    )
}

/// Test HL one time pad: loads the mask and checks that it matches the one in the metadata.
fn test_hl_one_time_pad_fhe_secret_mask(
    dir: &Path,
    test: &HlOneTimePadFheSecretMaskTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let fhe_mask: OneTimePadFheSecretMask = load_and_unversionize(dir, test, format)?;

    if fhe_mask.tag() != client_key.tag() {
        return Err(test.failure(
            format!(
                "Invalid {} tag:\n Expected :\n{:?}\nGot:\n{:?}",
                format,
                client_key.tag(),
                fhe_mask.tag()
            ),
            format,
        ));
    }

    let pad = OneTimePadPlainSecretMask::new(test.pad.to_vec(), test.n_bits as usize);

    check_recovered_key(
        &mut OneTimePadPlainState::new(pad),
        &mut OneTimePadPlainState::new(fhe_mask.decrypt(&client_key)),
        test,
        format,
    )
}

/// The [`OprfVersion`] of the values generated by the release `test_version`.
///
/// The OPRF outputs of tfhe-rs 1.7.x and 1.8.x cannot be reproduced, so data generated by these
/// releases is rejected. Data generated by a release that introduced a new version fails until the
/// version is added here.
#[allow(deprecated, reason = "OprfVersion::V1_6 is tested until removal")]
fn oprf_version_of_release(test_version: &semver::Version) -> Result<OprfVersion, String> {
    const RELEASES: [(&str, OprfVersion); 2] = [
        (">=1.6, <1.7", OprfVersion::V1_6),
        (">=1.9", OprfVersion::V1_9),
    ];

    RELEASES
        .iter()
        .find(|(releases, _)| {
            semver::VersionReq::parse(releases)
                .unwrap()
                .matches(test_version)
        })
        .map(|(_, version)| *version)
        .ok_or_else(|| format!("No OPRF version known for release {test_version}"))
}

/// Test HL OPRF: regenerates the values of each case with the OPRF version of the release that
/// generated them, and compares their digest to the one in the metadata.
fn test_hl_oprf(
    dir: &Path,
    test: &HlOprfTest,
    format: DataFormat,
    test_version: &semver::Version,
) -> Result<TestSuccess, TestFailure> {
    let version = oprf_version_of_release(test_version).map_err(|e| test.failure(e, format))?;

    let client_key: ClientKey = load_client_key(dir, test, format)?;
    let server_key: CompressedServerKey = load_and_unversionize(dir, test, format)?;
    set_server_key(server_key.decompress());

    for case in &test.cases {
        let outputs_digest =
            hl_oprf_outputs_digest(&case.operation, case.num_seeds, |operation, seed| {
                let seed = VersionedOprfSeed::new(Seed(seed), version);
                match *operation {
                    HlOprfOperation::FheUint64 => {
                        let value: u64 =
                            FheUint64::generate_oblivious_pseudo_random(seed).decrypt(&client_key);
                        value.into()
                    }
                    HlOprfOperation::FheInt32 => {
                        let value: i32 =
                            FheInt32::generate_oblivious_pseudo_random(seed).decrypt(&client_key);
                        value.into()
                    }
                    HlOprfOperation::FheUint16Bounded { random_bits_count } => {
                        let value: u16 = FheUint16::generate_oblivious_pseudo_random_bounded(
                            seed,
                            random_bits_count,
                        )
                        .decrypt(&client_key);
                        value.into()
                    }
                    HlOprfOperation::FheUint16CustomRange {
                        excluded_upper_bound,
                    } => {
                        let range = RangeForRandom::new_from_excluded_upper_bound(
                            NonZeroU64::new(excluded_upper_bound).unwrap(),
                        );
                        let value: u16 = FheUint16::generate_oblivious_pseudo_random_custom_range(
                            seed, &range, None,
                        )
                        .decrypt(&client_key);
                        value.into()
                    }
                    HlOprfOperation::FheBool => {
                        let value: bool =
                            FheBool::generate_oblivious_pseudo_random(seed).decrypt(&client_key);
                        value.into()
                    }
                }
            });

        if outputs_digest != case.outputs_digest {
            return Err(test.failure(
                format!(
                    "Invalid OPRF output for {:?} ({version:?}, {} seeds):\n \
                    Expected digest: {}\nGot: {outputs_digest}",
                    case.operation, case.num_seeds, case.outputs_digest
                ),
                format,
            ));
        }
    }

    Ok(test.success(format))
}

/// Test HL compressed squashed noise one time pad: loads the mask and checks that it matches the
/// one in the metadata.
fn test_hl_compressed_squashed_noise_one_time_pad_fhe_secret_mask(
    dir: &Path,
    test: &HlCompressedSquashedNoiseOneTimePadFheSecretMaskTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;

    let fhe_mask: CompressedSquashedNoiseOneTimePadFheSecretMask =
        load_and_unversionize(dir, test, format)?;

    if fhe_mask.tag() != client_key.tag() {
        return Err(test.failure(
            format!(
                "Invalid {} tag:\n Expected :\n{:?}\nGot:\n{:?}",
                format,
                client_key.tag(),
                fhe_mask.tag()
            ),
            format,
        ));
    }

    let pad = OneTimePadPlainSecretMask::new(test.pad.to_vec(), test.n_bits as usize);

    check_recovered_key(
        &mut OneTimePadPlainState::new(pad),
        &mut OneTimePadPlainState::new(fhe_mask.decrypt(&client_key)),
        test,
        format,
    )
}

/// Test HL compressed one time pad: loads the mask, decompresses it and checks that it matches
/// the one in the metadata.
fn test_hl_compressed_one_time_pad_fhe_secret_mask(
    dir: &Path,
    test: &HlCompressedOneTimePadFheSecretMaskTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let client_key: ClientKey = load_client_key(dir, test, format)?;
    set_server_key(client_key.generate_server_key());

    let fhe_mask: CompressedOneTimePadFheSecretMask = load_and_unversionize(dir, test, format)?;

    if fhe_mask.tag() != client_key.tag() {
        return Err(test.failure(
            format!(
                "Invalid {} tag:\n Expected :\n{:?}\nGot:\n{:?}",
                format,
                client_key.tag(),
                fhe_mask.tag()
            ),
            format,
        ));
    }

    let fhe_mask = fhe_mask.decompress().map_err(|e| test.failure(e, format))?;

    let pad = OneTimePadPlainSecretMask::new(test.pad.to_vec(), test.n_bits as usize);

    check_recovered_key(
        &mut OneTimePadPlainState::new(pad),
        &mut OneTimePadPlainState::new(fhe_mask.decrypt(&client_key)),
        test,
        format,
    )
}

/// Test HL stream ciphertext: loads the ciphertext and compare the decrypted value to the one in
/// the metadata. This type holds no FHE data, so the plain cipher is replayed from the metadata.
fn test_hl_stream_ciphertext(
    dir: &Path,
    test: &HlStreamCiphertextTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let ct: StreamCiphertext = load_and_unversionize(dir, test, format)?;

    if ct.n_bits() as u64 != test.n_bits {
        return Err(test.failure(
            format!(
                "Invalid {} bit count:\n Expected :\n{:?}\nGot:\n{:?}",
                format,
                test.n_bits,
                ct.n_bits()
            ),
            format,
        ));
    }

    let iv = <[u8; 16]>::try_from(&*test.iv).map_err(|e| test.failure(e, format))?;
    let plain_key = KreyviumPlainKey::from(
        <[u8; 16]>::try_from(&*test.plain_key).map_err(|e| test.failure(e, format))?,
    );

    let clear: u64 = KreyviumPlainState::new(plain_key, iv)
        .try_decrypt(&ct)
        .map_err(|e| test.failure(e, format))?;

    if clear != test.clear_value {
        Err(test.failure(
            format!(
                "Invalid {} decrypted cleartext:\n Expected :\n{:?}\nGot:\n{:?}",
                format, clear, test.clear_value
            ),
            format,
        ))
    } else {
        Ok(test.success(format))
    }
}

/// Test HL stream ciphertext list: loads the list, transciphers it with the pad from the metadata
/// and compares the decrypted values to the ones in the metadata.
fn test_hl_stream_ciphertext_list(
    dir: &Path,
    test: &HlStreamCiphertextListTest,
    format: DataFormat,
) -> Result<TestSuccess, TestFailure> {
    let key: ClientKey = load_client_key(dir, test, format)?;
    set_server_key(key.generate_server_key());

    let list: StreamCiphertextList = load_and_unversionize(dir, test, format)?;

    let pad = OneTimePadPlainSecretMask::new(test.pad.to_vec(), test.pad.len() * 8);
    let mask =
        OneTimePadFheSecretMask::try_encrypt(pad, &key).map_err(|e| test.failure(e, format))?;
    let expander = TranscipherSession::one_time_pad(mask)
        .and_then(|mut session| session.transcipher_list(&list))
        .map_err(|e| test.failure(e, format))?;

    verify_expanded_values(&expander, &test.clear_values, &test.data_kinds, &key)
        .map(|_| test.success(format))
        .map_err(|msg| test.failure(msg, format))
}

pub struct Hl;

impl TestedModule for Hl {
    const METADATA_FILE: &'static str = "high_level_api.ron";

    fn run_test<P: AsRef<Path>>(
        test_dir: P,
        testcase: &Testcase,
        format: DataFormat,
    ) -> TestResult {
        #[allow(unreachable_patterns)]
        match &testcase.metadata {
            TestMetadata::HlCiphertext(test) => {
                test_hl_ciphertext(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlSignedCiphertext(test) => {
                test_hl_signed_ciphertext(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlBoolCiphertext(test) => {
                test_hl_bool_ciphertext(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlHeterogeneousCiphertextList(test) => {
                test_hl_heterogeneous_ciphertext_list(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlClientKey(test) => {
                test_hl_clientkey(test_dir.as_ref(), test, format).into()
            }
            // Only compact public keys can be loaded by this version of TFHE-rs
            TestMetadata::HlPublicKey(test) if !test.compact => {
                TestResult::Skipped(testcase.skip())
            }
            TestMetadata::HlPublicKey(test) => {
                test_hl_pubkey(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlServerKey(test) => test_hl_serverkey(
                test_dir.as_ref(),
                test,
                format,
                &testcase.tfhe_version_min(),
            )
            .into(),
            TestMetadata::ZkPkePublicParams(test) => {
                test_zk_params(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlSquashedNoiseUnsignedCiphertext(test) => {
                test_hl_squashed_noise_unsigned_ciphertext(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlSquashedNoiseSignedCiphertext(test) => {
                test_hl_squashed_noise_signed_ciphertext(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlSquashedNoiseBoolCiphertext(test) => {
                test_hl_squashed_noise_bool_ciphertext(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlCompressedSquashedNoiseCiphertextList(test) => {
                test_hl_compressed_squashed_noise_ciphertext_list(test_dir.as_ref(), test, format)
                    .into()
            }
            TestMetadata::HlCompressedKVStoreTest(test) => {
                test_hl_compressed_kv_store_test(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlCompressedXofKeySet(test) => {
                test_hl_compressed_xof_key_set_test(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlSeededCompactCiphertextList(test) => {
                test_hl_seeded_compact_ciphertext_list(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlKreyviumFheKey(test) => {
                test_hl_kreyvium_fhe_key(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlAesFheKey(test) => {
                test_hl_aes_fhe_key(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlOneTimePadFheSecretMask(test) => {
                test_hl_one_time_pad_fhe_secret_mask(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlStreamCiphertext(test) => {
                test_hl_stream_ciphertext(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlCompressedSquashedNoiseOneTimePadFheSecretMask(test) => {
                test_hl_compressed_squashed_noise_one_time_pad_fhe_secret_mask(
                    test_dir.as_ref(),
                    test,
                    format,
                )
                .into()
            }
            TestMetadata::HlStreamCiphertextList(test) => {
                test_hl_stream_ciphertext_list(test_dir.as_ref(), test, format).into()
            }
            TestMetadata::HlCompressedOneTimePadFheSecretMask(test) => {
                test_hl_compressed_one_time_pad_fhe_secret_mask(test_dir.as_ref(), test, format)
                    .into()
            }
            // The OPRF output does not depend on the format of the key, it is checked once with
            // bincode, the format used in production
            TestMetadata::HlOprf(_) if matches!(format, DataFormat::Cbor) => {
                TestResult::Skipped(testcase.skip())
            }
            TestMetadata::HlOprf(test) => test_hl_oprf(
                test_dir.as_ref(),
                test,
                format,
                &testcase.tfhe_version_min(),
            )
            .into(),
            _ => {
                println!("WARNING: missing test: {:?}", testcase.metadata);
                TestResult::Skipped(testcase.skip())
            }
        }
    }
}
