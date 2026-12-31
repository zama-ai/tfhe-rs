use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;

use super::pbs_gathering::{gathered_blind_rotate, GatherableBlindRotation};
use super::{
    apply_ms_blind_rotate, apply_programmable_bootstrap, AtomicPattern, AtomicPatternKind,
    AtomicPatternMut,
};
use crate::conformance::ParameterSetConformant;
use crate::core_crypto::prelude::{
    extract_lwe_sample_from_glwe_ciphertext, CiphertextModulus as CoreCiphertextModulus,
    ContiguousEntityContainer, ContiguousEntityContainerMut, GlweCiphertextOwned, LweCiphertext,
    LweCiphertextCount, LweCiphertextList, LweCiphertextView, LweDimension, MonomialDegree,
    MsDecompressionType,
};
use crate::shortint::backward_compatibility::atomic_pattern::KS32AtomicPatternServerKeyVersions;
use crate::shortint::ciphertext::{CompressedModulusSwitchedCiphertext, NoiseLevel};
use crate::shortint::client_key::atomic_pattern::KS32AtomicPatternClientKey;
use crate::shortint::engine::ShortintEngine;
use crate::shortint::parameters::KeySwitch32PBSParameters;
use crate::shortint::server_key::{
    apply_batch_ms_blind_rotate, decompress_and_apply_lookup_table, switch_modulus_and_compress,
    LookupTableOwned, LookupTableSize, ManyLookupTableOwned, ShortintBootstrappingKey,
    ShortintKeyswitchKey,
};
use crate::shortint::{Ciphertext, CiphertextModulus, EncryptionKeyChoice};

/// The definition of the server key elements used in the
/// [`KeySwitch32`](AtomicPatternKind::KeySwitch32) atomic pattern
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Versionize)]
#[versionize(KS32AtomicPatternServerKeyVersions)]
pub struct KS32AtomicPatternServerKey {
    /// The keyswitch key, of the kind given by
    /// [`keyswitch_key_kind`](KeySwitch32PBSParameters::keyswitch_key_kind) in the parameters
    pub key_switching_key: ShortintKeyswitchKey<u32>,
    pub bootstrapping_key: ShortintBootstrappingKey<u32>,
    pub ciphertext_modulus: CiphertextModulus,
}

impl ParameterSetConformant for KS32AtomicPatternServerKey {
    type ParameterSet = KeySwitch32PBSParameters;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self {
            key_switching_key,
            bootstrapping_key,
            ciphertext_modulus,
        } = self;

        let pbs_conformance_params = parameter_set.into();

        let pbs_key_ok = bootstrapping_key.is_conformant(&pbs_conformance_params);

        let ks_conformance_params = parameter_set.into();

        let ks_key_ok = key_switching_key.is_conformant(&ks_conformance_params);

        *ciphertext_modulus == pbs_conformance_params.ciphertext_modulus && pbs_key_ok && ks_key_ok
    }
}

impl KS32AtomicPatternServerKey {
    pub fn new(cks: &KS32AtomicPatternClientKey, engine: &mut ShortintEngine) -> Self {
        let params = &cks.parameters;

        let in_key = cks.small_lwe_secret_key();

        let out_key = &cks.glwe_secret_key;

        let bootstrapping_key_base = engine.new_bootstrapping_key_ks32(*params, &in_key, out_key);

        // Creation of the key switching key
        let key_switching_key =
            engine.new_keyswitch_key_ks32(*params, &cks.large_lwe_secret_key(), &in_key);

        Self::from_raw_parts(
            key_switching_key,
            bootstrapping_key_base,
            params.ciphertext_modulus(),
        )
    }

    /// Build a key from its parts, the keyswitch key being an
    /// [`LweKeyswitchKeyOwned<u32>`](crate::core_crypto::entities::LweKeyswitchKeyOwned), an
    /// [`LweOneHotKeyswitchKeyOwned<u32>`](crate::core_crypto::entities::LweOneHotKeyswitchKeyOwned)
    /// or a [`ShortintKeyswitchKey<u32>`]
    pub fn from_raw_parts(
        key_switching_key: impl Into<ShortintKeyswitchKey<u32>>,
        bootstrapping_key: ShortintBootstrappingKey<u32>,
        ciphertext_modulus: CiphertextModulus,
    ) -> Self {
        let key_switching_key = key_switching_key.into();

        assert_eq!(
            key_switching_key.input_key_lwe_dimension(),
            bootstrapping_key.output_lwe_dimension(),
            "Mismatch between the input ShortintKeyswitchKey LweDimension ({:?}) \
            and the ShortintBootstrappingKey output LweDimension ({:?})",
            key_switching_key.input_key_lwe_dimension(),
            bootstrapping_key.output_lwe_dimension()
        );

        assert_eq!(
            key_switching_key.output_key_lwe_dimension(),
            bootstrapping_key.input_lwe_dimension(),
            "Mismatch between the output ShortintKeyswitchKey LweDimension ({:?}) \
            and the ShortintBootstrappingKey input LweDimension ({:?})",
            key_switching_key.output_key_lwe_dimension(),
            bootstrapping_key.input_lwe_dimension()
        );

        Self {
            key_switching_key,
            bootstrapping_key,
            ciphertext_modulus,
        }
    }

    pub fn intermediate_lwe_dimension(&self) -> LweDimension {
        self.ciphertext_lwe_dimension_for_key(EncryptionKeyChoice::Small)
    }
}

impl AtomicPattern for KS32AtomicPatternServerKey {
    fn ciphertext_lwe_dimension_for_key(&self, key_choice: EncryptionKeyChoice) -> LweDimension {
        match key_choice {
            EncryptionKeyChoice::Big => self.bootstrapping_key.output_lwe_dimension(),
            EncryptionKeyChoice::Small => self.bootstrapping_key.input_lwe_dimension(),
        }
    }

    fn ciphertext_modulus_for_key(&self, key_choice: EncryptionKeyChoice) -> CiphertextModulus {
        match key_choice {
            EncryptionKeyChoice::Big => self.ciphertext_modulus,
            // Ok to unwrap because converting a 32b modulus into a 64b one should not fail
            EncryptionKeyChoice::Small => self.intermediate_ciphertext_modulus().try_to().unwrap(),
        }
    }

    fn ciphertext_decompression_method(&self) -> MsDecompressionType {
        match &self.bootstrapping_key {
            ShortintBootstrappingKey::Classic { bsk, .. } => MsDecompressionType::ClassicPbs {
                br_input_modulus_log: bsk.polynomial_size().to_blind_rotation_input_modulus_log(),
                br_input_lwe_dim: bsk.input_lwe_dimension(),
            },
            ShortintBootstrappingKey::MultiBit { fourier_bsk, .. } => {
                MsDecompressionType::MultiBitPbs {
                    br_input_modulus_log: fourier_bsk
                        .polynomial_size()
                        .to_blind_rotation_input_modulus_log(),
                    br_input_lwe_dim: fourier_bsk.input_lwe_dimension(),
                    grouping_factor: fourier_bsk.grouping_factor(),
                }
            }
        }
    }

    fn apply_lookup_table_assign(&self, ct: &mut Ciphertext, acc: &LookupTableOwned) {
        if let Some(rotated_acc) = gathered_blind_rotate(self, ct.ct.as_view(), &acc.acc) {
            extract_lwe_sample_from_glwe_ciphertext(&rotated_acc, &mut ct.ct, MonomialDegree(0));
            return;
        }

        ShortintEngine::with_thread_local_mut(|engine| {
            let (mut ciphertext_buffer, buffers) = engine.get_buffers(
                self.intermediate_lwe_dimension(),
                self.intermediate_ciphertext_modulus(),
            );

            self.key_switching_key
                .keyswitch(&ct.ct, &mut ciphertext_buffer);

            apply_programmable_bootstrap(
                &self.bootstrapping_key,
                &ciphertext_buffer,
                &mut ct.ct,
                &acc.acc,
                buffers,
            );
        });
    }

    fn apply_many_lookup_table(
        &self,
        ct: &Ciphertext,
        acc: &ManyLookupTableOwned,
    ) -> Vec<Ciphertext> {
        self.keyswitch_programmable_bootstrap_many_lut(ct, acc)
    }

    fn lookup_table_size(&self) -> LookupTableSize {
        LookupTableSize::new(
            self.bootstrapping_key.glwe_size(),
            self.bootstrapping_key.polynomial_size(),
        )
    }

    fn kind(&self) -> AtomicPatternKind {
        AtomicPatternKind::KeySwitch32
    }

    fn deterministic_execution(&self) -> bool {
        self.bootstrapping_key.deterministic_pbs_execution()
    }

    fn switch_modulus_and_compress(&self, ct: &Ciphertext) -> CompressedModulusSwitchedCiphertext {
        let compressed_modulus_switched_lwe_ciphertext =
            ShortintEngine::with_thread_local_mut(|engine| {
                let (mut ciphertext_buffer, _) = engine.get_buffers(
                    self.intermediate_lwe_dimension(),
                    self.intermediate_ciphertext_modulus(),
                );

                self.key_switching_key
                    .keyswitch(&ct.ct, &mut ciphertext_buffer);
                switch_modulus_and_compress(ciphertext_buffer.as_view(), &self.bootstrapping_key)
            });

        CompressedModulusSwitchedCiphertext {
            compressed_modulus_switched_lwe_ciphertext,
            degree: ct.degree,
            message_modulus: ct.message_modulus,
            carry_modulus: ct.carry_modulus,
            atomic_pattern: ct.atomic_pattern,
        }
    }

    fn decompress_and_apply_lookup_table(
        &self,
        compressed_ct: &CompressedModulusSwitchedCiphertext,
        lut: &LookupTableOwned,
    ) -> Ciphertext {
        let mut output = LweCiphertext::new(
            0,
            self.ciphertext_lwe_dimension().to_lwe_size(),
            self.ciphertext_modulus(),
        );

        ShortintEngine::with_thread_local_mut(|engine| {
            let buffers = engine.get_computation_buffers();
            decompress_and_apply_lookup_table(
                compressed_ct,
                &lut.acc,
                &self.bootstrapping_key,
                &mut output.as_mut_view(),
                buffers,
            );
        });

        Ciphertext::new(
            output,
            lut.degree,
            NoiseLevel::NOMINAL,
            compressed_ct.message_modulus,
            compressed_ct.carry_modulus,
            compressed_ct.atomic_pattern,
        )
    }
}

impl AtomicPatternMut for KS32AtomicPatternServerKey {
    fn set_deterministic_execution(&mut self, new_deterministic_execution: bool) {
        self.bootstrapping_key
            .set_deterministic_pbs_execution(new_deterministic_execution)
    }
}

impl GatherableBlindRotation for KS32AtomicPatternServerKey {
    fn can_gather(&self) -> bool {
        matches!(
            self.bootstrapping_key,
            ShortintBootstrappingKey::Classic { .. }
        )
    }

    fn batch_blind_rotate(
        &self,
        inputs: &[LweCiphertextView<'_, u64>],
        accumulators: &mut [&mut GlweCiphertextOwned<u64>],
    ) {
        // The inputs of the batch in one list, keyswitched together: with a one-hot keyswitch key,
        // the inputs share the reads of the GLWE ciphertexts they have in common, with a classic
        // one each row of the key is read once for a group of inputs
        let mut input_list = LweCiphertextList::new(
            0,
            self.key_switching_key
                .input_key_lwe_dimension()
                .to_lwe_size(),
            LweCiphertextCount(inputs.len()),
            self.ciphertext_modulus,
        );
        for (mut input_of_list, input) in input_list.iter_mut().zip(inputs) {
            // The list has the modulus of the key: the checks of the keyswitch on each input
            assert!(
                input
                    .ciphertext_modulus()
                    .is_compatible_with_native_modulus(),
                "This operation currently only supports power of 2 moduli"
            );
            assert_eq!(
                input.lwe_size(),
                input_of_list.lwe_size(),
                "Mismatched input LweSize."
            );
            input_of_list.as_mut().copy_from_slice(input.as_ref());
        }

        let mut keyswitched_list = LweCiphertextList::new(
            0,
            self.intermediate_lwe_dimension().to_lwe_size(),
            LweCiphertextCount(inputs.len()),
            self.intermediate_ciphertext_modulus(),
        );
        self.key_switching_key
            .keyswitch_list(&input_list, &mut keyswitched_list);
        let keyswitched_inputs: Vec<_> = keyswitched_list.iter().collect();

        ShortintEngine::with_thread_local_mut(|engine| {
            apply_batch_ms_blind_rotate(
                &self.bootstrapping_key,
                &keyswitched_inputs,
                accumulators,
                engine.get_computation_buffers(),
            );
        });
    }
}

impl KS32AtomicPatternServerKey {
    pub(crate) fn keyswitch_programmable_bootstrap_many_lut(
        &self,
        ct: &Ciphertext,
        lut: &ManyLookupTableOwned,
    ) -> Vec<Ciphertext> {
        let acc = gathered_blind_rotate(self, ct.ct.as_view(), &lut.acc).unwrap_or_else(|| {
            let mut acc = lut.acc.clone();

            ShortintEngine::with_thread_local_mut(|engine| {
                let (mut ciphertext_buffer, buffers) = engine.get_buffers(
                    self.intermediate_lwe_dimension(),
                    self.intermediate_ciphertext_modulus(),
                );

                // Compute a key switch
                self.key_switching_key
                    .keyswitch(&ct.ct, &mut ciphertext_buffer);

                apply_ms_blind_rotate(
                    &self.bootstrapping_key,
                    &ciphertext_buffer.as_view(),
                    &mut acc,
                    buffers,
                );
            });

            acc
        });

        // The accumulator has been rotated, we can now proceed with the various sample extractions
        let function_count = lut.function_count();
        let mut outputs = Vec::with_capacity(function_count);

        for (fn_idx, output_degree) in lut.per_function_output_degree.iter().enumerate() {
            let monomial_degree = MonomialDegree(fn_idx * lut.sample_extraction_stride);
            let mut output_shortint_ct = ct.clone();

            extract_lwe_sample_from_glwe_ciphertext(
                &acc,
                &mut output_shortint_ct.ct,
                monomial_degree,
            );

            output_shortint_ct.degree = *output_degree;
            output_shortint_ct.set_noise_level_to_nominal();
            outputs.push(output_shortint_ct);
        }

        outputs
    }

    fn intermediate_ciphertext_modulus(&self) -> CoreCiphertextModulus<u32> {
        self.key_switching_key.ciphertext_modulus()
    }
}

#[cfg(test)]
mod test {
    use tfhe_versionable::{Unversionize, Upgrade, Versionize};

    use super::*;
    use crate::core_crypto::prelude::{ContiguousEntityContainer, LweCiphertextList};
    use crate::shortint::atomic_pattern::AtomicPatternServerKey;
    use crate::shortint::backward_compatibility::atomic_pattern::KS32AtomicPatternServerKeyV0;
    use crate::shortint::keycache::KEY_CACHE;
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    };
    use crate::shortint::parameters::{KeyswitchKeyKind, PolynomialSize};

    const CLASSIC_PARAMS: KeySwitch32PBSParameters =
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128;
    const ONE_HOT_PARAMS: KeySwitch32PBSParameters =
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128;

    fn ks32_server_key(params: KeySwitch32PBSParameters) -> KS32AtomicPatternServerKey {
        let keys = KEY_CACHE.get_from_param(params);
        match &keys.server_key().atomic_pattern {
            AtomicPatternServerKey::KeySwitch32(ks32_key) => ks32_key.clone(),
            _ => panic!("KS32 parameters give a KS32 server key"),
        }
    }

    // Test that key generation gives a keyswitch key of the kind of the parameters, conformant to
    // them
    #[test]
    fn test_ks32_keyswitch_key_kind_follows_the_parameters() {
        for params in [CLASSIC_PARAMS, ONE_HOT_PARAMS] {
            let key = ks32_server_key(params);

            assert_eq!(key.key_switching_key.kind(), params.keyswitch_key_kind());
            assert!(key.is_conformant(&params));
        }
    }

    // Test that conformance checks the kind of the keyswitch key and the packing degree of a
    // one-hot key
    #[test]
    fn test_ks32_server_key_of_another_keyswitch_key_kind_is_not_conformant() {
        let classic_key = ks32_server_key(CLASSIC_PARAMS);
        let one_hot_key = ks32_server_key(ONE_HOT_PARAMS);

        let other_packing_degree_params = KeySwitch32PBSParameters {
            keyswitch_key_kind: KeyswitchKeyKind::OneHot {
                packing_degree: PolynomialSize(1),
            },
            ..ONE_HOT_PARAMS
        };

        assert!(!classic_key.is_conformant(&ONE_HOT_PARAMS));
        assert!(!one_hot_key.is_conformant(&CLASSIC_PARAMS));
        assert!(!one_hot_key.is_conformant(&other_packing_degree_params));
    }

    // Test that the keyswitch of a list gives, for both kinds of keyswitch key, the keyswitch of
    // each ciphertext alone
    #[test]
    fn test_ks32_keyswitch_list_matches_the_keyswitch_of_each_ciphertext() {
        for params in [CLASSIC_PARAMS, ONE_HOT_PARAMS] {
            let keys = KEY_CACHE.get_from_param(params);
            let key = ks32_server_key(params);
            let key_switching_key = &key.key_switching_key;

            let cts: Vec<_> = (0..5).map(|msg| keys.client_key().encrypt(msg)).collect();
            let input_list = LweCiphertextList::from_container(
                cts.iter()
                    .flat_map(|ct| ct.ct.as_ref().iter().copied())
                    .collect::<Vec<_>>(),
                cts[0].ct.lwe_size(),
                cts[0].ct.ciphertext_modulus(),
            );
            let mut output_list = LweCiphertextList::new(
                0u32,
                key.intermediate_lwe_dimension().to_lwe_size(),
                input_list.lwe_ciphertext_count(),
                key.intermediate_ciphertext_modulus(),
            );

            key_switching_key.keyswitch_list(&input_list, &mut output_list);

            let mut output = LweCiphertext::new(
                0u32,
                key.intermediate_lwe_dimension().to_lwe_size(),
                key.intermediate_ciphertext_modulus(),
            );
            for (ct, output_of_list) in cts.iter().zip(output_list.iter()) {
                key_switching_key.keyswitch(&ct.ct, &mut output);
                assert_eq!(output_of_list.as_ref(), output.as_ref(), "{params:?}");
            }
        }
    }

    // Test that a key with a one-hot keyswitch key goes through versioned serialization unchanged
    #[test]
    fn test_ks32_one_hot_server_key_serialization() {
        let key = ks32_server_key(ONE_HOT_PARAMS);

        let serialized = bincode::serialize(&key.versionize()).unwrap();
        let deserialized =
            KS32AtomicPatternServerKey::unversionize(bincode::deserialize(&serialized).unwrap())
                .unwrap();

        assert_eq!(deserialized, key);
    }

    // Test that a key of the version before the keyswitch key kinds upgrades to a key with a
    // classic keyswitch key
    #[test]
    fn test_ks32_server_key_v0_upgrades_to_a_classic_keyswitch_key() {
        let key = ks32_server_key(CLASSIC_PARAMS);

        let ShortintKeyswitchKey::Classic(key_switching_key) = key.key_switching_key.clone() else {
            panic!("Classic parameters give a classic keyswitch key")
        };

        let key_v0 = KS32AtomicPatternServerKeyV0 {
            key_switching_key,
            bootstrapping_key: key.bootstrapping_key.clone(),
            ciphertext_modulus: key.ciphertext_modulus,
        };

        assert_eq!(key_v0.upgrade().unwrap(), key);
    }
}
