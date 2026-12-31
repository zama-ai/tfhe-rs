use crate::conformance::ParameterSetConformant;
use crate::shortint::atomic_pattern::expanded::ExpandedKS32AtomicPatternServerKey;
use crate::shortint::atomic_pattern::ks32::KS32AtomicPatternServerKey;
use crate::shortint::backward_compatibility::atomic_pattern::CompressedKS32AtomicPatternServerKeyVersions;
use crate::shortint::client_key::atomic_pattern::KS32AtomicPatternClientKey;
use crate::shortint::engine::ShortintEngine;
use crate::shortint::parameters::{KeySwitch32PBSParameters, LweDimension};
use crate::shortint::server_key::{
    ShortintCompressedBootstrappingKey, ShortintCompressedKeyswitchKey,
};

use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;

/// The definition of the compressed server key elements used in the
/// [`KeySwitch32`](crate::shortint::atomic_pattern::AtomicPatternKind::KeySwitch32) atomic pattern
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Versionize)]
#[versionize(CompressedKS32AtomicPatternServerKeyVersions)]
pub struct CompressedKS32AtomicPatternServerKey {
    pub(crate) key_switching_key: ShortintCompressedKeyswitchKey<u32>,
    pub(crate) bootstrapping_key: ShortintCompressedBootstrappingKey<u32>,
}

impl CompressedKS32AtomicPatternServerKey {
    pub fn new(cks: &KS32AtomicPatternClientKey, engine: &mut ShortintEngine) -> Self {
        let params = &cks.parameters;

        let in_key = cks.small_lwe_secret_key();

        let out_key = &cks.glwe_secret_key;

        let bootstrapping_key_base =
            engine.new_compressed_bootstrapping_key_ks32(*params, &in_key, out_key);

        // Creation of the key switching key
        let key_switching_key =
            engine.new_compressed_keyswitch_key_ks32(*params, &cks.large_lwe_secret_key(), &in_key);

        Self::from_raw_parts(key_switching_key, bootstrapping_key_base)
    }

    /// Build a key from its parts, the keyswitch key being a
    /// [`SeededLweKeyswitchKeyOwned<u32>`](crate::core_crypto::entities::SeededLweKeyswitchKeyOwned),
    /// a [`SeededLweOneHotKeyswitchKeyOwned<u32>`](crate::core_crypto::entities::SeededLweOneHotKeyswitchKeyOwned)
    /// or a [`ShortintCompressedKeyswitchKey<u32>`]
    pub fn from_raw_parts(
        key_switching_key: impl Into<ShortintCompressedKeyswitchKey<u32>>,
        bootstrapping_key: ShortintCompressedBootstrappingKey<u32>,
    ) -> Self {
        let key_switching_key = key_switching_key.into();

        assert_eq!(
            key_switching_key.input_key_lwe_dimension(),
            bootstrapping_key.output_lwe_dimension(),
            "Mismatch between the input ShortintCompressedKeyswitchKey LweDimension ({:?}) \
            and the ShortintCompressedBootstrappingKey output LweDimension ({:?})",
            key_switching_key.input_key_lwe_dimension(),
            bootstrapping_key.output_lwe_dimension()
        );

        assert_eq!(
            key_switching_key.output_key_lwe_dimension(),
            bootstrapping_key.input_lwe_dimension(),
            "Mismatch between the output ShortintCompressedKeyswitchKey LweDimension ({:?}) \
            and the ShortintCompressedBootstrappingKey input LweDimension ({:?})",
            key_switching_key.output_key_lwe_dimension(),
            bootstrapping_key.input_lwe_dimension()
        );

        Self {
            key_switching_key,
            bootstrapping_key,
        }
    }

    pub fn into_raw_parts(
        self,
    ) -> (
        ShortintCompressedKeyswitchKey<u32>,
        ShortintCompressedBootstrappingKey<u32>,
    ) {
        let Self {
            key_switching_key,
            bootstrapping_key,
        } = self;
        (key_switching_key, bootstrapping_key)
    }

    pub fn ciphertext_lwe_dimension(&self) -> LweDimension {
        // KS32 is always KeyswitchBootstrap, meaning Ciphertext is under the big LWE secret key
        self.key_switching_key.input_key_lwe_dimension()
    }

    pub fn key_switching_key(&self) -> &ShortintCompressedKeyswitchKey<u32> {
        &self.key_switching_key
    }

    pub fn bootstrapping_key(&self) -> &ShortintCompressedBootstrappingKey<u32> {
        &self.bootstrapping_key
    }

    /// Expand to standard domain without Fourier conversion.
    pub fn expand(&self) -> ExpandedKS32AtomicPatternServerKey {
        let ciphertext_modulus = self.bootstrapping_key().ciphertext_modulus();

        let key_switching_key = self.key_switching_key().decompress();
        let bootstrapping_key = self.bootstrapping_key().expand();

        ExpandedKS32AtomicPatternServerKey {
            key_switching_key,
            bootstrapping_key,
            ciphertext_modulus,
        }
    }

    pub fn decompress(&self) -> KS32AtomicPatternServerKey {
        let Self {
            key_switching_key,
            bootstrapping_key,
        } = self;

        let ciphertext_modulus = bootstrapping_key.ciphertext_modulus();

        let (key_switching_key, bootstrapping_key) = rayon::join(
            || key_switching_key.decompress(),
            || bootstrapping_key.decompress(),
        );

        KS32AtomicPatternServerKey::from_raw_parts(
            key_switching_key,
            bootstrapping_key,
            ciphertext_modulus,
        )
    }
}

impl ParameterSetConformant for CompressedKS32AtomicPatternServerKey {
    type ParameterSet = KeySwitch32PBSParameters;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self {
            key_switching_key,
            bootstrapping_key,
        } = self;

        let ksk_ok = key_switching_key.is_conformant(&parameter_set.into());
        let bsk_ok = bootstrapping_key.is_conformant(&parameter_set.into());

        ksk_ok && bsk_ok
    }
}

#[cfg(test)]
mod test {
    use tfhe_versionable::{Unversionize, Upgrade, Versionize};

    use super::*;
    use crate::shortint::backward_compatibility::atomic_pattern::CompressedKS32AtomicPatternServerKeyV0;
    use crate::shortint::client_key::atomic_pattern::AtomicPatternClientKey;
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    };
    use crate::shortint::ClientKey;

    const CLASSIC_PARAMS: KeySwitch32PBSParameters =
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128;
    const ONE_HOT_PARAMS: KeySwitch32PBSParameters =
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128;

    fn ks32_client_key(params: KeySwitch32PBSParameters) -> KS32AtomicPatternClientKey {
        match ClientKey::new(params).atomic_pattern {
            AtomicPatternClientKey::KeySwitch32(ks32_key) => ks32_key,
            AtomicPatternClientKey::Standard(_) => {
                panic!("KS32 parameters give a KS32 client key")
            }
        }
    }

    // Test that the compressed key holds a keyswitch key of the kind of the parameters, and that
    // decompression and expansion give the same keyswitch key, conformant to the parameters
    #[test]
    fn test_compressed_ks32_keyswitch_key_kind_follows_the_parameters() {
        for params in [CLASSIC_PARAMS, ONE_HOT_PARAMS] {
            let cks = ks32_client_key(params);
            let compressed_key = ShortintEngine::with_thread_local_mut(|engine| {
                CompressedKS32AtomicPatternServerKey::new(&cks, engine)
            });

            assert_eq!(
                compressed_key.key_switching_key().kind(),
                params.keyswitch_key_kind()
            );
            assert!(compressed_key.is_conformant(&params));

            let decompressed_key = compressed_key.decompress();
            let expanded_key = compressed_key.expand();

            assert!(decompressed_key.is_conformant(&params));
            assert_eq!(
                expanded_key.key_switching_key,
                decompressed_key.key_switching_key
            );
        }
    }

    // Test that conformance checks the kind of the compressed keyswitch key
    #[test]
    fn test_compressed_ks32_server_key_of_another_keyswitch_key_kind_is_not_conformant() {
        let [classic_key, one_hot_key] = [CLASSIC_PARAMS, ONE_HOT_PARAMS].map(|params| {
            let cks = ks32_client_key(params);
            ShortintEngine::with_thread_local_mut(|engine| {
                CompressedKS32AtomicPatternServerKey::new(&cks, engine)
            })
        });

        assert!(!classic_key.is_conformant(&ONE_HOT_PARAMS));
        assert!(!one_hot_key.is_conformant(&CLASSIC_PARAMS));
    }

    // Test that a compressed key with a one-hot keyswitch key goes through versioned serialization
    // unchanged
    #[test]
    fn test_compressed_ks32_one_hot_server_key_serialization() {
        let cks = ks32_client_key(ONE_HOT_PARAMS);
        let key = ShortintEngine::with_thread_local_mut(|engine| {
            CompressedKS32AtomicPatternServerKey::new(&cks, engine)
        });

        let serialized = bincode::serialize(&key.versionize()).unwrap();
        let deserialized = CompressedKS32AtomicPatternServerKey::unversionize(
            bincode::deserialize(&serialized).unwrap(),
        )
        .unwrap();

        assert_eq!(deserialized, key);
    }

    // Test that a compressed key of the version before the keyswitch key kinds upgrades to a key
    // with a classic keyswitch key
    #[test]
    fn test_compressed_ks32_server_key_v0_upgrades_to_a_classic_keyswitch_key() {
        let cks = ks32_client_key(CLASSIC_PARAMS);
        let key = ShortintEngine::with_thread_local_mut(|engine| {
            CompressedKS32AtomicPatternServerKey::new(&cks, engine)
        });

        let ShortintCompressedKeyswitchKey::Classic(key_switching_key) =
            key.key_switching_key().clone()
        else {
            panic!("Classic parameters give a classic keyswitch key")
        };

        let key_v0 = CompressedKS32AtomicPatternServerKeyV0 {
            key_switching_key,
            bootstrapping_key: key.bootstrapping_key().clone(),
        };

        assert_eq!(key_v0.upgrade().unwrap(), key);
    }
}
