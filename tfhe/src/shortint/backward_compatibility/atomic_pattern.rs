use std::convert::Infallible;

use tfhe_versionable::{Upgrade, Version, VersionsDispatch};

use crate::core_crypto::prelude::{LweKeyswitchKeyOwned, SeededLweKeyswitchKeyOwned};
use crate::shortint::atomic_pattern::compressed::ks32::CompressedKS32AtomicPatternServerKey;
use crate::shortint::atomic_pattern::compressed::standard::CompressedStandardAtomicPatternServerKey;
use crate::shortint::atomic_pattern::compressed::CompressedAtomicPatternServerKey;
use crate::shortint::atomic_pattern::{
    AtomicPatternServerKey, KS32AtomicPatternServerKey, StandardAtomicPatternServerKey,
};
use crate::shortint::server_key::{
    ShortintBootstrappingKey, ShortintCompressedBootstrappingKey, ShortintCompressedKeyswitchKey,
    ShortintKeyswitchKey,
};
use crate::shortint::{AtomicPatternKind, AtomicPatternParameters, CiphertextModulus};

#[derive(VersionsDispatch)]
pub enum AtomicPatternKindVersions {
    V0(AtomicPatternKind),
}

#[derive(VersionsDispatch)]
pub enum AtomicPatternParametersVersions {
    V0(AtomicPatternParameters),
}

#[derive(VersionsDispatch)]
pub enum AtomicPatternServerKeyVersions {
    V0(AtomicPatternServerKey),
}

#[derive(VersionsDispatch)]
pub enum StandardAtomicPatternServerKeyVersions {
    V0(StandardAtomicPatternServerKey),
}

#[derive(Version)]
pub struct KS32AtomicPatternServerKeyV0 {
    pub key_switching_key: LweKeyswitchKeyOwned<u32>,
    pub bootstrapping_key: ShortintBootstrappingKey<u32>,
    pub ciphertext_modulus: CiphertextModulus,
}

impl Upgrade<KS32AtomicPatternServerKey> for KS32AtomicPatternServerKeyV0 {
    type Error = Infallible;

    fn upgrade(self) -> Result<KS32AtomicPatternServerKey, Self::Error> {
        let Self {
            key_switching_key,
            bootstrapping_key,
            ciphertext_modulus,
        } = self;

        // Keys of this version hold a classic keyswitch key
        Ok(KS32AtomicPatternServerKey {
            key_switching_key: ShortintKeyswitchKey::Classic(key_switching_key),
            bootstrapping_key,
            ciphertext_modulus,
        })
    }
}

#[derive(VersionsDispatch)]
pub enum KS32AtomicPatternServerKeyVersions {
    V0(KS32AtomicPatternServerKeyV0),
    V1(KS32AtomicPatternServerKey),
}

#[derive(VersionsDispatch)]
pub enum CompressedAtomicPatternServerKeyVersions {
    V0(CompressedAtomicPatternServerKey),
}

#[derive(VersionsDispatch)]
pub enum CompressedStandardAtomicPatternServerKeyVersions {
    V0(CompressedStandardAtomicPatternServerKey),
}

#[derive(Version)]
pub struct CompressedKS32AtomicPatternServerKeyV0 {
    pub key_switching_key: SeededLweKeyswitchKeyOwned<u32>,
    pub bootstrapping_key: ShortintCompressedBootstrappingKey<u32>,
}

impl Upgrade<CompressedKS32AtomicPatternServerKey> for CompressedKS32AtomicPatternServerKeyV0 {
    type Error = Infallible;

    fn upgrade(self) -> Result<CompressedKS32AtomicPatternServerKey, Self::Error> {
        let Self {
            key_switching_key,
            bootstrapping_key,
        } = self;

        // Keys of this version hold a classic keyswitch key
        Ok(CompressedKS32AtomicPatternServerKey {
            key_switching_key: ShortintCompressedKeyswitchKey::Classic(key_switching_key),
            bootstrapping_key,
        })
    }
}

#[derive(VersionsDispatch)]
pub enum CompressedKS32AtomicPatternServerKeyVersions {
    V0(CompressedKS32AtomicPatternServerKeyV0),
    V1(CompressedKS32AtomicPatternServerKey),
}
