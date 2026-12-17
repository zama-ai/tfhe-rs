use tfhe_versionable::VersionsDispatch;

use crate::core_crypto::prelude::{Container, SeededLweOneHotKeyswitchKey, UnsignedInteger};

#[derive(VersionsDispatch)]
pub enum SeededLweOneHotKeyswitchKeyVersions<C: Container>
where
    C::Element: UnsignedInteger,
{
    V0(SeededLweOneHotKeyswitchKey<C>),
}
