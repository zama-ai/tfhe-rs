use tfhe_versionable::VersionsDispatch;

use crate::core_crypto::prelude::{Container, LweOneHotKeyswitchKey, UnsignedInteger};

#[derive(VersionsDispatch)]
pub enum LweOneHotKeyswitchKeyVersions<C: Container>
where
    C::Element: UnsignedInteger,
{
    V0(LweOneHotKeyswitchKey<C>),
}
