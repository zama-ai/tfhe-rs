use tfhe_versionable::VersionsDispatch;

use crate::core_crypto::prelude::UnsignedInteger;
use crate::shortint::server_key::{ShortintCompressedKeyswitchKey, ShortintKeyswitchKey};

#[derive(VersionsDispatch)]
pub enum ShortintKeyswitchKeyVersions<Scalar: UnsignedInteger> {
    V0(ShortintKeyswitchKey<Scalar>),
}

#[derive(VersionsDispatch)]
pub enum ShortintCompressedKeyswitchKeyVersions<Scalar: UnsignedInteger> {
    V0(ShortintCompressedKeyswitchKey<Scalar>),
}
