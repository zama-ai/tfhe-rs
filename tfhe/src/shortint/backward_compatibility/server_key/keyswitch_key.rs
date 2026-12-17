use tfhe_versionable::VersionsDispatch;

use crate::core_crypto::prelude::UnsignedInteger;
use crate::shortint::server_key::ShortintKeyswitchKey;

#[derive(VersionsDispatch)]
pub enum ShortintKeyswitchKeyVersions<Scalar: UnsignedInteger> {
    V0(ShortintKeyswitchKey<Scalar>),
}
