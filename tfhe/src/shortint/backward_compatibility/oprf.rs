use std::convert::Infallible;

use tfhe_versionable::{Upgrade, Version, VersionsDispatch};

use crate::core_crypto::prelude::{
    Container, FourierLweBootstrapKey, FourierLweMultiBitBootstrapKey, ThreadCount,
};
use crate::shortint::oprf::{
    AtomicPatternOprfPrivateKey, CompressedOprfBootstrappingKey, CompressedOprfServerKey,
    GenericOprfServerKey, OprfBootstrappingKey, OprfPrivateKey,
};
use tfhe_fft::c64;

#[derive(Version)]
pub enum OprfBootstrappingKeyV0<C: Container<Element = c64>> {
    Classic {
        bsk: FourierLweBootstrapKey<C>,
    },
    MultiBit {
        fourier_bsk: FourierLweMultiBitBootstrapKey<C>,
        thread_count: ThreadCount,
        deterministic_execution: bool,
    },
}

impl<C: Container<Element = c64>> Upgrade<OprfBootstrappingKey<C>> for OprfBootstrappingKeyV0<C> {
    type Error = Infallible;

    fn upgrade(self) -> Result<OprfBootstrappingKey<C>, Self::Error> {
        Ok(match self {
            Self::Classic { bsk } => OprfBootstrappingKey::Classic { bsk },
            // The thread count is recomputed from the key when it is used
            Self::MultiBit {
                fourier_bsk,
                thread_count: _,
                deterministic_execution,
            } => OprfBootstrappingKey::MultiBit {
                fourier_bsk,
                deterministic_execution,
            },
        })
    }
}

#[derive(VersionsDispatch)]
pub enum OprfBootstrappingKeyVersions<C: Container<Element = c64>> {
    V0(OprfBootstrappingKeyV0<C>),
    V1(OprfBootstrappingKey<C>),
}

#[derive(VersionsDispatch)]
pub enum AtomicPatternOprfPrivateKeyVersions {
    V0(AtomicPatternOprfPrivateKey),
}

#[derive(VersionsDispatch)]
pub enum OprfPrivateKeyVersions {
    V0(OprfPrivateKey),
}

#[derive(VersionsDispatch)]
pub enum GenericOprfServerKeyVersions<C: Container<Element = c64>> {
    V0(GenericOprfServerKey<C>),
}

#[derive(VersionsDispatch)]
pub enum CompressedOprfBootstrappingKeyVersions {
    V0(CompressedOprfBootstrappingKey),
}

#[derive(VersionsDispatch)]
pub enum CompressedOprfServerKeyVersions {
    V0(CompressedOprfServerKey),
}
