use super::{FheIntegerType, FheUint, FheUintId};
use crate::core_crypto::prelude::{CastFrom, UnsignedNumeric};
use crate::high_level_api::global_state::with_internal_keys;
use crate::high_level_api::keys::InternalServerKey;
use crate::high_level_api::traits::LegacyShift;
use crate::ReRandomizationMetadata;
use std::ops::Rem;

impl<T, S> LegacyShift<S> for T
where
    T: FheIntegerType,
    S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    u64: CastFrom<S>,
{
    fn legacy_left_shift(&self, amount: S) -> Self {
        with_internal_keys(|key| match key {
            InternalServerKey::Cpu(key) => {
                let result = key
                    .pbs_key()
                    .legacy_shift()
                    .scalar_left_shift_parallelized(&*self.on_cpu(), amount);
                Self::from_cpu(result, key.tag.clone(), ReRandomizationMetadata::default())
            }
            #[cfg(feature = "gpu")]
            InternalServerKey::Cuda(_) => panic!("CUDA does not support legacy shifts yet"),
            #[cfg(feature = "hpu")]
            InternalServerKey::Hpu(_) => panic!("HPU does not support legacy shifts yet"),
        })
    }

    fn legacy_right_shift(&self, amount: S) -> Self {
        with_internal_keys(|key| match key {
            InternalServerKey::Cpu(key) => {
                let result = key
                    .pbs_key()
                    .legacy_shift()
                    .scalar_right_shift_parallelized(&*self.on_cpu(), amount);
                Self::from_cpu(result, key.tag.clone(), ReRandomizationMetadata::default())
            }
            #[cfg(feature = "gpu")]
            InternalServerKey::Cuda(_) => panic!("CUDA does not support legacy shifts yet"),
            #[cfg(feature = "hpu")]
            InternalServerKey::Hpu(_) => panic!("HPU does not support legacy shifts yet"),
        })
    }
}

impl<T: FheIntegerType, Id: FheUintId> LegacyShift<&FheUint<Id>> for T {
    fn legacy_left_shift(&self, amount: &FheUint<Id>) -> Self {
        with_internal_keys(|key| match key {
            InternalServerKey::Cpu(key) => {
                let result = key
                    .pbs_key()
                    .legacy_shift()
                    .left_shift_parallelized(&*self.on_cpu(), &amount.on_cpu());
                Self::from_cpu(result, key.tag.clone(), ReRandomizationMetadata::default())
            }
            #[cfg(feature = "gpu")]
            InternalServerKey::Cuda(_) => panic!("CUDA does not support legacy shifts yet"),
            #[cfg(feature = "hpu")]
            InternalServerKey::Hpu(_) => panic!("HPU does not support legacy shifts yet"),
        })
    }

    fn legacy_right_shift(&self, amount: &FheUint<Id>) -> Self {
        with_internal_keys(|key| match key {
            InternalServerKey::Cpu(key) => {
                let result = key
                    .pbs_key()
                    .legacy_shift()
                    .right_shift_parallelized(&*self.on_cpu(), &amount.on_cpu());
                Self::from_cpu(result, key.tag.clone(), ReRandomizationMetadata::default())
            }
            #[cfg(feature = "gpu")]
            InternalServerKey::Cuda(_) => panic!("CUDA does not support legacy shifts yet"),
            #[cfg(feature = "hpu")]
            InternalServerKey::Hpu(_) => panic!("HPU does not support legacy shifts yet"),
        })
    }
}

impl<T: FheIntegerType, Id: FheUintId> LegacyShift<FheUint<Id>> for T {
    fn legacy_left_shift(&self, amount: FheUint<Id>) -> Self {
        self.legacy_left_shift(&amount)
    }

    fn legacy_right_shift(&self, amount: FheUint<Id>) -> Self {
        self.legacy_right_shift(&amount)
    }
}
