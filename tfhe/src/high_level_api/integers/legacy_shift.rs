use super::{FheIntegerType, FheUint, FheUintId};
use crate::core_crypto::prelude::{CastFrom, UnsignedNumeric};
use crate::high_level_api::global_state::with_internal_keys;
use crate::high_level_api::keys::InternalServerKey;
use crate::high_level_api::traits::LegacyShift;
#[cfg(feature = "gpu")]
use crate::high_level_api::traits::{LegacyLeftShiftSizeOnGpu, LegacyRightShiftSizeOnGpu};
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
            InternalServerKey::Cuda(cuda_key) => {
                let streams = &cuda_key.streams;
                let result = cuda_key.pbs_key().legacy_shift().scalar_left_shift(
                    &*self.on_gpu(streams),
                    amount,
                    streams,
                );
                Self::from_gpu(
                    result,
                    cuda_key.tag.clone(),
                    ReRandomizationMetadata::default(),
                )
            }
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
            InternalServerKey::Cuda(cuda_key) => {
                let streams = &cuda_key.streams;
                let result = cuda_key.pbs_key().legacy_shift().scalar_right_shift(
                    &*self.on_gpu(streams),
                    amount,
                    streams,
                );
                Self::from_gpu(
                    result,
                    cuda_key.tag.clone(),
                    ReRandomizationMetadata::default(),
                )
            }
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
            InternalServerKey::Cuda(cuda_key) => {
                let streams = &cuda_key.streams;
                let result = cuda_key.pbs_key().legacy_shift().left_shift(
                    &*self.on_gpu(streams),
                    &amount.on_gpu(streams),
                    streams,
                );
                Self::from_gpu(
                    result,
                    cuda_key.tag.clone(),
                    ReRandomizationMetadata::default(),
                )
            }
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
            InternalServerKey::Cuda(cuda_key) => {
                let streams = &cuda_key.streams;
                let result = cuda_key.pbs_key().legacy_shift().right_shift(
                    &*self.on_gpu(streams),
                    &amount.on_gpu(streams),
                    streams,
                );
                Self::from_gpu(
                    result,
                    cuda_key.tag.clone(),
                    ReRandomizationMetadata::default(),
                )
            }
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

#[cfg(feature = "gpu")]
impl<T, S> LegacyLeftShiftSizeOnGpu<S> for T
where
    T: FheIntegerType,
    S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    u64: CastFrom<S>,
{
    fn get_legacy_left_shift_size_on_gpu(&self, _amount: S) -> u64 {
        with_internal_keys(|key| {
            if let InternalServerKey::Cuda(cuda_key) = key {
                let streams = &cuda_key.streams;
                cuda_key
                    .pbs_key()
                    .legacy_shift()
                    .get_scalar_left_shift_size_on_gpu(&*self.on_gpu(streams), streams)
            } else {
                0
            }
        })
    }
}

#[cfg(feature = "gpu")]
impl<T, S> LegacyRightShiftSizeOnGpu<S> for T
where
    T: FheIntegerType,
    S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
    u64: CastFrom<S>,
{
    fn get_legacy_right_shift_size_on_gpu(&self, _amount: S) -> u64 {
        with_internal_keys(|key| {
            if let InternalServerKey::Cuda(cuda_key) = key {
                let streams = &cuda_key.streams;
                cuda_key
                    .pbs_key()
                    .legacy_shift()
                    .get_scalar_right_shift_size_on_gpu(&*self.on_gpu(streams), streams)
            } else {
                0
            }
        })
    }
}

#[cfg(feature = "gpu")]
impl<T: FheIntegerType, Id: FheUintId> LegacyLeftShiftSizeOnGpu<&FheUint<Id>> for T {
    fn get_legacy_left_shift_size_on_gpu(&self, amount: &FheUint<Id>) -> u64 {
        with_internal_keys(|key| {
            if let InternalServerKey::Cuda(cuda_key) = key {
                let streams = &cuda_key.streams;
                cuda_key
                    .pbs_key()
                    .legacy_shift()
                    .get_left_shift_size_on_gpu(
                        &*self.on_gpu(streams),
                        &amount.on_gpu(streams),
                        streams,
                    )
            } else {
                0
            }
        })
    }
}

#[cfg(feature = "gpu")]
impl<T: FheIntegerType, Id: FheUintId> LegacyRightShiftSizeOnGpu<&FheUint<Id>> for T {
    fn get_legacy_right_shift_size_on_gpu(&self, amount: &FheUint<Id>) -> u64 {
        with_internal_keys(|key| {
            if let InternalServerKey::Cuda(cuda_key) = key {
                let streams = &cuda_key.streams;
                cuda_key
                    .pbs_key()
                    .legacy_shift()
                    .get_right_shift_size_on_gpu(
                        &*self.on_gpu(streams),
                        &amount.on_gpu(streams),
                        streams,
                    )
            } else {
                0
            }
        })
    }
}
