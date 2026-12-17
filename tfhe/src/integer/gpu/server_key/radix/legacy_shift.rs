use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::{CastFrom, UnsignedNumeric};
use crate::integer::gpu::ciphertext::{CudaIntegerRadixCiphertext, CudaUnsignedRadixCiphertext};
use crate::integer::gpu::server_key::CudaDynamicKeyswitchingKey;
use crate::integer::gpu::{
    cuda_backend_get_full_propagate_assign_size_on_gpu, cuda_backend_get_legacy_shift_size_on_gpu,
    cuda_backend_unchecked_legacy_shift_assign, CudaServerKey, ShiftRotateType,
};
use crate::integer::server_key::radix_parallel::scalar_rotate::reduce_scalar_rotate_amount;

use std::ops::Rem;

pub(crate) struct CudaLegacyShift<'a>(&'a CudaServerKey);

impl CudaServerKey {
    pub(crate) fn legacy_shift(&self) -> CudaLegacyShift<'_> {
        assert!(
            self.message_modulus.0 == 4 && self.carry_modulus.0 == 4,
            "legacy shift requires 2 message bits and 2 carry bits"
        );
        CudaLegacyShift(self)
    }
}

impl CudaLegacyShift<'_> {
    /// The legacy shift takes an amount with as many blocks as the value. It reads only the low
    /// ceil(log2(bit width)) bits of the amount, which fit in these blocks: trimming the amount or
    /// padding it with zeros does not change the result.
    fn resize_amount(
        &self,
        amount: &CudaUnsignedRadixCiphertext,
        num_blocks: usize,
        streams: &CudaStreams,
    ) -> Option<CudaUnsignedRadixCiphertext> {
        let amount_blocks = amount.as_ref().d_blocks.lwe_ciphertext_count().0;
        match amount_blocks.cmp(&num_blocks) {
            std::cmp::Ordering::Equal => None,
            std::cmp::Ordering::Greater => Some(self.0.trim_radix_blocks_msb(
                amount,
                amount_blocks - num_blocks,
                streams,
            )),
            std::cmp::Ordering::Less => Some(self.0.extend_radix_with_trivial_zero_blocks_msb(
                amount,
                num_blocks - amount_blocks,
                streams,
            )),
        }
    }

    fn shift<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &CudaUnsignedRadixCiphertext,
        shift_type: ShiftRotateType,
        streams: &CudaStreams,
    ) -> T {
        let mut result = ct.duplicate(streams);
        let num_blocks = result.as_ref().d_blocks.lwe_ciphertext_count().0;
        if num_blocks == 0 {
            return result;
        }
        if !result.is_clean() {
            self.0.full_propagate_assign(&mut result, streams);
        }
        let cleaned_amount;
        let amount = if amount.is_clean() {
            amount
        } else {
            let mut tmp = amount.duplicate(streams);
            self.0.full_propagate_assign(&mut tmp, streams);
            cleaned_amount = tmp;
            &cleaned_amount
        };
        let resized_amount = self.resize_amount(amount, num_blocks, streams);
        let amount = resized_amount.as_ref().unwrap_or(amount);

        let key = self.0;
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &key.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };
        unsafe {
            cuda_backend_unchecked_legacy_shift_assign(
                streams,
                result.as_mut(),
                amount.as_ref(),
                &computing_ks_key.d_vec,
                key.message_modulus,
                key.carry_modulus,
                &key.bootstrapping_key,
                computing_ks_key.params_ffi(),
                shift_type,
                T::IS_SIGNED,
            );
        }
        result
    }

    /// Covers the output, duplicated from `ct` and propagated in place if dirty, then the
    /// propagated copy of a dirty amount, the amount resized to the block count of `ct`, and the
    /// legacy shift. Left and right shifts, signed or not, use the same amount of memory: the
    /// legacy shift buffer does not depend on the direction, and the signed right shift copies the
    /// sign bit into existing buffers.
    fn get_shift_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &CudaUnsignedRadixCiphertext,
        shift_type: ShiftRotateType,
        streams: &CudaStreams,
    ) -> u64 {
        let key = self.0;
        let output_size = key.get_ciphertext_size_on_gpu(ct);
        let num_blocks = ct.as_ref().d_blocks.lwe_ciphertext_count().0;
        if num_blocks == 0 {
            return output_size;
        }
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &key.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };
        let full_prop_mem = |num_blocks: usize| {
            cuda_backend_get_full_propagate_assign_size_on_gpu(
                streams,
                &key.bootstrapping_key,
                computing_ks_key.params_ffi(),
                num_blocks as u32,
                key.message_modulus,
                key.carry_modulus,
            )
        };

        let ct_full_prop_mem = if ct.is_clean() {
            0
        } else {
            full_prop_mem(num_blocks)
        };

        let amount_blocks = amount.as_ref().d_blocks.lwe_ciphertext_count().0;
        let (amount_copy, amount_full_prop_mem) = if amount.is_clean() {
            (0, 0)
        } else {
            (
                key.get_ciphertext_size_on_gpu(amount),
                full_prop_mem(amount_blocks),
            )
        };
        let resized_amount_size = if amount_blocks == num_blocks {
            0
        } else {
            output_size
        };
        let shift_mem = cuda_backend_get_legacy_shift_size_on_gpu(
            streams,
            key.message_modulus,
            key.carry_modulus,
            &key.bootstrapping_key,
            computing_ks_key.params_ffi(),
            num_blocks as u32,
            shift_type,
            T::IS_SIGNED,
        );

        output_size
            + ct_full_prop_mem
                .max(amount_copy + amount_full_prop_mem.max(resized_amount_size + shift_mem))
    }

    pub(crate) fn get_left_shift_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> u64 {
        self.get_shift_size_on_gpu(ct, amount, ShiftRotateType::LeftShift, streams)
    }

    pub(crate) fn get_right_shift_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> u64 {
        self.get_shift_size_on_gpu(ct, amount, ShiftRotateType::RightShift, streams)
    }

    /// The scalar legacy shift is the regular scalar shift by a reduced amount
    pub(crate) fn get_scalar_left_shift_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        streams: &CudaStreams,
    ) -> u64 {
        self.0.get_scalar_left_shift_size_on_gpu(ct, streams)
    }

    pub(crate) fn get_scalar_right_shift_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        streams: &CudaStreams,
    ) -> u64 {
        self.0.get_scalar_right_shift_size_on_gpu(ct, streams)
    }

    pub(crate) fn left_shift<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> T {
        self.shift(ct, amount, ShiftRotateType::LeftShift, streams)
    }

    pub(crate) fn right_shift<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> T {
        self.shift(ct, amount, ShiftRotateType::RightShift, streams)
    }

    fn scalar_amount<T, S>(ct: &T, amount: S) -> u64
    where
        T: CudaIntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
        u64: CastFrom<S>,
    {
        let width = ct.as_ref().d_blocks.lwe_ciphertext_count().0 as u64 * 2;
        if width == 0 {
            return 0;
        }
        reduce_scalar_rotate_amount(amount, width)
    }

    pub(crate) fn scalar_left_shift<T, S>(&self, ct: &T, amount: S, streams: &CudaStreams) -> T
    where
        T: CudaIntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
        u64: CastFrom<S>,
    {
        let amount = Self::scalar_amount(ct, amount);
        self.0.scalar_left_shift::<u64, _>(ct, amount, streams)
    }

    pub(crate) fn scalar_right_shift<T, S>(&self, ct: &T, amount: S, streams: &CudaStreams) -> T
    where
        T: CudaIntegerRadixCiphertext,
        S: UnsignedNumeric + CastFrom<u64> + Rem<Output = S>,
        u64: CastFrom<S>,
    {
        let amount = Self::scalar_amount(ct, amount);
        self.0.scalar_right_shift::<u64, _>(ct, amount, streams)
    }
}
