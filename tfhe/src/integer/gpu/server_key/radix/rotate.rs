use crate::core_crypto::gpu::CudaStreams;
use crate::integer::bigint::{U1024, U2048};
use crate::integer::gpu::ciphertext::{CudaIntegerRadixCiphertext, CudaUnsignedRadixCiphertext};
use crate::integer::gpu::server_key::CudaDynamicKeyswitchingKey;
use crate::integer::gpu::{
    cuda_backend_get_full_propagate_assign_size_on_gpu, cuda_backend_get_rotate_left_size_on_gpu,
    cuda_backend_get_rotate_right_size_on_gpu, cuda_backend_unchecked_rotate_left_assign,
    cuda_backend_unchecked_rotate_right_assign, CudaServerKey, UnsignedScalarDivisor,
};
use crate::integer::{U256, U512};

impl CudaServerKey {
    /// A rotation by amount is a rotation by amount % num_bits, with num_bits the bit width of
    /// ct. The barrel shifters of the backend read only the low bits of amount, and dropping the
    /// others can change the rotation, as in the example at amount_rem_mem in
    /// int_shift_and_rotate_buffer. The backend then computes the remainder first, by dividing
    /// amount by num_bits.
    ///
    /// Returns num_bits as the divisor of that division, or None when the backend needs no
    /// division.
    fn rotation_amount_divisor<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        amount: &CudaUnsignedRadixCiphertext,
    ) -> Option<UnsignedScalarDivisor> {
        let bits_per_block = self.message_modulus.0.ilog2();
        let num_bits =
            u64::from(bits_per_block) * ct.as_ref().d_blocks.lwe_ciphertext_count().0 as u64;
        let amount_blocks = amount.as_ref().d_blocks.lwe_ciphertext_count().0 as u32;
        let amount_bits = bits_per_block * amount_blocks;
        // At most one bit set: a power of two, or the 0 of an empty radix. Otherwise the barrel
        // shifters read ilog2(num_bits) + 1 bits of the amount, so an amount with no more bits
        // is read whole.
        if num_bits.count_ones() <= 1 || amount_bits <= num_bits.ilog2() + 1 {
            return None;
        }
        // The divisor type has at least as many bits as the numerator, here the amount
        let modulus = self.message_modulus;
        Some(match amount_bits {
            0..=64 => UnsignedScalarDivisor::new(num_bits, amount_blocks, modulus),
            65..=128 => UnsignedScalarDivisor::new(u128::from(num_bits), amount_blocks, modulus),
            129..=256 => UnsignedScalarDivisor::new(U256::from(num_bits), amount_blocks, modulus),
            257..=512 => UnsignedScalarDivisor::new(U512::from(num_bits), amount_blocks, modulus),
            513..=1024 => UnsignedScalarDivisor::new(U1024::from(num_bits), amount_blocks, modulus),
            1025..=2048 => {
                UnsignedScalarDivisor::new(U2048::from(num_bits), amount_blocks, modulus)
            }
            _ => panic!(
                "rotations by an `amount` that encrypts more than 2048 bits are not supported, \
                got {amount_bits} bits, consider casting the amount to a smaller radix"
            ),
        })
    }

    pub(crate) fn unchecked_rotate_right_assign<T>(
        &self,
        ct: &mut T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) where
        T: CudaIntegerRadixCiphertext,
    {
        let lwe_ciphertext_count = ct.as_ref().d_blocks.lwe_ciphertext_count();
        let is_signed = T::IS_SIGNED;
        let amount_divisor = self.rotation_amount_divisor(ct, rotate);
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        unsafe {
            assert_eq!(
                computing_ks_key.output_key_lwe_size().to_lwe_dimension(),
                self.bootstrapping_key.input_lwe_dimension(),
                "KS key output LWE dimension mismatch with BSK input LWE dimension"
            );
            assert_eq!(
                computing_ks_key.input_key_lwe_size().to_lwe_dimension(),
                self.bootstrapping_key.output_lwe_dimension(),
                "KS key input LWE dimension mismatch with BSK big LWE dimension"
            );
            cuda_backend_unchecked_rotate_right_assign(
                streams,
                ct.as_mut(),
                rotate.as_ref(),
                &computing_ks_key.d_vec,
                self.message_modulus,
                self.carry_modulus,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
                lwe_ciphertext_count.0 as u32,
                is_signed,
                amount_divisor.as_ref(),
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn unchecked_rotate_right<T>(
        &self,
        ct: &T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> T
    where
        T: CudaIntegerRadixCiphertext,
    {
        let mut result = ct.duplicate(streams);
        self.unchecked_rotate_right_assign(&mut result, rotate, streams);
        result
    }

    pub(crate) fn unchecked_rotate_left_assign<T>(
        &self,
        ct: &mut T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) where
        T: CudaIntegerRadixCiphertext,
    {
        let lwe_ciphertext_count = ct.as_ref().d_blocks.lwe_ciphertext_count();
        let is_signed = T::IS_SIGNED;
        let amount_divisor = self.rotation_amount_divisor(ct, rotate);
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        unsafe {
            assert_eq!(
                computing_ks_key.output_key_lwe_size().to_lwe_dimension(),
                self.bootstrapping_key.input_lwe_dimension(),
                "KS key output LWE dimension mismatch with BSK input LWE dimension"
            );
            assert_eq!(
                computing_ks_key.input_key_lwe_size().to_lwe_dimension(),
                self.bootstrapping_key.output_lwe_dimension(),
                "KS key input LWE dimension mismatch with BSK big LWE dimension"
            );
            cuda_backend_unchecked_rotate_left_assign(
                streams,
                ct.as_mut(),
                rotate.as_ref(),
                &computing_ks_key.d_vec,
                self.message_modulus,
                self.carry_modulus,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
                lwe_ciphertext_count.0 as u32,
                is_signed,
                amount_divisor.as_ref(),
            );
        }
    }

    #[cfg(test)]
    pub(crate) fn unchecked_rotate_left<T>(
        &self,
        ct: &T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> T
    where
        T: CudaIntegerRadixCiphertext,
    {
        let mut result = ct.duplicate(streams);
        self.unchecked_rotate_left_assign(&mut result, rotate, streams);
        result
    }

    /// Computes homomorphically a right rotate by an encrypted amount
    ///
    /// The result is returned as a new ciphertext.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// let size = 4;
    /// // Generate the client key and the server key:
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 128u8;
    /// let rotate = 2u8;
    ///
    /// let ct = cks.encrypt(msg);
    /// let rotate_ct = cks.encrypt(rotate);
    /// // Copy to GPU
    /// let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
    /// let d_rotate_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&rotate_ct, &streams);
    ///
    /// let d_ct_res = sks.rotate_right(&d_ct, &d_rotate_ct, &streams);
    ///
    /// // Copy back to CPU
    /// let ct_res = d_ct_res.to_radix_ciphertext(&streams);
    ///
    /// // Decrypt:
    /// let dec_result: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(dec_result, msg.rotate_right(rotate as u32) as u64);
    /// ```
    pub fn rotate_right<T>(
        &self,
        ct: &T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> T
    where
        T: CudaIntegerRadixCiphertext,
    {
        let mut tmp_lhs: T;
        let mut tmp_rhs: CudaUnsignedRadixCiphertext;

        let (lhs, rhs) = match (ct.is_clean(), rotate.is_clean()) {
            (true, true) => (ct, rotate),
            (true, false) => {
                tmp_rhs = rotate.duplicate(streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (ct, &tmp_rhs)
            }
            (false, true) => {
                tmp_lhs = ct.duplicate(streams);
                self.full_propagate_assign(&mut tmp_lhs, streams);
                (&tmp_lhs, rotate)
            }
            (false, false) => {
                tmp_lhs = ct.duplicate(streams);
                tmp_rhs = rotate.duplicate(streams);

                self.full_propagate_assign(&mut tmp_lhs, streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (&tmp_lhs, &tmp_rhs)
            }
        };

        let mut result = lhs.duplicate(streams);
        self.unchecked_rotate_right_assign(&mut result, rhs, streams);
        result
    }

    pub fn rotate_right_assign<T>(
        &self,
        ct: &mut T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) where
        T: CudaIntegerRadixCiphertext,
    {
        let mut tmp_rhs: CudaUnsignedRadixCiphertext;

        let (lhs, rhs) = match (ct.is_clean(), rotate.is_clean()) {
            (true, true) => (ct, rotate),
            (true, false) => {
                tmp_rhs = rotate.duplicate(streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (ct, &tmp_rhs)
            }
            (false, true) => {
                self.full_propagate_assign(ct, streams);
                (ct, rotate)
            }
            (false, false) => {
                tmp_rhs = rotate.duplicate(streams);

                self.full_propagate_assign(ct, streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (ct, &tmp_rhs)
            }
        };

        self.unchecked_rotate_right_assign(lhs, rhs, streams);
    }

    /// Computes homomorphically a right rotate by an encrypted amount
    ///
    /// The result is returned as a new ciphertext.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// let size = 4;
    /// // Generate the client key and the server key:
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     size,
    ///     &streams,
    /// );
    ///
    /// let msg = 128u8;
    /// let rotate = 2u8;
    ///
    /// let ct = cks.encrypt(msg);
    /// let rotate_ct = cks.encrypt(rotate);
    /// // Copy to GPU
    /// let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
    /// let d_rotate_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&rotate_ct, &streams);
    ///
    /// let d_ct_res = sks.rotate_left(&d_ct, &d_rotate_ct, &streams);
    ///
    /// // Copy back to CPU
    /// let ct_res = d_ct_res.to_radix_ciphertext(&streams);
    ///
    /// // Decrypt:
    /// let dec_result: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(dec_result, msg.rotate_left(rotate as u32) as u64);
    /// ```
    pub fn rotate_left<T>(
        &self,
        ct: &T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> T
    where
        T: CudaIntegerRadixCiphertext,
    {
        let mut tmp_lhs: T;
        let mut tmp_rhs: CudaUnsignedRadixCiphertext;

        let (lhs, rhs) = match (ct.is_clean(), rotate.is_clean()) {
            (true, true) => (ct, rotate),
            (true, false) => {
                tmp_rhs = rotate.duplicate(streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (ct, &tmp_rhs)
            }
            (false, true) => {
                tmp_lhs = ct.duplicate(streams);
                self.full_propagate_assign(&mut tmp_lhs, streams);
                (&tmp_lhs, rotate)
            }
            (false, false) => {
                tmp_lhs = ct.duplicate(streams);
                tmp_rhs = rotate.duplicate(streams);

                self.full_propagate_assign(&mut tmp_lhs, streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (&tmp_lhs, &tmp_rhs)
            }
        };

        let mut result = lhs.duplicate(streams);
        self.unchecked_rotate_left_assign(&mut result, rhs, streams);
        result
    }

    pub fn rotate_left_assign<T>(
        &self,
        ct: &mut T,
        rotate: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) where
        T: CudaIntegerRadixCiphertext,
    {
        let mut tmp_rhs: CudaUnsignedRadixCiphertext;

        let (lhs, rhs) = match (ct.is_clean(), rotate.is_clean()) {
            (true, true) => (ct, rotate),
            (true, false) => {
                tmp_rhs = rotate.duplicate(streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (ct, &tmp_rhs)
            }
            (false, true) => {
                self.full_propagate_assign(ct, streams);
                (ct, rotate)
            }
            (false, false) => {
                tmp_rhs = rotate.duplicate(streams);

                self.full_propagate_assign(ct, streams);
                self.full_propagate_assign(&mut tmp_rhs, streams);
                (ct, &tmp_rhs)
            }
        };

        self.unchecked_rotate_left_assign(lhs, rhs, streams);
    }

    pub fn get_rotate_left_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct_left: &T,
        ct_right: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> u64 {
        assert_eq!(
            ct_left.as_ref().d_blocks.lwe_dimension(),
            ct_right.as_ref().d_blocks.lwe_dimension()
        );
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        let full_prop_mem = cuda_backend_get_full_propagate_assign_size_on_gpu(
            streams,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            ct_left.as_ref().d_blocks.lwe_ciphertext_count().0 as u32,
            self.message_modulus,
            self.carry_modulus,
        );
        // Dirty operands are duplicated then propagated; the copies stay alive until the end. The
        // output is duplicated from the (clean) lhs after the propagations.
        let lhs_copy = if ct_left.is_clean() {
            0
        } else {
            self.get_ciphertext_size_on_gpu(ct_left)
        };
        let rhs_copy = if ct_right.is_clean() {
            0
        } else {
            self.get_ciphertext_size_on_gpu(ct_right)
        };
        let actual_full_prop_mem = if lhs_copy + rhs_copy == 0 {
            0
        } else {
            full_prop_mem
        };
        let output_size = self.get_ciphertext_size_on_gpu(ct_left);

        let lwe_ciphertext_count = ct_left.as_ref().d_blocks.lwe_ciphertext_count();

        assert_eq!(
            computing_ks_key.output_key_lwe_size().to_lwe_dimension(),
            self.bootstrapping_key.input_lwe_dimension(),
            "KS key output LWE dimension mismatch with BSK input LWE dimension"
        );
        assert_eq!(
            computing_ks_key.input_key_lwe_size().to_lwe_dimension(),
            self.bootstrapping_key.output_lwe_dimension(),
            "KS key input LWE dimension mismatch with BSK big LWE dimension"
        );
        let rotate_mem = cuda_backend_get_rotate_left_size_on_gpu(
            streams,
            self.message_modulus,
            self.carry_modulus,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            lwe_ciphertext_count.0 as u32,
            ct_right.as_ref().d_blocks.lwe_ciphertext_count().0 as u32,
            T::IS_SIGNED,
            self.rotation_amount_divisor(ct_left, ct_right).as_ref(),
        );
        lhs_copy + rhs_copy + actual_full_prop_mem.max(output_size + rotate_mem)
    }

    pub fn get_rotate_right_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct_left: &T,
        ct_right: &CudaUnsignedRadixCiphertext,
        streams: &CudaStreams,
    ) -> u64 {
        assert_eq!(
            ct_left.as_ref().d_blocks.lwe_dimension(),
            ct_right.as_ref().d_blocks.lwe_dimension()
        );
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        let full_prop_mem = cuda_backend_get_full_propagate_assign_size_on_gpu(
            streams,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            ct_left.as_ref().d_blocks.lwe_ciphertext_count().0 as u32,
            self.message_modulus,
            self.carry_modulus,
        );
        // Dirty operands are duplicated then propagated; the copies stay alive until the end. The
        // output is duplicated from the (clean) lhs after the propagations.
        let lhs_copy = if ct_left.is_clean() {
            0
        } else {
            self.get_ciphertext_size_on_gpu(ct_left)
        };
        let rhs_copy = if ct_right.is_clean() {
            0
        } else {
            self.get_ciphertext_size_on_gpu(ct_right)
        };
        let actual_full_prop_mem = if lhs_copy + rhs_copy == 0 {
            0
        } else {
            full_prop_mem
        };
        let output_size = self.get_ciphertext_size_on_gpu(ct_left);

        let lwe_ciphertext_count = ct_left.as_ref().d_blocks.lwe_ciphertext_count();

        assert_eq!(
            computing_ks_key.output_key_lwe_size().to_lwe_dimension(),
            self.bootstrapping_key.input_lwe_dimension(),
            "KS key output LWE dimension mismatch with BSK input LWE dimension"
        );
        assert_eq!(
            computing_ks_key.input_key_lwe_size().to_lwe_dimension(),
            self.bootstrapping_key.output_lwe_dimension(),
            "KS key input LWE dimension mismatch with BSK big LWE dimension"
        );
        let rotate_mem = cuda_backend_get_rotate_right_size_on_gpu(
            streams,
            self.message_modulus,
            self.carry_modulus,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            lwe_ciphertext_count.0 as u32,
            ct_right.as_ref().d_blocks.lwe_ciphertext_count().0 as u32,
            T::IS_SIGNED,
            self.rotation_amount_divisor(ct_left, ct_right).as_ref(),
        );
        lhs_copy + rhs_copy + actual_full_prop_mem.max(output_size + rotate_mem)
    }
}
