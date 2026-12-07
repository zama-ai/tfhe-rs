use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::SignedNumeric;
use crate::integer::block_decomposition::{BlockDecomposer, DecomposableInto};
use crate::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
use crate::integer::gpu::ciphertext::{CudaIntegerRadixCiphertext, CudaSignedRadixCiphertext};
use crate::integer::gpu::server_key::{CudaDynamicKeyswitchingKey, CudaServerKey};
use crate::integer::gpu::{
    cuda_backend_get_full_propagate_assign_size_on_gpu,
    cuda_backend_get_propagate_single_carry_assign_size_on_gpu,
};
use crate::integer::server_key::radix_parallel::scalar_add::ScalarOverflowFlagSource;
use crate::integer::server_key::radix_parallel::OutputFlag;
use crate::prelude::CastInto;

impl CudaServerKey {
    #[cfg(test)]
    /// Computes homomorphically a subtraction between a ciphertext and a scalar.
    ///
    /// This function computes the operation without checking if it exceeds the capacity of the
    /// ciphertext.
    ///
    /// The result is returned as a new ciphertext.
    pub(crate) fn unchecked_scalar_sub<Scalar, T>(
        &self,
        ct: &T,
        scalar: Scalar,
        streams: &CudaStreams,
    ) -> T
    where
        Scalar: DecomposableInto<u8> + CastInto<u64>,
        T: CudaIntegerRadixCiphertext,
    {
        let mut result = ct.duplicate(streams);
        self.unchecked_scalar_sub_assign(&mut result, scalar, streams);
        result
    }

    pub(crate) fn unchecked_scalar_sub_assign<Scalar, T>(
        &self,
        ct: &mut T,
        scalar: Scalar,
        streams: &CudaStreams,
    ) where
        Scalar: DecomposableInto<u8> + CastInto<u64>,
        T: CudaIntegerRadixCiphertext,
    {
        if scalar == Scalar::ZERO {
            return;
        }
        let num_blocks = ct.as_ref().d_blocks.lwe_ciphertext_count().0;
        let negated_scalar_blocks = self.negated_scalar_blocks(scalar, num_blocks);
        self.unchecked_scalar_blocks_add_assign(ct, &negated_scalar_blocks, streams);
    }

    /// The `num_blocks` blocks (least significant first) of `-scalar` on a radix of `num_blocks`
    /// blocks
    fn negated_scalar_blocks<Scalar>(&self, scalar: Scalar, num_blocks: usize) -> Vec<u64>
    where
        Scalar: DecomposableInto<u8>,
    {
        let message_modulus = self.message_modulus.0;
        // -scalar = !scalar + 1, computed on the blocks of the scalar extended to the radix
        // width (sign extended if it is signed). Negating the scalar in its own type would give
        // the wrong upper blocks for a scalar narrower than the radix, and overflow for the
        // minimum of a signed type.
        let max_block_value = message_modulus - 1;
        let mut carry = 1;
        BlockDecomposer::with_block_count(scalar, message_modulus.ilog2(), num_blocks)
            .iter_as::<u8>()
            .map(|block| {
                let negated_block = max_block_value - u64::from(block) + carry;
                carry = negated_block / message_modulus;
                negated_block % message_modulus
            })
            .collect()
    }

    /// Computes homomorphically a subtraction between a ciphertext and a scalar.
    ///
    /// This function computes the operation without checking if it exceeds the capacity of the
    /// ciphertext.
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
    /// // We have 4 * 2 = 8 bits of message
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     num_blocks,
    ///     &streams,
    /// );
    ///
    /// let msg = 40;
    /// let scalar = 3;
    ///
    /// let ct = cks.encrypt(msg);
    /// let d_ct = CudaUnsignedRadixCiphertext::from_radix_ciphertext(&ct, &streams);
    ///
    /// // Compute homomorphically an addition:
    /// let d_ct_res = sks.scalar_sub(&d_ct, scalar, &streams);
    /// let ct_res = d_ct_res.to_radix_ciphertext(&streams);
    ///
    /// // Decrypt:
    /// let dec: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(msg - scalar, dec);
    /// ```
    pub fn scalar_sub<Scalar, T>(&self, ct: &T, scalar: Scalar, streams: &CudaStreams) -> T
    where
        Scalar: DecomposableInto<u8> + CastInto<u64>,
        T: CudaIntegerRadixCiphertext,
    {
        let mut result = ct.duplicate(streams);
        self.scalar_sub_assign(&mut result, scalar, streams);
        result
    }

    pub fn get_scalar_sub_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        streams: &CudaStreams,
    ) -> u64 {
        // scalar_sub duplicates ct into the output, then runs scalar_sub_assign on it
        self.get_ciphertext_size_on_gpu(ct) + self.get_scalar_sub_assign_size_on_gpu(ct, streams)
    }

    pub fn scalar_sub_assign<Scalar, T>(&self, ct: &mut T, scalar: Scalar, streams: &CudaStreams)
    where
        Scalar: DecomposableInto<u8> + CastInto<u64>,
        T: CudaIntegerRadixCiphertext,
    {
        if !ct.is_clean() {
            self.full_propagate_assign(ct, streams);
        }

        self.unchecked_scalar_sub_assign(ct, scalar, streams);
        let _carry = self.propagate_single_carry_assign(ct, streams, None, OutputFlag::None);
    }

    pub fn get_scalar_sub_assign_size_on_gpu<T>(&self, ct: &T, streams: &CudaStreams) -> u64
    where
        T: CudaIntegerRadixCiphertext,
    {
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        // A dirty ct is propagated in place
        let full_prop_mem = if ct.is_clean() {
            0
        } else {
            cuda_backend_get_full_propagate_assign_size_on_gpu(
                streams,
                &self.bootstrapping_key,
                computing_ks_key.params_ffi(),
                ct.as_ref().d_blocks.lwe_ciphertext_count().0 as u32,
                self.message_modulus,
                self.carry_modulus,
            )
        };

        let num_blocks = ct.as_ref().d_blocks.lwe_ciphertext_count().0;
        // Decomposed scalar (at most one u64 per block), carry-out and input-carry blocks of
        // propagate_single_carry_assign, and its scratch
        let scalar_blocks = (num_blocks * size_of::<u64>()) as u64;
        let carry_blocks = 2 * self.get_ciphertext_size_on_gpu(ct) / num_blocks.max(1) as u64;
        let single_carry_mem = cuda_backend_get_propagate_single_carry_assign_size_on_gpu(
            streams,
            &self.bootstrapping_key,
            computing_ks_key.params_ffi(),
            num_blocks as u32,
            self.message_modulus,
            self.carry_modulus,
            OutputFlag::None,
        );
        full_prop_mem.max(scalar_blocks + carry_blocks + single_carry_mem)
    }

    /// ```rust
    /// use tfhe::core_crypto::gpu::vec::GpuIndex;
    /// use tfhe::core_crypto::gpu::CudaStreams;
    /// use tfhe::integer::gpu::ciphertext::CudaSignedRadixCiphertext;
    /// use tfhe::integer::gpu::gen_keys_radix_gpu;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    ///
    /// let gpu_index = 0;
    /// let streams = CudaStreams::new_single_gpu(GpuIndex::new(gpu_index));
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix_gpu(
    ///     PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ///     num_blocks,
    ///     &streams,
    /// );
    ///
    /// let msg: i8 = 120;
    /// let scalar: i8 = 8;
    ///
    /// let ct1 = cks.encrypt_signed(msg);
    ///
    /// // Copy to GPU
    /// let d_ct1 = CudaSignedRadixCiphertext::from_signed_radix_ciphertext(&ct1, &streams);
    ///
    /// // Compute homomorphically an overflowing addition:
    /// let (d_ct_res, d_ct_overflowed) = sks.signed_overflowing_scalar_sub(&d_ct1, scalar, &streams);
    ///
    /// let ct_res = d_ct_res.to_signed_radix_ciphertext(&streams);
    /// let ct_overflowed = d_ct_overflowed.to_boolean_block(&streams);
    ///
    /// // Decrypt:
    /// let dec_result: i8 = cks.decrypt_signed(&ct_res);
    /// let dec_overflowed: bool = cks.decrypt_bool(&ct_overflowed);
    /// let (clear_result, clear_overflowed) = msg.overflowing_sub(scalar);
    /// assert_eq!(dec_result, clear_result);
    /// assert_eq!(dec_overflowed, clear_overflowed);
    /// ```
    pub fn signed_overflowing_scalar_sub<Scalar>(
        &self,
        ct_left: &CudaSignedRadixCiphertext,
        scalar: Scalar,
        streams: &CudaStreams,
    ) -> (CudaSignedRadixCiphertext, CudaBooleanBlock)
    where
        Scalar: SignedNumeric + DecomposableInto<u64> + DecomposableInto<u8> + CastInto<u64>,
    {
        let mut tmp_lhs;
        tmp_lhs = ct_left.duplicate(streams);
        if !tmp_lhs.is_clean() {
            self.full_propagate_assign(&mut tmp_lhs, streams);
        }

        // The scalar is truncated (or sign extended) to the radix width: the result is exact,
        // but the overflow flag is only exact for scalars in the radix range
        let num_blocks = ct_left.ciphertext.d_blocks.lwe_ciphertext_count().0;
        let trivial: CudaSignedRadixCiphertext =
            self.create_trivial_radix(scalar, num_blocks, streams);
        let (result, overflowed) = self.signed_overflowing_sub(&tmp_lhs, &trivial, streams);

        // Decided on the scalar itself, the subtraction works on the scalar, not on its negation
        let flag_source =
            ScalarOverflowFlagSource::for_signed_radix(scalar, num_blocks, self.message_modulus);
        let overflowed = self.scalar_overflow_flag(flag_source, overflowed, streams);
        (result, overflowed)
    }
}
