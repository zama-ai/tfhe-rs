use crate::integer::ciphertext::IntegerRadixCiphertext;
use crate::integer::{IntoRadixClear, RadixClear, ServerKey};
use rayon::prelude::*;

impl ServerKey {
    pub fn unchecked_scalar_bitand_parallelized<T, Scalar>(&self, lhs: &T, rhs: Scalar) -> T
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let mut result = lhs.clone();
        self.unchecked_scalar_bitand_assign_parallelized(&mut result, rhs);
        result
    }

    pub fn unchecked_scalar_bitand_assign_parallelized<T, Scalar>(&self, lhs: &mut T, rhs: Scalar)
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let message_modulus = self.key.message_modulus.0;
        assert!(message_modulus.is_power_of_two());

        // Sign extended (or zero extended) to the radix width when the scalar is narrower
        let clear_blocks = rhs
            .into_clear()
            .radix_blocks(message_modulus.ilog2(), lhs.blocks().len())
            .iter_as::<u8>()
            .collect::<Vec<_>>();

        let all_ones = (message_modulus - 1) as u8;
        lhs.blocks_mut()
            .par_iter_mut()
            .zip_eq(clear_blocks.par_iter().copied())
            .for_each(|(lhs_block, clear_block)| {
                if clear_block == 0 {
                    self.key.create_trivial_assign(lhs_block, 0);
                } else if clear_block == all_ones && lhs_block.is_clean() {
                    // The block is clean (no carry, nominal noise)
                    // and the corresponding scalar block is a mask on all message bits
                    // so we can safely skip a PBS here
                } else {
                    self.key
                        .unchecked_scalar_bitand_assign(lhs_block, clear_block);
                }
            });
    }

    /// Computes homomorphically a bitand between a ciphertexts and a clear value
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg1 = 14u8;
    /// let msg2 = 97u8;
    ///
    /// let ct1 = cks.encrypt(msg1);
    ///
    /// let ct_res = sks.scalar_bitand_parallelized(&ct1, msg2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct_res);
    /// assert_eq!(dec_result, msg1 & msg2);
    /// ```
    pub fn scalar_bitand_parallelized<T, Scalar>(&self, lhs: &T, rhs: Scalar) -> T
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let mut result = lhs.clone();
        self.scalar_bitand_assign_parallelized(&mut result, rhs);
        result
    }

    /// Computes homomorphically a bitand between a ciphertexts and a clear value
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg1 = 123u8;
    /// let msg2 = 34u8;
    ///
    /// let mut ct1 = cks.encrypt(msg1);
    ///
    /// sks.scalar_bitand_assign_parallelized(&mut ct1, msg2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct1);
    /// assert_eq!(dec_result, msg1 & msg2);
    /// ```
    pub fn scalar_bitand_assign_parallelized<T, Scalar>(&self, lhs: &mut T, rhs: Scalar)
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        self.clean_inplace_for_default_op(lhs);
        self.unchecked_scalar_bitand_assign_parallelized(lhs, rhs);
    }

    pub fn unchecked_scalar_bitor_parallelized<T, Scalar>(&self, lhs: &T, rhs: Scalar) -> T
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let mut result = lhs.clone();
        self.unchecked_scalar_bitor_assign_parallelized(&mut result, rhs);
        result
    }

    pub fn unchecked_scalar_bitor_assign_parallelized<T, Scalar>(&self, lhs: &mut T, rhs: Scalar)
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let message_modulus = self.key.message_modulus.0;
        assert!(message_modulus.is_power_of_two());

        // Sign extended (or zero extended) to the radix width when the scalar is narrower
        let clear_blocks = rhs
            .into_clear()
            .radix_blocks(message_modulus.ilog2(), lhs.blocks().len())
            .iter_as::<u8>()
            .collect::<Vec<_>>();

        let all_ones = (message_modulus - 1) as u8;
        lhs.blocks_mut()
            .par_iter_mut()
            .zip_eq(clear_blocks.par_iter().copied())
            .for_each(|(lhs_block, clear_block)| {
                if clear_block == 0 && lhs_block.is_clean() {
                    // Or-ing with 0 keeps a clean block as is
                } else if clear_block == all_ones {
                    // Or-ing with all ones sets every message bit, whatever the block holds
                    self.key
                        .create_trivial_assign(lhs_block, u64::from(all_ones));
                } else {
                    self.key
                        .unchecked_scalar_bitor_assign(lhs_block, clear_block);
                }
            });
    }

    /// Computes homomorphically a bitor between a ciphertexts and a clear value
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg1 = 14u8;
    /// let msg2 = 97u8;
    ///
    /// let ct1 = cks.encrypt(msg1);
    ///
    /// let ct_res = sks.scalar_bitor_parallelized(&ct1, msg2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct_res);
    /// assert_eq!(dec_result, msg1 | msg2);
    /// ```
    pub fn scalar_bitor_parallelized<T, Scalar>(&self, lhs: &T, rhs: Scalar) -> T
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let mut result = lhs.clone();
        self.scalar_bitor_assign_parallelized(&mut result, rhs);
        result
    }

    /// Computes homomorphically a bitor between a ciphertexts and a clear value
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg1 = 123u8;
    /// let msg2 = 34u8;
    ///
    /// let mut ct1 = cks.encrypt(msg1);
    ///
    /// sks.scalar_bitor_assign_parallelized(&mut ct1, msg2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct1);
    /// assert_eq!(dec_result, msg1 | msg2);
    /// ```
    pub fn scalar_bitor_assign_parallelized<T, Scalar>(&self, lhs: &mut T, rhs: Scalar)
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        self.clean_inplace_for_default_op(lhs);
        self.unchecked_scalar_bitor_assign_parallelized(lhs, rhs);
    }

    pub fn unchecked_scalar_bitxor_parallelized<T, Scalar>(&self, lhs: &T, rhs: Scalar) -> T
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let mut result = lhs.clone();
        self.unchecked_scalar_bitxor_assign_parallelized(&mut result, rhs);
        result
    }

    pub fn unchecked_scalar_bitxor_assign_parallelized<T, Scalar>(&self, lhs: &mut T, rhs: Scalar)
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let message_modulus = self.key.message_modulus.0;
        assert!(message_modulus.is_power_of_two());

        // Sign extended (or zero extended) to the radix width when the scalar is narrower
        let clear_blocks = rhs
            .into_clear()
            .radix_blocks(message_modulus.ilog2(), lhs.blocks().len())
            .iter_as::<u8>()
            .collect::<Vec<_>>();

        let all_ones = (message_modulus - 1) as u8;
        lhs.blocks_mut()
            .par_iter_mut()
            .zip_eq(clear_blocks.par_iter().copied())
            .for_each(|(lhs_block, clear_block)| {
                if clear_block == 0 && lhs_block.is_clean() {
                    // Xor-ing with 0 keeps a clean block as is
                } else if clear_block == all_ones && lhs_block.is_clean() {
                    // Xor-ing with all ones flips every message bit, which the block bitnot
                    // does without a lookup table, keeping the block clean
                    self.key.bitnot_assign(lhs_block);
                } else {
                    self.key
                        .unchecked_scalar_bitxor_assign(lhs_block, clear_block);
                }
            });
    }

    /// Computes homomorphically a bitxor between a ciphertexts and a clear value
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg1 = 14u8;
    /// let msg2 = 97u8;
    ///
    /// let ct1 = cks.encrypt(msg1);
    ///
    /// let ct_res = sks.scalar_bitxor_parallelized(&ct1, msg2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct_res);
    /// assert_eq!(dec_result, msg1 ^ msg2);
    /// ```
    pub fn scalar_bitxor_parallelized<T, Scalar>(&self, lhs: &T, rhs: Scalar) -> T
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        let mut result = lhs.clone();
        self.scalar_bitxor_assign_parallelized(&mut result, rhs);
        result
    }

    /// Computes homomorphically a bitxor between a ciphertexts and a clear value
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg1 = 123u8;
    /// let msg2 = 34u8;
    ///
    /// let mut ct1 = cks.encrypt(msg1);
    ///
    /// sks.scalar_bitxor_assign_parallelized(&mut ct1, msg2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct1);
    /// assert_eq!(dec_result, msg1 ^ msg2);
    /// ```
    pub fn scalar_bitxor_assign_parallelized<T, Scalar>(&self, lhs: &mut T, rhs: Scalar)
    where
        T: IntegerRadixCiphertext,
        Scalar: IntoRadixClear<Clear = T::Clear>,
    {
        self.clean_inplace_for_default_op(lhs);
        self.unchecked_scalar_bitxor_assign_parallelized(lhs, rhs);
    }
}
