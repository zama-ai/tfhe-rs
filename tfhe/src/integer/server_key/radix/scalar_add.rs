use crate::integer::block_decomposition::BlockDecomposer;
use crate::integer::ciphertext::IntegerRadixCiphertext;
use crate::integer::server_key::CheckError;
use crate::integer::{RadixScalar, ServerKey};
use crate::shortint::ciphertext::{Degree, MaxDegree};
use crate::shortint::{CarryModulus, MessageModulus};

impl ServerKey {
    /// Computes homomorphically an addition between a scalar and a ciphertext.
    ///
    /// This function computes the operation without checking if it exceeds the capacity of the
    /// ciphertext.
    ///
    /// The result is returned as a new ciphertext.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, size);
    ///
    /// let msg = 4;
    /// let scalar = 40;
    ///
    /// let ct = cks.encrypt(msg);
    ///
    /// // Compute homomorphically an addition:
    /// let ct_res = sks.unchecked_scalar_add(&ct, scalar);
    ///
    /// // Decrypt:
    /// let dec: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(msg + scalar, dec);
    /// ```
    pub fn unchecked_scalar_add<T, C>(&self, ct: &C, scalar: T) -> C
    where
        T: RadixScalar<Clear = C::Clear>,
        C: IntegerRadixCiphertext,
    {
        let mut result = ct.clone();
        self.unchecked_scalar_add_assign(&mut result, scalar);
        result
    }

    /// Computes homomorphically an addition between a scalar and a ciphertext.
    ///
    /// This function computes the operation without checking if it exceeds the capacity of the
    /// ciphertext.
    ///
    /// The result is assigned to the `ct_left` ciphertext.
    pub fn unchecked_scalar_add_assign<T, C>(&self, ct: &mut C, scalar: T)
    where
        T: RadixScalar<Clear = C::Clear>,
        C: IntegerRadixCiphertext,
    {
        let scalar_blocks = BlockDecomposer::with_block_count(
            scalar.into_clear(),
            self.key.message_modulus.0.ilog2(),
            ct.blocks().len(),
        )
        .stop_at_zero()
        .iter_as::<u8>();
        self.unchecked_add_assign_scalar_blocks(ct, scalar_blocks);
    }

    pub(in crate::integer::server_key) fn unchecked_add_assign_scalar_blocks(
        &self,
        ct: &mut impl IntegerRadixCiphertext,
        scalar_blocks: impl Iterator<Item = u8>,
    ) {
        for (ciphertext_block, scalar_block) in ct.blocks_mut().iter_mut().zip(scalar_blocks) {
            self.key
                .unchecked_scalar_add_assign(ciphertext_block, scalar_block);
        }
    }

    /// Verifies if a scalar can be added to a ciphertext.
    ///
    /// # Example
    ///
    ///```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // We have 4 * 2 = 8 bits of message
    /// let size = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, size);
    ///
    /// let msg = 2u64;
    /// let scalar = 40u64;
    ///
    /// // Encrypt two messages:
    /// let ct1 = cks.encrypt(msg);
    ///
    /// // Check if we can perform an addition
    /// sks.is_scalar_add_possible(&ct1, scalar).unwrap();
    /// ```
    pub fn is_scalar_add_possible<T, C>(&self, ct: &C, scalar: T) -> Result<(), CheckError>
    where
        T: RadixScalar<Clear = C::Clear>,
        C: IntegerRadixCiphertext,
    {
        let block_metadata_iter = ct
            .blocks()
            .iter()
            .map(|b| (b.degree, b.message_modulus, b.carry_modulus));
        let scalar_blocks = BlockDecomposer::with_block_count(
            scalar.into_clear(),
            self.key.message_modulus.0.ilog2(),
            ct.blocks().len(),
        )
        .iter_as::<u8>();
        Self::is_scalar_add_possible_impl(block_metadata_iter, scalar_blocks)
    }

    pub(in crate::integer::server_key) fn is_scalar_add_possible_impl(
        block_metadata: impl Iterator<Item = (Degree, MessageModulus, CarryModulus)>,
        scalar_blocks: impl Iterator<Item = u8>,
    ) -> Result<(), CheckError> {
        // Assumes message_modulus and carry_modulus matches between pairs of block
        let mut preceding_block_carry = Degree::new(0);
        for (block_metadata, scalar_block_value) in block_metadata.zip(scalar_blocks) {
            let (block_degree, block_msg_mod, block_carry_mod) = block_metadata;
            let degree_after_add = block_degree + Degree::new(u64::from(scalar_block_value));

            // Also need to take into account preceding_carry
            let max_degree = MaxDegree::from_msg_carry_modulus(block_msg_mod, block_carry_mod);

            max_degree.validate(degree_after_add + preceding_block_carry)?;

            preceding_block_carry = Degree::new(degree_after_add.get() / block_msg_mod.0);
        }
        Ok(())
    }
}
