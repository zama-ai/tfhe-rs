use super::CarryPropagation;
use crate::core_crypto::commons::numeric::UnsignedInteger;
use crate::integer::ciphertext::IntegerRadixCiphertext;
use crate::integer::{BooleanBlock, RadixCiphertext, ServerKey, SignedRadixCiphertext};
use crate::shortint::ciphertext::Degree;
use crate::shortint::Ciphertext;
use rayon::prelude::*;

/// Possible output flag that the advanced_add_assign_with_carry family of
/// functions can compute.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) enum OutputFlag {
    /// Request no flag at all
    None,
    /// The overflow flag is the flag that tells whether the input carry bit onto the last bit
    /// is different from the output bit.
    ///
    /// This is useful to know if a signed addition overflowed (in 2's complement)
    Overflow,
    /// The carry flag is simply the carry bit that the output from the last pair of blocks
    /// in an addition.
    ///
    /// This is useful to know if an unsigned addition overflowed.
    Carry,
}

#[derive(Copy, Clone)]
pub(super) enum PropagationFlag<'a> {
    None,
    Carry,
    Overflow {
        lhs_msb: &'a Ciphertext,
        rhs_msb: &'a Ciphertext,
    },
}

impl OutputFlag {
    /// Returns which flag shall be computed in order to get the flag
    /// telling the overflow status
    pub(crate) const fn from_signedness(is_signed: bool) -> Self {
        if is_signed {
            Self::Overflow
        } else {
            Self::Carry
        }
    }
}

impl ServerKey {
    pub fn unchecked_add_parallelized<T>(&self, lhs: &T, rhs: &T) -> T
    where
        T: IntegerRadixCiphertext,
    {
        let mut result = lhs.clone();
        self.unchecked_add_assign_parallelized(&mut result, rhs);
        result
    }

    pub fn unchecked_add_assign_parallelized<T>(&self, lhs: &mut T, rhs: &T)
    where
        T: IntegerRadixCiphertext,
    {
        lhs.blocks_mut()
            .par_iter_mut()
            .zip(rhs.blocks().par_iter())
            .for_each(|(ct_left_i, ct_right_i)| {
                self.key.unchecked_add_assign(ct_left_i, ct_right_i);
            });
    }

    /// Computes homomorphically an addition between two ciphertexts encrypting integer values.
    ///
    /// This function, like all "default" operations (i.e. not unchecked), will
    /// check that the input ciphertexts block carries are empty and clears them if it's not the
    /// case and the operation requires it. It outputs a ciphertext whose block carries are always
    /// empty.
    ///
    /// This means that when using only "default" operations, a given operation (like add for
    /// example) has always the same performance characteristics from one call to another and
    /// guarantees correctness by pre-emptively clearing carries of output ciphertexts.
    ///
    /// # Warning
    ///
    /// - Multithreaded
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
    /// let msg1 = 14;
    /// let msg2 = 97;
    ///
    /// let ct1 = cks.encrypt(msg1);
    /// let ct2 = cks.encrypt(msg2);
    ///
    /// // Compute homomorphically an addition:
    /// let ct_res = sks.add_parallelized(&ct1, &ct2);
    ///
    /// // Decrypt:
    /// let dec_result: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(dec_result, msg1 + msg2);
    /// ```
    pub fn add_parallelized<T>(&self, ct_left: &T, ct_right: &T) -> T
    where
        T: IntegerRadixCiphertext,
    {
        let mut ct_res = ct_left.clone();
        self.add_assign_parallelized(&mut ct_res, ct_right);
        ct_res
    }

    pub fn add_assign_parallelized<T>(&self, ct_left: &mut T, ct_right: &T)
    where
        T: IntegerRadixCiphertext,
    {
        let rhs = self.clean_for_default_binary_assign_op(ct_left, ct_right);

        self.add_assign_with_carry_parallelized(ct_left, &rhs, None);
    }

    /// Computes the addition of two ciphertexts and returns the overflow flag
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
    /// let msg1 = u8::MAX;
    /// let msg2 = 1;
    ///
    /// let ct1 = cks.encrypt(msg1);
    /// let ct2 = cks.encrypt(msg2);
    ///
    /// let (ct_res, overflowed) = sks.unsigned_overflowing_add_parallelized(&ct1, &ct2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct_res);
    /// let dec_overflowed = cks.decrypt_bool(&overflowed);
    /// let (expected_result, expected_overflow) = msg1.overflowing_add(msg2);
    /// assert_eq!(dec_result, expected_result);
    /// assert_eq!(dec_overflowed, expected_overflow);
    /// ```
    pub fn overflowing_add_parallelized<T>(&self, ct_left: &T, ct_right: &T) -> (T, BooleanBlock)
    where
        T: IntegerRadixCiphertext,
    {
        let mut ct_res = ct_left.clone();
        let overflowed = self.overflowing_add_assign_parallelized(&mut ct_res, ct_right);
        (ct_res, overflowed)
    }

    pub fn overflowing_add_assign_parallelized<T>(
        &self,
        ct_left: &mut T,
        ct_right: &T,
    ) -> BooleanBlock
    where
        T: IntegerRadixCiphertext,
    {
        if ct_left.blocks().is_empty() || ct_right.blocks().is_empty() {
            return self.create_trivial_boolean_block(false);
        }

        let rhs = self.clean_for_default_binary_assign_op(ct_left, ct_right);

        self.overflowing_add_assign_with_carry(ct_left, &rhs, None)
    }

    /// Computes the addition of two unsigned ciphertexts and returns the overflow flag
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
    /// let msg1 = u8::MAX;
    /// let msg2 = 1;
    ///
    /// let ct1 = cks.encrypt(msg1);
    /// let ct2 = cks.encrypt(msg2);
    ///
    /// let (ct_res, overflowed) = sks.unsigned_overflowing_add_parallelized(&ct1, &ct2);
    ///
    /// // Decrypt:
    /// let dec_result: u8 = cks.decrypt(&ct_res);
    /// let dec_overflowed = cks.decrypt_bool(&overflowed);
    /// let (expected_result, expected_overflow) = msg1.overflowing_add(msg2);
    /// assert_eq!(dec_result, expected_result);
    /// assert_eq!(dec_overflowed, expected_overflow);
    /// ```
    pub fn unsigned_overflowing_add_parallelized(
        &self,
        ct_left: &RadixCiphertext,
        ct_right: &RadixCiphertext,
    ) -> (RadixCiphertext, BooleanBlock) {
        self.overflowing_add_parallelized(ct_left, ct_right)
    }

    pub fn unsigned_overflowing_add_assign_parallelized(
        &self,
        ct_left: &mut RadixCiphertext,
        ct_right: &RadixCiphertext,
    ) -> BooleanBlock {
        self.overflowing_add_assign_parallelized(ct_left, ct_right)
    }

    pub fn signed_overflowing_add_parallelized(
        &self,
        ct_left: &SignedRadixCiphertext,
        ct_right: &SignedRadixCiphertext,
    ) -> (SignedRadixCiphertext, BooleanBlock) {
        self.overflowing_add_parallelized(ct_left, ct_right)
    }

    pub fn unchecked_signed_overflowing_add_parallelized(
        &self,
        ct_left: &SignedRadixCiphertext,
        ct_right: &SignedRadixCiphertext,
    ) -> (SignedRadixCiphertext, BooleanBlock) {
        assert_eq!(
            ct_left.blocks.len(),
            ct_right.blocks.len(),
            "lhs and rhs must have the name number of blocks ({} vs {})",
            ct_left.blocks.len(),
            ct_right.blocks.len()
        );
        assert!(!ct_left.blocks.is_empty(), "inputs cannot be empty");

        let mut result = ct_left.clone();
        let overflowed = self.overflowing_add_assign_with_carry(&mut result, ct_right, None);
        (result, overflowed)
    }

    /// Does lhs += (rhs + carry)
    pub fn add_assign_with_carry_parallelized<T>(
        &self,
        lhs: &mut T,
        rhs: &T,
        input_carry: Option<&BooleanBlock>,
    ) where
        T: IntegerRadixCiphertext,
    {
        let rhs = self.clean_for_default_binary_assign_op(lhs, rhs);

        self.advanced_add_assign_with_carry_parallelized(
            lhs.blocks_mut(),
            rhs.blocks(),
            input_carry,
            OutputFlag::None,
        );
    }

    /// Does lhs += (rhs + carry)
    ///
    /// Returns a boolean block that encrypts `true` if overflow happened
    pub fn overflowing_add_assign_with_carry<T>(
        &self,
        lhs: &mut T,
        rhs: &T,
        input_carry: Option<&BooleanBlock>,
    ) -> BooleanBlock
    where
        T: IntegerRadixCiphertext,
    {
        self.advanced_add_assign_with_carry_parallelized(
            lhs.blocks_mut(),
            rhs.blocks(),
            input_carry,
            OutputFlag::from_signedness(T::IS_SIGNED),
        )
        .expect("internal error, overflow computation was not returned as was requested")
    }

    /// Computes the result of `lhs += rhs + input_carry`
    ///
    /// - `lhs` and `rhs` must have the same `len()`, empty is allowed
    /// - `blocks of lhs` and `rhs` must all be without carry
    /// - parameters must be 1_1, or X_Y with X >= 2 and Y >= X, other parameters panic
    ///
    /// Returns `Some(...)` if requested_flag != ComputationFlags::None
    pub(crate) fn advanced_add_assign_with_carry_parallelized(
        &self,
        lhs: &mut [Ciphertext],
        rhs: &[Ciphertext],
        input_carry: Option<&BooleanBlock>,
        requested_flag: OutputFlag,
    ) -> Option<BooleanBlock> {
        match self.carry_propagation() {
            CarryPropagation::Grouped => self.advanced_add_assign_with_carry_at_least_4_bits(
                lhs,
                rhs,
                input_carry,
                requested_flag,
            ),
            CarryPropagation::Ripple1_1 => {
                self.advanced_add_assign_with_carry_1_1(lhs, rhs, input_carry, requested_flag)
            }
        }
    }

    /// Computes `lhs += rhs + input_carry`.
    ///
    /// - The parameters must have one message bit and one carry bit.
    /// - `lhs` and `rhs` must have the same number of blocks.
    /// - All blocks of both operands must have empty carries.
    /// - Each block sum must have enough noise budget for its incoming carry.
    fn advanced_add_assign_with_carry_1_1(
        &self,
        lhs: &mut [Ciphertext],
        rhs: &[Ciphertext],
        input_carry: Option<&BooleanBlock>,
        requested_flag: OutputFlag,
    ) -> Option<BooleanBlock> {
        assert_eq!(
            lhs.len(),
            rhs.len(),
            "Both operands must have the same number of blocks"
        );
        for (lhs_block, rhs_block) in lhs.iter_mut().zip(rhs) {
            self.key.unchecked_add_assign(lhs_block, rhs_block);
        }
        self.ripple_carry_propagate_1_1(lhs, input_carry, requested_flag)
    }

    /// Each block must have room for its incoming carry in both degree and noise.
    pub(super) fn ripple_carry_propagate_1_1(
        &self,
        blocks: &mut [Ciphertext],
        input_carry: Option<&BooleanBlock>,
        requested_flag: OutputFlag,
    ) -> Option<BooleanBlock> {
        debug_assert_eq!((self.message_modulus().0, self.carry_modulus().0), (2, 2));
        let Some((last, lower)) = blocks.split_last_mut() else {
            return (requested_flag != OutputFlag::None)
                .then(|| self.create_trivial_boolean_block(false));
        };

        let mut carry = input_carry.map_or_else(|| self.key.create_trivial(0), |b| b.0.clone());
        let add_carry = |block: &mut Ciphertext, carry: &Ciphertext| {
            assert!(self
                .key
                .is_add_possible(block.noise_degree(), carry.noise_degree())
                .is_ok());
            self.key.unchecked_add_assign(block, carry);
        };
        for block in lower {
            add_carry(block, &carry);
            (carry, *block) = rayon::join(
                || self.key.carry_extract(block),
                || self.key.message_extract(block),
            );
        }

        add_carry(last, &carry);
        let (message, flag) = rayon::join(
            || self.key.message_extract(last),
            || match requested_flag {
                OutputFlag::None => None,
                OutputFlag::Carry => {
                    let mut carry_out = self.key.carry_extract(last);
                    carry_out.degree = Degree::new(1);
                    Some(BooleanBlock::new_unchecked(carry_out))
                }
                OutputFlag::Overflow => {
                    let carry_out = self.key.carry_extract(last);
                    Some(BooleanBlock::new_unchecked(
                        self.key.not_equal(&carry_out, &carry),
                    ))
                }
            },
        );
        *last = message;
        flag
    }

    /// Does lhs += (rhs + carry)
    ///
    /// acts like the ADC assembly op, except, the flags have to be explicitly requested
    /// as they incur additional PBSes
    ///
    /// - Parameters must have at least 2 bits of message, 2 bits of carry
    /// - blocks of lhs and rhs must be clean (no carries)
    /// - Each operand block must have at most nominal noise.
    /// - The input carry, if present, must have at most nominal noise.
    /// - lhs and rhs must have the same length
    pub(crate) fn advanced_add_assign_with_carry_at_least_4_bits(
        &self,
        lhs: &mut [Ciphertext],
        rhs: &[Ciphertext],
        input_carry: Option<&BooleanBlock>,
        requested_flag: OutputFlag,
    ) -> Option<BooleanBlock> {
        assert_eq!(
            lhs.len(),
            rhs.len(),
            "Both operands must have the same number of blocks"
        );
        if lhs.is_empty() {
            return (requested_flag != OutputFlag::None)
                .then(|| self.create_trivial_boolean_block(false));
        }

        let lhs_msb;
        let flag = match requested_flag {
            OutputFlag::None => PropagationFlag::None,
            OutputFlag::Carry => PropagationFlag::Carry,
            OutputFlag::Overflow => {
                lhs_msb = lhs.last().unwrap().clone();
                PropagationFlag::Overflow {
                    lhs_msb: &lhs_msb,
                    rhs_msb: rhs.last().unwrap(),
                }
            }
        };

        for (lhs_b, rhs_b) in lhs.iter_mut().zip(rhs) {
            self.key.unchecked_add_assign(lhs_b, rhs_b);
        }
        self.propagate_single_carry_parallelized(lhs, input_carry, flag)
    }

    /// Propagates a single carry per block using the grouped algorithm
    ///
    /// Requires at least 4 bits per block
    ///
    /// For signed overflow, the flag requires the top digits before addition.
    pub(super) fn propagate_single_carry_parallelized(
        &self,
        blocks: &mut [Ciphertext],
        input_carry: Option<&BooleanBlock>,
        requested_flag: PropagationFlag<'_>,
    ) -> Option<BooleanBlock> {
        if blocks.is_empty() {
            return (!matches!(requested_flag, PropagationFlag::None))
                .then(|| self.create_trivial_boolean_block(false));
        }
        if let Some(carry) = input_carry {
            self.key.unchecked_add_assign(&mut blocks[0], &carry.0);
        }

        let num_blocks = blocks.len();

        let message_modulus = self.message_modulus().0;
        let num_bits_in_message = message_modulus.ilog2() as u64;

        let block_modulus = self.message_modulus().0 * self.carry_modulus().0;
        let num_bits_in_block = block_modulus.ilog2();

        // Just in case we compare with max noise level, but it should always be num_bits_in_blocks
        // with the parameters we provide
        let grouping_size =
            (num_bits_in_block as usize).min(self.key.max_noise_level.get() as usize);

        let mut output_flag = None;

        // First step
        let (shifted_blocks, block_states) = match requested_flag {
            PropagationFlag::None => {
                let (shifted_blocks, mut block_states) =
                    self.compute_shifted_blocks_and_block_states(blocks);
                let _ = block_states.pop().unwrap();
                (shifted_blocks, block_states)
            }
            PropagationFlag::Overflow { lhs_msb, rhs_msb } => {
                let (block, (shifted_blocks, block_states)) = rayon::join(
                    || {
                        // When used on the last block of `lhs` and `rhs`, this will create a
                        // block that encodes the 2 values needed to later know if overflow did
                        // happen depending on the input carry of the last block.
                        let lut = self.key.generate_lookup_table_bivariate(|lhs, rhs| {
                            overflow_flag_preparation_lut(lhs, rhs, num_bits_in_message)
                        });
                        self.key
                            .unchecked_apply_lookup_table_bivariate(lhs_msb, rhs_msb, &lut)
                    },
                    || {
                        let (shifted_blocks, mut block_states) =
                            self.compute_shifted_blocks_and_block_states(blocks);
                        let _ = block_states.pop().unwrap();
                        (shifted_blocks, block_states)
                    },
                );

                output_flag = Some(block);
                (shifted_blocks, block_states)
            }
            PropagationFlag::Carry => {
                let (shifted_blocks, mut block_states) =
                    self.compute_shifted_blocks_and_block_states(blocks);
                let last_block_state = block_states.pop().unwrap();
                output_flag = Some(last_block_state);
                (shifted_blocks, block_states)
            }
        };

        // Second step
        let (mut prepared_blocks, resolved_carries) = {
            let (propagation_simulators, resolved_carries) = self
                .compute_propagation_simulators_and_groups_carries(grouping_size, &block_states);

            let mut prepared_blocks = shifted_blocks;
            prepared_blocks
                .iter_mut()
                .zip(propagation_simulators.iter())
                .for_each(|(block, simulator)| {
                    self.key.unchecked_add_assign(block, simulator);
                });

            if let Some(block) = &mut output_flag {
                self.key
                    .unchecked_add_assign(block, &propagation_simulators[num_blocks - 1]);
            }

            (prepared_blocks, resolved_carries)
        };

        // Final step: adding resolved carries and cleaning result
        let mut add_carries_and_cleanup = || {
            let message_extract_lut = self
                .key
                .generate_lookup_table(|block| (block >> 1) % message_modulus);

            prepared_blocks
                .par_iter_mut()
                .enumerate()
                .for_each(|(i, block)| {
                    let grouping_index = i / grouping_size;
                    let carry = &resolved_carries[grouping_index];
                    self.key.unchecked_add_assign(block, carry);

                    self.key
                        .apply_lookup_table_assign(block, &message_extract_lut)
                });
        };

        match requested_flag {
            PropagationFlag::None => {
                add_carries_and_cleanup();
            }
            PropagationFlag::Overflow { .. } => {
                let overflow_flag_lut = self.key.generate_lookup_table(|block| {
                    let input_carry = (block >> 1) & 1;
                    let does_overflow_if_carry_is_1 = (block >> 3) & 1;
                    let does_overflow_if_carry_is_0 = (block >> 2) & 1;
                    if input_carry == 1 {
                        does_overflow_if_carry_is_1
                    } else {
                        does_overflow_if_carry_is_0
                    }
                });
                rayon::join(
                    || {
                        let block = output_flag.as_mut().unwrap();
                        // When num block is 1, we have to use the input carry
                        // given by the caller
                        let carry_into_last_block = input_carry
                            .as_ref()
                            .filter(|_| num_blocks == 1)
                            .map_or_else(
                                || &resolved_carries[resolved_carries.len() - 1],
                                |input_carry| &input_carry.0,
                            );
                        self.key.unchecked_add_assign(block, carry_into_last_block);
                        self.key
                            .apply_lookup_table_assign(block, &overflow_flag_lut);
                    },
                    add_carries_and_cleanup,
                );
            }
            PropagationFlag::Carry => {
                let carry_flag_lut = self.key.generate_lookup_table(|block| (block >> 2) & 1);

                rayon::join(
                    || {
                        let block = output_flag.as_mut().unwrap();
                        self.key.unchecked_add_assign(
                            block,
                            &resolved_carries[resolved_carries.len() - 1],
                        );
                        self.key.apply_lookup_table_assign(block, &carry_flag_lut);
                    },
                    add_carries_and_cleanup,
                );
            }
        }

        blocks.clone_from_slice(&prepared_blocks);

        output_flag.map(BooleanBlock::new_unchecked)
    }

    pub(crate) fn compute_propagation_simulators_and_groups_carries(
        &self,
        grouping_size: usize,
        block_states: &[Ciphertext],
    ) -> (Vec<Ciphertext>, Vec<Ciphertext>) {
        if block_states.is_empty() {
            return (
                vec![self.key.create_trivial(1)],
                vec![self.key.create_trivial(0)],
            );
        }
        let message_modulus = self.key.message_modulus.0;
        let block_modulus = message_modulus * self.carry_modulus().0;
        let num_bits_in_block = block_modulus.ilog2();
        let num_blocks = block_states.len();

        // This stores the LUTs that given a cum sum block in the first grouping
        // tells if a carry is generated or not
        let first_grouping_inner_propagation_luts = (0..grouping_size - 1)
            .map(|index| {
                self.key.generate_lookup_table(|propa_cum_sum_block| {
                    let carry = (propa_cum_sum_block >> index) & 1;
                    if carry != 0 {
                        2 // Generates
                    } else {
                        0 // Nothing
                    }
                })
            })
            .collect::<Vec<_>>();

        // This stores the LUTs that given a cum sum in non first grouping
        // tells if a carry is generated or propagated or neither of these
        let other_groupings_inner_propagation_luts = (0..grouping_size)
            .map(|index| {
                self.key.generate_lookup_table(|propa_cum_sum_block| {
                    let mask = (2 << index) - 1;
                    if propa_cum_sum_block >= (2 << index) {
                        2 // Generates
                    } else if (propa_cum_sum_block & mask) == mask {
                        1 // Propagate
                    } else {
                        0
                    }
                })
            })
            .collect::<Vec<_>>();

        // This stores the LUT that outputs the propagation result of the first grouping
        let first_grouping_outer_propagation_lut = self.key.generate_lookup_table(|block| {
            // Check if the last bit of the block is set
            (block >> (num_bits_in_block - 1)) & 1
        });

        let num_groupings = num_blocks.div_ceil(grouping_size);
        let num_carry_to_resolve = num_groupings - 1;

        let sequential_depth =
            (num_carry_to_resolve.saturating_sub(1) as u32) / (grouping_size as u32 - 1);
        let hillis_steel_depth = if num_carry_to_resolve == 0 {
            0
        } else {
            num_carry_to_resolve.ceil_ilog2()
        };

        let use_sequential_algorithm_to_resolved_grouping_carries =
            sequential_depth <= hillis_steel_depth;

        // This stores the LUTs that output the propagation result of the other groupings
        let grouping_chunk_pgn_luts = if use_sequential_algorithm_to_resolved_grouping_carries {
            // When using the sequential algorithm for the propagation of one grouping to the
            // other we need to shift the PGN state to the correct position, so we later, when
            // using them only lwe_add is needed and so noise management is easy
            //
            // Also, these LUTs are 'negacylic', they are made to exploit the padding bit
            // resulting blocks from these LUTs must be added the constant `1 << index`.
            (0..grouping_size - 1)
                .map(|i| {
                    self.key.generate_lookup_table(|block| {
                        // All bits set to 1 (e.g. 0b1111), means propagate
                        if block == (block_modulus - 1) {
                            0
                        } else {
                            // u64::MAX is -1 in two's complement
                            // We apply the modulus including the padding bit
                            (u64::MAX << i) % (1 << (num_bits_in_block + 1))
                        }
                    })
                })
                .collect::<Vec<_>>()
        } else {
            // This LUT is for when we are using Hillis-Steele prefix-scan to propagate carries
            // between groupings. When using this propagation, the encoding of the states
            // are a bit different.
            //
            // Also, these LUTs are 'negacylic', they are made to exploit the padding bit
            // resulting blocks from these LUTs must be added the constant `1`.
            vec![self.key.generate_lookup_table(|block| {
                if block == (block_modulus - 1) {
                    // All bits set to 1 (e.g. 0b1111), means propagate
                    2
                } else {
                    // u64::MAX is -1 in two's complement
                    // We apply the modulus including the padding bit
                    u64::MAX % (block_modulus * 2)
                }
            })]
        };

        let mut propagation_cum_sums = Vec::with_capacity(num_blocks);
        block_states.chunks(grouping_size).for_each(|grouping| {
            propagation_cum_sums.push(grouping[0].clone());
            for other in &grouping[1..] {
                let mut result = other.clone();
                self.key
                    .unchecked_add_assign(&mut result, propagation_cum_sums.last().unwrap());

                propagation_cum_sums.push(result);
            }
        });

        // Compute the cum sum arrays,
        // each grouping is independent of other groupings,
        // but we store everything flattened (Vec<_>) instead of nested (Vec<Vec<_>>)
        propagation_cum_sums
            .par_iter_mut()
            .enumerate()
            .for_each(|(i, cum_sum_block)| {
                let grouping_index = i / grouping_size;
                let is_in_first_grouping = grouping_index == 0;
                let index_in_grouping = i % grouping_size;

                let lut = if is_in_first_grouping {
                    if index_in_grouping == grouping_size - 1 {
                        &first_grouping_outer_propagation_lut
                    } else {
                        &first_grouping_inner_propagation_luts[index_in_grouping]
                    }
                } else if index_in_grouping == grouping_size - 1 {
                    if use_sequential_algorithm_to_resolved_grouping_carries {
                        &grouping_chunk_pgn_luts[(grouping_index - 1) % (grouping_size - 1)]
                    } else {
                        &grouping_chunk_pgn_luts[0]
                    }
                } else {
                    &other_groupings_inner_propagation_luts[index_in_grouping]
                };

                self.key.apply_lookup_table_assign(cum_sum_block, lut);

                let may_have_its_padding_bit_set =
                    !is_in_first_grouping && index_in_grouping == grouping_size - 1;
                if may_have_its_padding_bit_set {
                    if use_sequential_algorithm_to_resolved_grouping_carries {
                        self.key.unchecked_scalar_add_assign(
                            cum_sum_block,
                            1 << ((grouping_index - 1) % (grouping_size - 1)),
                        );
                    } else {
                        self.key.unchecked_scalar_add_assign(cum_sum_block, 1);
                    }
                    cum_sum_block.degree = Degree::new(message_modulus - 1);
                }
            });

        let mut groupings_pgns = Vec::with_capacity(num_groupings);
        let mut propagation_simulators = Vec::with_capacity(num_blocks);

        // First block does not get a carry from
        propagation_simulators.push(self.key.create_trivial(1));
        for block in propagation_cum_sums.drain(..) {
            if propagation_simulators.len() % grouping_size == 0 {
                groupings_pgns.push(block);
                // The first block in each grouping has its simulator set to 1
                // because it always receives any input borrow that may be generated from
                // previous grouping
                propagation_simulators.push(self.key.create_trivial(1));
            } else {
                propagation_simulators.push(block);
            }
        }

        // Third step: resolving carry propagation between the groups
        let resolved_carries = if groupings_pgns.is_empty() {
            vec![self.key.create_trivial(0)]
        } else if use_sequential_algorithm_to_resolved_grouping_carries {
            self.resolve_carries_of_groups_sequentially(groupings_pgns, grouping_size)
        } else {
            self.resolve_carries_of_groups_using_hillis_steele(groupings_pgns)
        };

        (propagation_simulators, resolved_carries)
    }

    /// This resolves the carries using a Hillis-Steele algorithm
    ///
    /// Blocks must have a value in
    /// - 2 or 1 for generate
    /// - 3 for propagate
    /// - 0 for no carry
    ///
    /// The returned Vec of blocks encrypting 1 if a carry is generated, 0 if not
    pub(crate) fn resolve_carries_of_groups_using_hillis_steele(
        &self,
        groupings_pgns: Vec<Ciphertext>,
    ) -> Vec<Ciphertext> {
        let lut_carry_propagation_sum =
            self.key
                .generate_lookup_table_bivariate(|msb: u64, lsb: u64| -> u64 {
                    if msb == 2 {
                        1 // Remap Generate to 1
                    } else if msb == 3 {
                        // MSB propagates
                        if lsb == 2 {
                            1
                        } else {
                            lsb
                        } // also remap here
                    } else {
                        msb
                    }
                });
        let sum_function = |block_borrow: &mut Ciphertext, previous_block_borrow: &Ciphertext| {
            self.key.unchecked_apply_lookup_table_bivariate_assign(
                block_borrow,
                previous_block_borrow,
                &lut_carry_propagation_sum,
            );
        };
        let mut resolved_carries =
            self.compute_prefix_sum_hillis_steele(groupings_pgns, sum_function);
        resolved_carries.insert(0, self.key.create_trivial(0));
        resolved_carries
    }

    /// This resolves the carries using a sequential algorithm
    /// where each iteration resolves grouping_size - 1 "PGN"
    ///
    /// Blocks must have a value in
    /// - 2 for generate
    /// - 1 for propagate
    /// - 0 for no carry
    ///
    /// This value must be shifted by the position in the block's group.
    ///
    /// The block of the first group (so groupings_pgns[0]) must have a value in
    /// - 1 for generate
    /// - 0 for no carry
    ///
    /// The returned Vec of blocks encrypting 1 if a carry is generated, 0 if not
    pub(crate) fn resolve_carries_of_groups_sequentially(
        &self,
        mut groupings_pgns: Vec<Ciphertext>,
        grouping_size: usize,
    ) -> Vec<Ciphertext> {
        let luts = (0..grouping_size - 1)
            .map(|index| {
                self.key.generate_lookup_table(|propa_cum_sum_block| {
                    (propa_cum_sum_block >> (index + 1)) & 1
                })
            })
            .collect::<Vec<_>>();

        groupings_pgns.rotate_left(1);
        let mut resolved_carries = vec![self.key.create_trivial(0), groupings_pgns.pop().unwrap()];

        for chunk in groupings_pgns.chunks(grouping_size - 1) {
            let mut cum_sums = chunk.to_vec();
            self.key
                .unchecked_add_assign(&mut cum_sums[0], resolved_carries.last().unwrap());

            if chunk.len() > 1 {
                let mut accumulator = cum_sums[0].clone();
                for block in cum_sums[1..].iter_mut() {
                    self.key.unchecked_add_assign(&mut accumulator, block);
                    block.clone_from(&accumulator);
                }
            }

            cum_sums
                .par_iter_mut()
                .zip(luts.par_iter())
                .for_each(|(cum_sum_block, lut)| {
                    self.key.apply_lookup_table_assign(cum_sum_block, lut);
                });

            // Cum sums now contains the output carries
            resolved_carries.append(&mut cum_sums);
        }

        resolved_carries
    }

    fn compute_shifted_blocks_and_block_states(
        &self,
        blocks: &[Ciphertext],
    ) -> (Vec<Ciphertext>, Vec<Ciphertext>) {
        let num_blocks = blocks.len();

        let message_modulus = self.message_modulus().0;

        let block_modulus = self.message_modulus().0 * self.carry_modulus().0;
        let num_bits_in_block = block_modulus.ilog2();

        let grouping_size = num_bits_in_block as usize;

        let shift_block_fn = |block| (block % message_modulus) << 1;
        let mut first_grouping_luts = vec![{
            let first_block_state_fn = |block| {
                if block >= message_modulus {
                    1 // Generates
                } else {
                    0 // Nothing
                }
            };
            self.key
                .generate_many_lookup_table(&[&first_block_state_fn, &shift_block_fn])
        }];
        for i in 1..grouping_size {
            let state_fn = |block| {
                let r = if block >= message_modulus {
                    2 // Generates Carry
                } else if block == message_modulus - 1 {
                    1 // Propagates a carry
                } else {
                    0 // Does not generate carry
                };

                r << (i - 1)
            };
            first_grouping_luts.push(
                self.key
                    .generate_many_lookup_table(&[&state_fn, &shift_block_fn]),
            );
        }

        let other_block_state_luts = (0..grouping_size)
            .map(|i| {
                let state_fn = |block| {
                    let r = if block >= message_modulus {
                        2 // Generates Carry
                    } else if block == message_modulus - 1 {
                        1 // Propagates a carry
                    } else {
                        0 // Does not borrow
                    };

                    r << i
                };
                self.key
                    .generate_many_lookup_table(&[&state_fn, &shift_block_fn])
            })
            .collect::<Vec<_>>();

        // For the last block we do something a bit different because the
        // state we compute will be used (if needed) to compute the output carry
        // of the whole addition. And this computation will be done during the 'cleaning'
        // phase
        let last_block_luts = {
            if blocks.len() == 1 {
                let first_block_state_fn = |block| {
                    if block >= message_modulus {
                        2 << 1 // Generates
                    } else {
                        0 // Nothing
                    }
                };
                self.key
                    .generate_many_lookup_table(&[&first_block_state_fn, &shift_block_fn])
            } else {
                first_grouping_luts[2].clone()
            }
        };

        let tmp = blocks
            .par_iter()
            .enumerate()
            .map(|(index, block)| {
                let grouping_index = index / grouping_size;
                let is_in_first_grouping = grouping_index == 0;
                let index_in_grouping = index % (grouping_size);
                let is_last_index = index == blocks.len() - 1;

                let luts = if is_last_index {
                    &last_block_luts
                } else if is_in_first_grouping {
                    &first_grouping_luts[index_in_grouping]
                } else {
                    &other_block_state_luts[index_in_grouping]
                };
                self.key.apply_many_lookup_table(block, luts)
            })
            .collect::<Vec<_>>();

        let mut shifted_blocks = Vec::with_capacity(num_blocks);
        let mut block_states = Vec::with_capacity(num_blocks);
        for mut blocks in tmp {
            assert_eq!(blocks.len(), 2);
            shifted_blocks.push(blocks.pop().unwrap());
            block_states.push(blocks.pop().unwrap());
        }

        (shifted_blocks, block_states)
    }

    /// Computes a prefix sum/scan in parallel using Hillis & Steel algorithm
    pub(crate) fn compute_prefix_sum_hillis_steele<F>(
        &self,
        mut blocks: Vec<Ciphertext>,
        sum_function: F,
    ) -> Vec<Ciphertext>
    where
        F: for<'a, 'b> Fn(&'a mut Ciphertext, &'b Ciphertext) + Sync,
    {
        debug_assert!(self.key.message_modulus.0 * self.key.carry_modulus.0 >= (1 << 4));

        if blocks.is_empty() || blocks.len() == 1 {
            return blocks;
        }

        let num_blocks = blocks.len();
        let num_steps = blocks.len().ceil_ilog2() as usize;

        let mut space = 1;
        let mut step_output = blocks.clone();
        for _ in 0..num_steps {
            step_output[space..num_blocks]
                .par_iter_mut()
                .enumerate()
                .for_each(|(i, block)| {
                    let prev_block_carry = &blocks[i];
                    sum_function(block, prev_block_carry);
                });
            for i in space..num_blocks {
                blocks[i].clone_from(&step_output[i]);
            }

            space *= 2;
        }

        blocks
    }
}

/// This function is meant to be used to creat the lookup table that prepares
/// the overflow flag.
// Computing the overflow flag is a bit more complex than the carry flag.
//
// The overflow flag is computed by comparing the input carry onto the last bit
// with the output carry of the last bit.
//
// Since we have blocks that encrypts multiple bit,
// we have to compute and encode what the input carry onto the last
// bit is depending on the input carry onto the last block.
//
// So this function creates a lookuptable that when applied to a block
// packing the last blocks (MSB) of 2 number, will resulting in a block
// where:
//
// - at bit index 2 is stored whether overflow happens if the input bloc carry is '2'
// - at bit index 3 is stored whether overflow happens if the input bloc carry is '1'
fn overflow_flag_preparation_lut(
    last_lhs_block: u64,
    last_rhs_block: u64,
    num_bits_in_message: u64,
) -> u64 {
    let mask = (1 << (num_bits_in_message - 1)) - 1;
    let lhs_except_last_bit = last_lhs_block & mask;
    let rhs_except_last_bit = last_rhs_block & mask;

    let overflows_with_given_input_carry = |input_carry| {
        let output_carry =
            ((last_lhs_block + last_rhs_block + input_carry) >> num_bits_in_message) & 1;

        let input_carry_to_last_bit = ((lhs_except_last_bit + rhs_except_last_bit + input_carry)
            >> (num_bits_in_message - 1))
            & 1;

        u64::from(input_carry_to_last_bit != output_carry)
    };

    (overflows_with_given_input_carry(1) << 3) | (overflows_with_given_input_carry(0) << 2)
}

#[cfg(test)]
mod tests {
    use super::{OutputFlag, PropagationFlag};
    use crate::integer::gen_keys_radix;
    use crate::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;

    #[test]
    fn test_propagate_single_carry_on_empty_input() {
        // Parameters and num blocks do not matter here
        let (_, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, 4);

        assert!(sks
            .propagate_single_carry_parallelized(&mut [], None, PropagationFlag::None)
            .is_none());
        for flag in [OutputFlag::Carry, OutputFlag::Overflow] {
            let result = sks
                .advanced_add_assign_with_carry_at_least_4_bits(&mut [], &[], None, flag)
                .unwrap();
            assert_eq!(result, sks.create_trivial_boolean_block(false));
        }
    }

    #[test]
    fn test_ripple_add_single_bit_flags_with_input_carry() {
        use crate::shortint::parameters::test_params::TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128;

        let (_, sks) = gen_keys_radix(TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128, 1);
        for lhs in 0..=1 {
            for rhs in 0..=1 {
                for carry_in in [false, true] {
                    let sum = lhs + rhs + u64::from(carry_in);
                    let carry_out = sum >= 2;
                    for (flag, expected) in [
                        (OutputFlag::Carry, carry_out),
                        (OutputFlag::Overflow, carry_in != carry_out),
                    ] {
                        let mut blocks = [sks.key.create_trivial(lhs)];
                        let result = sks
                            .advanced_add_assign_with_carry_parallelized(
                                &mut blocks,
                                &[sks.key.create_trivial(rhs)],
                                Some(&sks.create_trivial_boolean_block(carry_in)),
                                flag,
                            )
                            .unwrap();
                        assert_eq!(blocks[0].decrypt_trivial().unwrap(), sum % 2);
                        assert_eq!(result.decrypt_trivial().unwrap(), expected);
                    }
                }
            }
        }
    }

    #[test]
    fn test_grouped_add_single_block_signed_overflow_with_input_carry() {
        let (_, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, 1);
        let rhs = [sks.key.create_trivial(0)];
        for carry in [false, true] {
            // In two signed bits, 1 + 0 overflows exactly when the input carry is set.
            let mut lhs = [sks.key.create_trivial(1)];
            let overflow = sks
                .advanced_add_assign_with_carry_at_least_4_bits(
                    &mut lhs,
                    &rhs,
                    Some(&sks.create_trivial_boolean_block(carry)),
                    OutputFlag::Overflow,
                )
                .unwrap();
            assert_eq!(lhs[0].decrypt_trivial().unwrap(), 1 + u64::from(carry));
            assert_eq!(overflow.decrypt_trivial().unwrap(), carry);
        }
    }
}
