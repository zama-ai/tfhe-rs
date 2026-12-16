mod abs;
mod add;
mod bit_extractor;
pub(crate) mod bitonic_shuffle;
mod bitwise_op;
mod block_shift;
pub(crate) mod cmux;
mod comparison;
mod count_consecutive_bits;
mod div_mod;
#[cfg(any(test, feature = "legacy-overshift"))]
pub(super) mod legacy_shift;
mod modulus_switch_compression;
mod mul;
mod neg;
mod rotate;
pub(crate) mod scalar_add;
mod scalar_bitwise_op;
mod scalar_comparison;
pub(crate) mod scalar_div_mod;
mod scalar_mul;
pub(crate) mod scalar_rotate;
pub(crate) mod scalar_shift;
mod scalar_sub;
mod shift;
pub(crate) mod sub;
mod sum;

mod count_zeros_ones;
mod dot_prod;
pub(crate) mod ilog2;
pub(crate) mod kv_store;
mod reverse_bits;
mod scalar_dot_prod;
mod slice;
#[cfg(test)]
pub(crate) mod test_harness;
#[cfg(test)]
pub(crate) mod tests_boolean;
#[cfg(test)]
pub(crate) mod tests_cases_unsigned;
#[cfg(test)]
pub(crate) mod tests_long_run;
#[cfg(test)]
pub(crate) mod tests_signed;
#[cfg(test)]
pub(crate) mod tests_unsigned;
mod vector_comparisons;
mod vector_find;

use std::borrow::Cow;

use super::ServerKey;
use crate::integer::ciphertext::IntegerRadixCiphertext;
use crate::integer::RadixCiphertext;
use crate::shortint::ciphertext::{Ciphertext, MaxDegree, MaxNoiseLevel, NoiseLevel};
pub(crate) use add::OutputFlag;
pub use bitonic_shuffle::{AttackerAdvantage, BitonicShuffleKeySize, CollisionProbability};
use rayon::prelude::*;
pub use scalar_div_mod::{MiniUnsignedInteger, Reciprocable};
pub use vector_find::MatchValues;

enum CarryPropagation {
    Ripple1_1,
    Grouped,
}

impl ServerKey {
    fn carry_propagation(&self) -> CarryPropagation {
        match (self.message_modulus().0, self.carry_modulus().0) {
            (2, 2) => CarryPropagation::Ripple1_1,
            (message, carry) if message >= 4 && carry >= message => CarryPropagation::Grouped,
            (message, carry) => {
                panic!("Unsupported radix message and carry moduli: {message}, {carry}")
            }
        }
    }

    /// Propagate the carry of the 'index' block to the next one.
    ///
    /// # Example
    ///
    ///```rust
    /// use tfhe::integer::{gen_keys_radix, IntegerCiphertext};
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg = 7u64;
    ///
    /// let ct1 = cks.encrypt(msg);
    /// let ct2 = cks.encrypt(msg);
    ///
    /// // Compute homomorphically an addition:
    /// let mut ct_res = sks.unchecked_add(&ct1, &ct2);
    /// let carry = sks.propagate_parallelized(&mut ct_res, 0);
    ///
    /// // Decrypt one block:
    /// let res: u64 = cks.decrypt_one_block(&ct_res.blocks()[1]);
    /// assert_eq!(3, res);
    /// ```
    pub fn propagate_parallelized<T>(&self, ctxt: &mut T, index: usize) -> Ciphertext
    where
        T: IntegerRadixCiphertext,
    {
        let (carry, message) = rayon::join(
            || self.key.carry_extract(&ctxt.blocks()[index]),
            || self.key.message_extract(&ctxt.blocks()[index]),
        );
        ctxt.blocks_mut()[index] = message;

        //add the carry to the next block
        if index < ctxt.blocks().len() - 1 {
            self.key
                .unchecked_add_assign(&mut ctxt.blocks_mut()[index + 1], &carry);
        }

        carry
    }

    /// Propagates carries starting from start_index.
    ///
    /// Does nothing if start_index >= ctxt.len() or ctxt is empty
    pub fn partial_propagate_parallelized<T>(&self, ctxt: &mut T, start_index: usize)
    where
        T: IntegerRadixCiphertext,
    {
        if start_index >= ctxt.blocks().len() {
            return;
        }

        self.partial_propagate_blocks_parallelized(&mut ctxt.blocks_mut()[start_index..]);
    }

    fn partial_propagate_blocks_parallelized(&self, blocks: &mut [Ciphertext]) {
        // Extract message blocks and carry blocks from the
        // input block slice.
        // Carries Vec has one less block than message Vec
        let extract_message_and_carry_blocks = |blocks: &[Ciphertext]| {
            let num_blocks = blocks.len();

            rayon::join(
                || {
                    blocks
                        .par_iter()
                        .map(|block| self.key.message_extract(block))
                        .collect::<Vec<_>>()
                },
                || {
                    let mut carry_blocks = Vec::with_capacity(num_blocks);
                    // No need to compute the carry of the last block, we would just throw it away
                    blocks[..num_blocks - 1]
                        .par_iter()
                        .map(|block| self.key.carry_extract(block))
                        .collect_into_vec(&mut carry_blocks);
                    carry_blocks
                },
            )
        };

        match self.carry_propagation() {
            CarryPropagation::Grouped => {
                let highest_degree = blocks
                    .iter()
                    .max_by(|block_a, block_b| block_a.degree.get().cmp(&block_b.degree.get()))
                    .map(|block| block.degree.get())
                    .unwrap(); // We checked for emptiness earlier

                if highest_degree >= (self.key.message_modulus.0 - 1) * 2 {
                    // At least one of the blocks has more than one carry,
                    // we need to extract message and carries, then add + propagate
                    let (mut message_blocks, carry_blocks) =
                        extract_message_and_carry_blocks(blocks);

                    blocks[0] = message_blocks.remove(0);
                    let mut lhs = RadixCiphertext::from(message_blocks);
                    let rhs = RadixCiphertext::from(carry_blocks);
                    self.add_assign_with_carry_parallelized(&mut lhs, &rhs, None);
                    blocks[1..].clone_from_slice(&lhs.blocks);
                } else {
                    let input_carry = None;
                    self.propagate_single_carry_parallelized(
                        blocks,
                        input_carry,
                        add::PropagationFlag::None,
                    );
                }
            }
            CarryPropagation::Ripple1_1 => {
                let max_incoming_carry = self.carry_modulus().0 - 1;
                let max_degree_to_receive_carry =
                    MaxDegree::new(self.key.max_degree().get() - max_incoming_carry);
                // A carry is a fresh ciphertext, adding it increases the noise level by NOMINAL.
                let max_noise_level_to_receive_carry =
                    MaxNoiseLevel::new(self.key.max_noise_level.get() - NoiseLevel::NOMINAL.get());

                // The first block is not checked as it won't receive any carry.
                let all_blocks_can_receive_carry = blocks[1..].iter().all(|b| {
                    max_degree_to_receive_carry.validate(b.degree).is_ok()
                        && max_noise_level_to_receive_carry
                            .validate(b.noise_level())
                            .is_ok()
                });

                let mut start_index = 0;
                if !all_blocks_can_receive_carry {
                    // At least one of the blocks than can receive a carry, won't be able to,
                    // so we need to do a first 'partial' round
                    let (mut message_blocks, carry_blocks) =
                        extract_message_and_carry_blocks(blocks);
                    blocks[0..].swap_with_slice(&mut message_blocks);
                    for (block, carry) in blocks[1..].iter_mut().zip(carry_blocks.iter()) {
                        self.key.unchecked_add_assign(block, carry);
                    }
                    // We can start propagation one index later as we already did the first block
                    start_index += 1;
                }

                self.ripple_carry_propagate_1_1(&mut blocks[start_index..], None, OutputFlag::None);
            }
        }
    }

    /// Propagate all the carries.
    ///
    /// # Example
    ///
    ///```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// // Generate the client key and the server key:
    /// let num_blocks = 4;
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128, num_blocks);
    ///
    /// let msg = 10u64;
    ///
    /// let ct1 = cks.encrypt(msg);
    /// let ct2 = cks.encrypt(msg);
    ///
    /// // Compute homomorphically an addition:
    /// let mut ct_res = sks.unchecked_add(&ct1, &ct2);
    /// sks.full_propagate_parallelized(&mut ct_res);
    ///
    /// // Decrypt:
    /// let res: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(msg + msg, res);
    /// ```
    pub fn full_propagate_parallelized<T>(&self, ctxt: &mut T)
    where
        T: IntegerRadixCiphertext,
    {
        let num_blocks = ctxt.blocks().len();

        // Start the propagation on the first block that has carries
        let Some(start_index) = ctxt
            .blocks()
            .iter()
            .position(|block| !block.carry_is_empty())
        else {
            // No block has any carries. However, we still need to clean the noise
            ctxt.blocks_mut()
                .par_iter_mut()
                .filter(|block| block.noise_level() > NoiseLevel::NOMINAL)
                .for_each(|block| self.key.message_extract_assign(block));
            return;
        };

        // End the propagation 2 blocks after the last non-trivial zero block.
        // We end it 2 blocks after because, in the worst case:
        // 1) the last block (block `n`) 'immediate' carry will be the block n+1
        // 2) a carry may be propagated from a block `< n` to block `n + 2` because block n is full
        //
        // e.g., 2 blocks, 2_2, notation: 0bcarry|msg, block in little endian order
        // input: [0b11|11, 0b11|11, 0b00|00, 0b00|00, 0b00|00] = (5 * 15) % (1024)
        // msg  : [0b00|11, 0b00|11, 0b00|00, 0b00|00, 0b00|00] = 15
        // carry: [0b00|00, 0b00|11, 0b00|11, 0b00|00, 0b00|00] = 60
        // msg + carry = [0b00|11, 0b00|11+11, 0b00|11, 0b00|00, 0b00|00]
        // msg + carry = [0b00|00, 0b00|10, 0b00|11+1, 0b00|00, 0b00|00]
        // msg + carry = [0b00|00, 0b00|10, 0b00|00, 0b0|01, 0b00|00] = 75 = 5 * 15
        // As we can see, the result is on n+2 = 4 block
        // there is no need to consider the last block
        let end_index = ctxt
            .blocks()
            .iter()
            .rposition(|block| block.degree.get() != 0)
            .map(|pos| (pos + 2).min(num_blocks - 1))
            // This can't fail, has if start_index is Some(_)
            // => there is a block with carries
            // => there is a block non-zero degree
            .unwrap();

        let (blocks, ignored) = ctxt.blocks_mut().split_at_mut(end_index + 1);
        let n = blocks.len();
        let (to_be_cleaned, to_be_propagated) = blocks.split_at_mut(start_index.min(n));

        rayon::scope(|s| {
            if !to_be_propagated.is_empty() {
                s.spawn(|_| {
                    self.partial_propagate_blocks_parallelized(to_be_propagated);
                })
            }

            if !to_be_cleaned.is_empty() {
                s.spawn(|_| {
                    to_be_cleaned
                        .par_iter_mut()
                        .filter(|block| block.noise_level() > NoiseLevel::NOMINAL)
                        .for_each(|block| self.key.message_extract_assign(block));
                });
            }

            if !ignored.is_empty() {
                // We may actually still need to clean blocks in the 'ignored' part of the
                // propagation
                s.spawn(|_| {
                    ignored
                        .par_iter_mut()
                        .filter(|block| block.noise_level() > NoiseLevel::NOMINAL)
                        .for_each(|block| self.key.message_extract_assign(block));
                });
            }
        })
    }

    /// Cleans the input ct so that it is ready to be used in a default ops
    ///
    /// Returns a Cow::Owned if a clone was necessary for the cleaning,
    /// Cow::Borrowed otherwise
    pub(crate) fn clean_for_default_op<'a, T>(&self, ct: &'a T) -> Cow<'a, T>
    where
        T: IntegerRadixCiphertext,
    {
        if ct.is_clean() {
            Cow::Borrowed(ct)
        } else {
            let mut cloned = ct.clone();
            self.full_propagate_parallelized(&mut cloned);
            Cow::Owned(cloned)
        }
    }

    /// Cleans the input inplace so that it is ready to be used in a default ops
    pub(crate) fn clean_inplace_for_default_op<T>(&self, ct: &mut T)
    where
        T: IntegerRadixCiphertext,
    {
        if !ct.is_clean() {
            self.full_propagate_parallelized(ct);
        }
    }

    /// Cleans both inputs of a default binary op so that they are ready to be used, each into
    /// a `Cow` (owned only if it had to be cleaned).
    ///
    /// Both cleanings run in parallel.
    pub(crate) fn clean_for_default_binary_op<'a, Lhs, Rhs>(
        &self,
        lhs: &'a Lhs,
        rhs: &'a Rhs,
    ) -> (Cow<'a, Lhs>, Cow<'a, Rhs>)
    where
        Lhs: IntegerRadixCiphertext,
        Rhs: IntegerRadixCiphertext,
    {
        rayon::join(
            || self.clean_for_default_op(lhs),
            || self.clean_for_default_op(rhs),
        )
    }

    /// Cleans both inputs of a default binary assign op so that they are ready to be used:
    /// `lhs` inplace, `rhs` into a `Cow` (owned only if it had to be cleaned).
    ///
    /// Both cleanings run in parallel.
    pub(crate) fn clean_for_default_binary_assign_op<'a, Lhs, Rhs>(
        &self,
        lhs: &mut Lhs,
        rhs: &'a Rhs,
    ) -> Cow<'a, Rhs>
    where
        Lhs: IntegerRadixCiphertext,
        Rhs: IntegerRadixCiphertext,
    {
        let ((), rhs) = rayon::join(
            || self.clean_inplace_for_default_op(lhs),
            || self.clean_for_default_op(rhs),
        );
        rhs
    }
}
