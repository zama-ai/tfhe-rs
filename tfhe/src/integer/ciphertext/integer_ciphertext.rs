use super::{RadixCiphertext, SignedRadixCiphertext};
use crate::integer::RadixClear;
use crate::shortint::Ciphertext;
use num_bigint::{BigInt, BigUint};

pub trait IntegerCiphertext: Clone {
    fn blocks(&self) -> &[Ciphertext];
    fn moduli(&self) -> Vec<u64> {
        self.blocks().iter().map(|x| x.message_modulus.0).collect()
    }

    fn from_blocks(blocks: Vec<Ciphertext>) -> Self;

    fn blocks_mut(&mut self) -> &mut [Ciphertext];
}

pub trait IntegerRadixCiphertext: IntegerCiphertext + Sync + Send + From<Vec<Ciphertext>> {
    /// The clear integer type with the same signedness as this ciphertext.
    type Clear: RadixClear;

    const IS_SIGNED: bool;

    fn block_carries_are_empty(&self) -> bool {
        self.blocks().iter().all(Ciphertext::carry_is_empty)
    }

    /// Returns whether the ciphertext is ready to be used as the input of an
    /// operation that expects clean inputs (i.e. the "default" ops).
    ///
    /// Being clean means that, for each block, the carries are empty **and** the noise is
    /// at most nominal.
    ///
    /// To clean a ciphertext, use [`full_propagate_parallelized`]
    ///
    /// [`full_propagate_parallelized`]: crate::integer::ServerKey::full_propagate_parallelized
    fn is_clean(&self) -> bool {
        self.blocks().iter().all(Ciphertext::is_clean)
    }

    /// Returns whether the ciphertext _seems_ like it holds/encrypts
    /// a boolean (0 or 1) value.
    ///
    /// Since it uses degree to do so, it will not
    /// always return the correct answer.
    fn holds_boolean_value(&self) -> bool {
        self.blocks()[0].degree.get() <= 1
            && self.blocks()[1..]
                .iter()
                .all(|block| block.degree.get() == 0)
    }

    fn into_blocks(self) -> Vec<Ciphertext>;
}

impl IntegerCiphertext for RadixCiphertext {
    fn blocks(&self) -> &[Ciphertext] {
        &self.blocks
    }

    fn from_blocks(blocks: Vec<Ciphertext>) -> Self {
        Self::from(blocks)
    }

    fn blocks_mut(&mut self) -> &mut [Ciphertext] {
        &mut self.blocks
    }
}

impl IntegerRadixCiphertext for RadixCiphertext {
    type Clear = BigUint;

    const IS_SIGNED: bool = false;

    fn into_blocks(self) -> Vec<Ciphertext> {
        self.blocks
    }
}

impl IntegerCiphertext for SignedRadixCiphertext {
    fn blocks(&self) -> &[Ciphertext] {
        &self.blocks
    }

    fn from_blocks(blocks: Vec<Ciphertext>) -> Self {
        Self::from(blocks)
    }

    fn blocks_mut(&mut self) -> &mut [Ciphertext] {
        &mut self.blocks
    }
}

impl IntegerRadixCiphertext for SignedRadixCiphertext {
    type Clear = BigInt;

    const IS_SIGNED: bool = true;

    fn into_blocks(self) -> Vec<Ciphertext> {
        self.blocks
    }
}

// Yet another trait, this is to avoid breaking the logic with IntegerCiphertext which BooleanBlock
// does not implement for good reasons IIRC.
pub trait AsShortintCiphertextSlice {
    fn as_ciphertext_slice(&self) -> &[Ciphertext];
}

impl<T: IntegerCiphertext> AsShortintCiphertextSlice for T {
    fn as_ciphertext_slice(&self) -> &[Ciphertext] {
        self.blocks()
    }
}

impl AsShortintCiphertextSlice for super::BooleanBlock {
    fn as_ciphertext_slice(&self) -> &[Ciphertext] {
        core::slice::from_ref(&self.0)
    }
}
