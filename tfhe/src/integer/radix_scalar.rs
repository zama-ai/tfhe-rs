use super::bigint::static_signed::StaticSignedBigInt;
use super::bigint::static_unsigned::StaticUnsignedBigInt;
use super::block_decomposition::{BlockDecomposer, BlockDecompositionInput};
use crate::core_crypto::prelude::{SignedMarker, Signedness, UnsignedMarker};
use num_bigint::{BigInt, BigUint};

mod sealed {
    pub trait Scalar {}
    pub trait Clear {}
}

/// A scalar convertible to the standard clear integer of the same signedness.
///
/// We use this trait as the conversion trait to go from an integer type
/// to the one that matches the radix type.
pub trait RadixScalar: sealed::Scalar {
    type Clear: RadixClear;

    fn into_clear(self) -> Self::Clear;
}

/// The clear integer associated with a radix ciphertext.
pub trait RadixClear:
    sealed::Clear + RadixScalar<Clear = Self> + Clone + BlockDecompositionInput
{
    /// Whether this clear type can represent negative values.
    type Signedness: Signedness;

    const ONE: Self;
    const IS_SIGNED: bool = <Self::Signedness as Signedness>::IS_SIGNED;

    /// Returns the minimum number of bits needed to represent this value with its signedness.
    ///
    /// Zero takes one bit.
    /// Unsigned values use binary magnitude, and signed values use
    /// two's complement including the sign bit.
    /// For example, unsigned 8 and signed -8 each take four bits,
    /// while signed 8 takes five.
    fn min_repr_bits(&self) -> u64;

    /// Returns `-self` modulo 2**radix_bits
    fn wrapping_neg(self, radix_bits: u64) -> Self;

    /// Yields exactly `block_count` digits, least significant first. Bits beyond
    /// that width are discarded, and negative values are sign-extended.
    ///
    /// # Panics
    ///
    /// Panics if `bits_per_block` is outside `1..=8` or the total bit count exceeds `u32::MAX`.
    fn radix_blocks(&self, bits_per_block: u32, block_count: usize) -> impl Iterator<Item = u8> {
        BlockDecomposer::with_block_count(self.clone(), bits_per_block, block_count).iter_as::<u8>()
    }
}

macro_rules! impl_radix_scalar {
    ($clear:ty => $($scalar:ty),+ $(,)?) => {
        $(
            impl sealed::Scalar for $scalar {}

            impl RadixScalar for $scalar {
                type Clear = $clear;

                fn into_clear(self) -> Self::Clear {
                    self.into()
                }
            }
        )+
    };
}

impl_radix_scalar!(BigUint => u8, u16, u32, u64, u128, usize, BigUint);
impl_radix_scalar!(BigInt => i8, i16, i32, i64, i128, isize, BigInt);

impl<const N: usize> sealed::Scalar for StaticUnsignedBigInt<N> {}

impl<const N: usize> RadixScalar for StaticUnsignedBigInt<N> {
    type Clear = BigUint;

    fn into_clear(self) -> Self::Clear {
        BigUint::from_bytes_le(self.0.map(u64::to_le_bytes).as_flattened())
    }
}

impl<const N: usize> sealed::Scalar for StaticSignedBigInt<N> {}

impl<const N: usize> RadixScalar for StaticSignedBigInt<N> {
    type Clear = BigInt;

    fn into_clear(self) -> Self::Clear {
        BigInt::from_signed_bytes_le(self.0.map(u64::to_le_bytes).as_flattened())
    }
}

impl sealed::Clear for BigUint {}

impl RadixClear for BigUint {
    type Signedness = UnsignedMarker;

    const ONE: Self = Self::ONE;

    fn min_repr_bits(&self) -> u64 {
        self.bit_width()
    }

    fn wrapping_neg(self, radix_bits: u64) -> Self {
        let modulus = Self::ONE << radix_bits;
        let low_bits = self & (&modulus - 1u8);
        if low_bits == Self::ZERO {
            Self::ZERO
        } else {
            modulus - low_bits
        }
    }
}

impl sealed::Clear for BigInt {}

impl RadixClear for BigInt {
    type Signedness = SignedMarker;

    const ONE: Self = Self::ONE;

    fn min_repr_bits(&self) -> u64 {
        self.bit_width()
    }

    fn wrapping_neg(self, radix_bits: u64) -> Self {
        let negated = -self;
        if negated.min_repr_bits() <= radix_bits {
            return negated;
        }

        let modulus = Self::ONE << radix_bits;
        let low_bits = negated & (&modulus - 1u8);
        if radix_bits > 0 && low_bits.bit(radix_bits - 1) {
            low_bits - modulus
        } else {
            low_bits
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integer::{I256, U256};

    #[test]
    fn signed_wrapping_neg_at_radix_width() {
        for (value, expected) in [(-512, 0), (-129, -127), (-128, -128), (-1, 1), (129, 127)] {
            assert_eq!(BigInt::from(value).wrapping_neg(8), BigInt::from(expected));
        }
    }

    #[test]
    fn static_bigint_into_clear() {
        let high_bit = BigUint::from(1u8) << 255;
        assert_eq!(U256::from([5, 0, 0, 1 << 63]).into_clear(), &high_bit + 5u8);
        assert_eq!(
            I256::from([5, 0, 0, 1 << 63]).into_clear(),
            BigInt::from(5) - BigInt::from(high_bit)
        );
    }
}
