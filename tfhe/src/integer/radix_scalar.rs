use super::bigint::static_signed::StaticSignedBigInt;
use super::bigint::static_unsigned::StaticUnsignedBigInt;
use super::block_decomposition::{BlockDecomposer, BlockDecompositionInput};
use crate::core_crypto::prelude::{SignedMarker, Signedness, UnsignedMarker};
use num_bigint::{BigInt, BigUint};

mod sealed {
    pub trait Scalar {}
    pub trait Clear {}
}

/// Converts an integer into the [`RadixClear`] type of the same signedness.
pub trait IntoRadixClear: sealed::Scalar {
    type Clear: RadixClear;

    fn into_clear(self) -> Self::Clear;
}

/// The clear integer associated with a radix ciphertext.
pub trait RadixClear: sealed::Clear + Clone + BlockDecompositionInput {
    /// Whether this clear type can represent negative values.
    type Signedness: Signedness;

    const IS_SIGNED: bool = <Self::Signedness as Signedness>::IS_SIGNED;

    /// Yields exactly `block_count` digits, least significant first. Bits beyond
    /// that width are discarded, and negative values are sign-extended.
    ///
    /// # Panics
    ///
    /// Panics if `bits_per_block` is outside `1..=64` or the total bit count exceeds `u32::MAX`.
    fn radix_blocks(self, bits_per_block: u32, block_count: usize) -> BlockDecomposer<Self> {
        BlockDecomposer::with_block_count(self, bits_per_block, block_count)
    }
}

macro_rules! impl_into_radix_clear {
    ($clear:ty => $($scalar:ty),+ $(,)?) => {
        $(
            impl sealed::Scalar for $scalar {}

            impl IntoRadixClear for $scalar {
                type Clear = $clear;

                fn into_clear(self) -> Self::Clear {
                    self.into()
                }
            }
        )+
    };
}

impl_into_radix_clear!(BigUint => u8, u16, u32, u64, u128, usize, BigUint);
impl_into_radix_clear!(BigInt => i8, i16, i32, i64, i128, isize, BigInt);

impl<const N: usize> sealed::Scalar for StaticUnsignedBigInt<N> {}

impl<const N: usize> IntoRadixClear for StaticUnsignedBigInt<N> {
    type Clear = BigUint;

    fn into_clear(self) -> Self::Clear {
        BigUint::from_bytes_le(self.0.map(u64::to_le_bytes).as_flattened())
    }
}

impl<const N: usize> sealed::Scalar for StaticSignedBigInt<N> {}

impl<const N: usize> IntoRadixClear for StaticSignedBigInt<N> {
    type Clear = BigInt;

    fn into_clear(self) -> Self::Clear {
        BigInt::from_signed_bytes_le(self.0.map(u64::to_le_bytes).as_flattened())
    }
}

impl sealed::Clear for BigUint {}

impl RadixClear for BigUint {
    type Signedness = UnsignedMarker;
}

impl sealed::Clear for BigInt {}

impl RadixClear for BigInt {
    type Signedness = SignedMarker;
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integer::{I256, U256};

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
