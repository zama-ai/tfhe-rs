use crate::integer::tests::uint::Uint;
use rand::{Rng, RngCore};

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) struct Int {
    value: i128,
    bits: u32,
}

impl Int {
    pub(crate) fn bits(self) -> u32 {
        self.bits
    }

    pub(crate) fn value(self) -> i128 {
        self.value
    }

    pub(crate) fn new(value: i128, bits: u32) -> Self {
        assert!(
            (1..=128).contains(&bits),
            "Int width must be in 1..=128, got {bits}"
        );

        Self { bits: 128, value }.cast(bits)
    }

    pub(crate) fn random(bits: u32) -> impl Fn(&mut dyn RngCore) -> Self {
        move |rng| {
            let range = Self::value_range(bits);
            let raw = rng.gen_range(range);
            Self::new(raw, bits)
        }
    }

    pub(crate) fn one(bits: u32) -> Self {
        Self::new(1, bits)
    }

    pub(crate) fn zero(bits: u32) -> Self {
        Self::new(0, bits)
    }

    /// The smallest value representable on `bits` bits (`-2^(bits - 1)`).
    pub(crate) fn min(bits: u32) -> Self {
        Self::new(Self::min_value(bits), bits)
    }

    /// The largest value representable on `bits` bits (`2^(bits - 1) - 1`).
    pub(crate) fn max(bits: u32) -> Self {
        Self::new(Self::max_value(bits), bits)
    }

    /// `2^bits - 1` as a raw integer, used to keep the low `bits` bits of a value.
    fn mask(bits: u32) -> i128 {
        if bits >= 128 {
            -1
        } else {
            (1i128 << bits) - 1
        }
    }

    fn min_value(bits: u32) -> i128 {
        assert!(
            (1..=128).contains(&bits),
            "Int width must be in 1..=128, got {bits}"
        );
        -1 << (bits - 1)
    }

    fn max_value(bits: u32) -> i128 {
        assert!(
            (1..=128).contains(&bits),
            "Int width must be in 1..=128, got {bits}"
        );
        -1 ^ (-1 << (bits - 1))
    }

    /// The values representable on `bits` bits.
    pub(crate) fn value_range(bits: u32) -> std::ops::RangeInclusive<i128> {
        Self::min_value(bits)..=Self::max_value(bits)
    }

    pub(crate) fn assert_same_width(self, other: Self) {
        assert_eq!(
            self.bits, other.bits,
            "Int arithmetic on mismatched widths ({} vs {})",
            self.bits, other.bits
        );
    }

    pub(crate) fn wrapping_add(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value.wrapping_add(other.value), self.bits)
    }

    pub(crate) fn overflowing_add(self, other: Self) -> (Self, bool) {
        self.assert_same_width(other);
        self.overflowing_scalar_add(other)
    }

    pub(crate) fn wrapping_sub(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value.wrapping_sub(other.value), self.bits)
    }

    pub(crate) fn overflowing_sub(self, other: Self) -> (Self, bool) {
        self.assert_same_width(other);
        self.overflowing_scalar_sub(other)
    }

    pub(crate) fn wrapping_mul(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value.wrapping_mul(other.value), self.bits)
    }

    pub(crate) fn overflowing_mul(self, other: Self) -> (Self, bool) {
        self.assert_same_width(other);
        // An i128 overflow means the exact product fits no width the model supports
        let overflowed = self
            .value
            .checked_mul(other.value)
            .is_none_or(|exact| !Self::value_range(self.bits).contains(&exact));
        (self.wrapping_mul(other), overflowed)
    }

    /// Quotient (truncated towards zero) and remainder: `MIN / -1` wraps to `MIN`, with a zero
    /// remainder. For a zero divisor this is the FHE division's result: -1 for a numerator
    /// >= 0, 1 otherwise, and the numerator.
    pub(crate) fn div_rem(self, other: Self) -> (Self, Self) {
        self.assert_same_width(other);
        if other.value == 0 {
            let quotient = if self.value >= 0 { -1 } else { 1 };
            return (Self::new(quotient, self.bits), self);
        }
        (
            Self::new(self.value.wrapping_div(other.value), self.bits),
            Self::new(self.value.wrapping_rem(other.value), self.bits),
        )
    }

    /// Quotient rounded towards minus infinity and remainder (of the divisor's sign): the
    /// truncated [`Self::div_rem`] minus one and plus the divisor when the remainder is not
    /// zero and its sign differs from the divisor's. The FHE floor division does the same,
    /// zero divisor included: -1 for a numerator >= 0, 0 otherwise, and the numerator.
    pub(crate) fn div_rem_floor(self, other: Self) -> (Self, Self) {
        let (quotient, remainder) = self.div_rem(other);
        if remainder.value != 0 && (remainder.value < 0) != (other.value < 0) {
            (
                Self::new(quotient.value - 1, self.bits),
                Self::new(remainder.value + other.value, self.bits),
            )
        } else {
            (quotient, remainder)
        }
    }

    pub(crate) fn wrapping_neg(self) -> Self {
        Self::new(self.value.wrapping_neg(), self.bits)
    }

    /// Absolute value, the minimum being its own (it has no positive counterpart on the width).
    pub(crate) fn wrapping_abs(self) -> Self {
        if self.value < 0 {
            self.wrapping_neg()
        } else {
            self
        }
    }

    // Bitwise operations on the sign extended values give sign extended values, they are
    // the operations on the two's complement bit patterns.
    pub(crate) fn bitand(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value & other.value, self.bits)
    }

    pub(crate) fn bitor(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value | other.value, self.bits)
    }

    pub(crate) fn bitxor(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value ^ other.value, self.bits)
    }

    pub(crate) fn bitnot(self) -> Self {
        Self::new(!self.value, self.bits)
    }

    /// Negation, which overflows only for the minimum value, whose opposite is one past the
    /// maximum of the width.
    pub(crate) fn overflowing_neg(self) -> (Self, bool) {
        (
            self.wrapping_neg(),
            self.value == Self::min_value(self.bits),
        )
    }

    /// `self + scalar` where `scalar` may have any width: the result is on `self`'s width,
    /// the overflow is that of the exact sum, like the FHE `overflowing_scalar_add`.
    pub(crate) fn overflowing_scalar_add(self, scalar: Self) -> (Self, bool) {
        let result = self.wrapping_add(scalar.cast(self.bits));
        // An i128 overflow means the exact sum fits no width the model supports
        let overflowed = self
            .value
            .checked_add(scalar.value)
            .is_none_or(|exact| !Self::value_range(self.bits).contains(&exact));
        (result, overflowed)
    }

    /// `self - scalar` where `scalar` may have any width: the result is on `self`'s width,
    /// the overflow is that of the exact difference, like the FHE `overflowing_scalar_sub`.
    pub(crate) fn overflowing_scalar_sub(self, scalar: Self) -> (Self, bool) {
        let result = self.wrapping_sub(scalar.cast(self.bits));
        let overflowed = self
            .value
            .checked_sub(scalar.value)
            .is_none_or(|exact| !Self::value_range(self.bits).contains(&exact));
        (result, overflowed)
    }

    pub(crate) fn cast(self, target_bits: u32) -> Self {
        assert!(
            (1..=128).contains(&target_bits),
            "Int width must be in 1..=128, got {target_bits}"
        );

        if target_bits >= self.bits {
            // We do nothing because the `value` is already
            // in a representable range
            Self {
                bits: target_bits,
                value: self.value,
            }
        } else {
            // First truncate the bits, then sign extend to get a valid i128
            let mut value = self.value & Self::mask(target_bits);
            value <<= u128::BITS - target_bits;
            value >>= u128::BITS - target_bits;

            Self {
                bits: target_bits,
                value,
            }
        }
    }

    /// The bits of the value (two's complement), as an unsigned model of the same width.
    fn bit_pattern(self) -> Uint {
        Uint::new(self.value as u128, self.bits)
    }

    /// The value whose bits (two's complement) are `pattern`.
    fn from_bit_pattern(pattern: Uint) -> Self {
        Self::new(pattern.value() as i128, pattern.bits())
    }

    /// Left shift, an amount of at least the width shifts every bit out.
    ///
    /// Unlike Rust's `wrapping_shl`, the amount is not reduced modulo the width.
    pub(crate) fn shl(self, amount: u128) -> Self {
        Self::from_bit_pattern(self.bit_pattern().shl(amount))
    }

    /// Arithmetic right shift, an amount of at least the width leaves only copies of the sign
    /// bit (0 or -1).
    ///
    /// Unlike Rust's `wrapping_shr`, the amount is not reduced modulo the width.
    pub(crate) fn shr(self, amount: u128) -> Self {
        // A shift by `bits - 1` already leaves only copies of the sign bit
        let amount = amount.min(u128::from(self.bits - 1));
        Self::new(self.value >> amount, self.bits)
    }

    /// Rotation of the bits within the width, the amount is reduced modulo the width.
    pub(crate) fn rotate_left(self, amount: u128) -> Self {
        Self::from_bit_pattern(self.bit_pattern().rotate_left(amount))
    }

    /// Rotation of the bits within the width, the amount is reduced modulo the width.
    pub(crate) fn rotate_right(self, amount: u128) -> Self {
        Self::from_bit_pattern(self.bit_pattern().rotate_right(amount))
    }
}

/// Ordering of two values of the same width, signed, as `value` is sign extended.
///
/// Like the arithmetic operations, comparing different widths is a test bug: the derived
/// `Eq` already tells values of different widths apart, so an ordering across widths could
/// not agree with it.
impl Ord for Int {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.assert_same_width(*other);
        self.value.cmp(&other.value)
    }
}

impl PartialOrd for Int {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The value alone, for reports.
impl std::fmt::Display for Int {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_reduces_the_value_modulo_the_width() {
        assert_eq!(Int::new(-128, 8).value(), -128);
        assert_eq!(Int::new(-256, 8).value(), 0);
        assert_eq!(Int::new(-257, 8).value(), (-257i128) as i8 as i128);
        assert_eq!(Int::new(-14, 128).value(), -14);
        assert_eq!(Int::new(u32::MAX as i128, 128).value(), u32::MAX as i128);
    }

    #[test]
    fn test_value_range() {
        assert_eq!(Int::value_range(8), -128..=127);
        assert_eq!(Int::value_range(9), -256..=255);
    }

    #[test]
    fn bounds_at_various_widths() {
        assert_eq!(Int::min(1).value(), -1);
        assert_eq!(Int::max(1).value(), 0);
        assert_eq!(Int::min(8).value(), -128);
        assert_eq!(Int::max(8).value(), 127);
        assert_eq!(Int::min(128).value(), i128::MIN);
        assert_eq!(Int::max(128).value(), i128::MAX);
        assert_eq!(Int::max(6).bits(), 6);
    }

    /// At 8 bits the model must agree with `i8`.
    #[test]
    fn arithmetic_matches_i8_at_8_bits() {
        for a in i8::MIN..=i8::MAX {
            let ia = Int::new(a.into(), 8);
            assert_eq!(ia.wrapping_neg().value(), i128::from(a.wrapping_neg()));
            let (neg, overflowed) = ia.overflowing_neg();
            let (expected_neg, expected_overflow) = a.overflowing_neg();
            assert_eq!(neg.value(), i128::from(expected_neg), "-{a}");
            assert_eq!(overflowed, expected_overflow, "-{a}");

            for b in i8::MIN..=i8::MAX {
                let ib = Int::new(b.into(), 8);
                assert_eq!(ia.cmp(&ib), a.cmp(&b), "{a} cmp {b}");
                assert_eq!(ia == ib, a == b, "{a} == {b}");
                assert_eq!(ia < ib, a < b, "{a} < {b}");
                assert_eq!(ia <= ib, a <= b, "{a} <= {b}");
                assert_eq!(ia.wrapping_add(ib).value(), i128::from(a.wrapping_add(b)));
                let (sum, overflowed) = ia.overflowing_add(ib);
                let (expected_sum, expected_overflow) = a.overflowing_add(b);
                assert_eq!(sum.value(), i128::from(expected_sum), "{a} + {b}");
                assert_eq!(overflowed, expected_overflow, "{a} + {b}");
                assert_eq!(ia.wrapping_sub(ib).value(), i128::from(a.wrapping_sub(b)));
                let (diff, overflowed) = ia.overflowing_sub(ib);
                let (expected_diff, expected_overflow) = a.overflowing_sub(b);
                assert_eq!(diff.value(), i128::from(expected_diff), "{a} - {b}");
                assert_eq!(overflowed, expected_overflow, "{a} - {b}");
            }
        }
    }

    /// Widths without a Rust primitive wrap at their own bounds.
    #[test]
    fn arithmetic_wraps_at_odd_widths() {
        let one = Int::one(6);
        assert_eq!(Int::max(6).wrapping_add(one), Int::min(6));
        assert_eq!(Int::min(6).wrapping_sub(one), Int::max(6));
        assert_eq!(Int::min(6).overflowing_sub(one), (Int::max(6), true));
        assert_eq!(Int::new(-31, 6).overflowing_sub(one), (Int::min(6), false));
        // 128 bits: the i128 subtraction itself overflows
        assert_eq!(
            Int::min(128).overflowing_sub(Int::one(128)),
            (Int::max(128), true)
        );
        // Only the negation of the minimum overflows, it is its own opposite
        assert_eq!(Int::min(6).overflowing_neg(), (Int::min(6), true));
        assert_eq!(Int::max(6).overflowing_neg(), (Int::new(-31, 6), false));
        assert_eq!(Int::zero(6).overflowing_neg(), (Int::zero(6), false));
        assert_eq!(Int::min(128).overflowing_neg(), (Int::min(128), true));
    }

    /// Ordering is signed within a width, and comparing widths is rejected.
    #[test]
    fn ordering_at_odd_widths() {
        assert!(Int::min(6) < Int::new(-1, 6));
        assert!(Int::new(-1, 6) < Int::zero(6));
        assert!(Int::zero(6) < Int::one(6));
        assert!(Int::one(6) < Int::max(6));
        // The top bit makes the value negative, unlike `Uint`
        assert!(Int::min(6) < Int::max(6));
        assert!(Int::min(128) < Int::max(128));
        // The same bit pattern read on a wider width is a positive value
        assert!(Int::min(6).cast(7) > Int::min(7));
    }

    #[test]
    #[should_panic(expected = "mismatched widths")]
    fn ordering_on_mismatched_widths_panics() {
        let _ = Int::one(4) < Int::one(8);
    }

    #[test]
    fn scalar_ops_accept_any_scalar_width() {
        // 100 + 200 = 300 does not fit 8 bits, the result is 300 - 256
        assert_eq!(
            Int::new(100, 8).overflowing_scalar_add(Int::new(200, 16)),
            (Int::new(44, 8), true)
        );
        // -100 + 200 = 100 fits, although 200 reduced to 8 bits is -56
        assert_eq!(
            Int::new(-100, 8).overflowing_scalar_add(Int::new(200, 16)),
            (Int::new(100, 8), false)
        );
        // 100 - (-200) = 300 does not fit
        assert_eq!(
            Int::new(100, 8).overflowing_scalar_sub(Int::new(-200, 16)),
            (Int::new(44, 8), true)
        );
        // A scalar narrower than the radix is sign extended: -1i4 is -1
        assert_eq!(
            Int::new(-128, 8).overflowing_scalar_sub(Int::new(-1, 4)),
            (Int::new(-127, 8), false)
        );
    }

    #[test]
    #[should_panic(expected = "mismatched widths")]
    fn arithmetic_on_mismatched_widths_panics() {
        let _ = Int::one(4).wrapping_add(Int::one(8));
    }

    #[test]
    fn cast_truncates_and_sign_extends_when_narrowing_and_keeps_the_value_when_widening() {
        // 100 = 0b0110_0100: the low 4 bits are 4, the low 3 bits (100) read as -4
        let x = Int::new(100, 8);
        assert_eq!(x.cast(4).value(), 4);
        assert_eq!(x.cast(3).value(), -4);
        assert_eq!(x.cast(16), Int::new(100, 16));
        assert_eq!(Int::new(-100, 8).cast(16), Int::new(-100, 16));
        assert_eq!(x.cast(8), x);
    }

    /// At 8 bits the model must agree with `i8`.
    #[test]
    fn bitwise_ops_match_i8_at_8_bits() {
        for a in i8::MIN..=i8::MAX {
            let ia = Int::new(a.into(), 8);
            assert_eq!(ia.bitnot().value(), i128::from(!a));
            for b in i8::MIN..=i8::MAX {
                let ib = Int::new(b.into(), 8);
                assert_eq!(ia.bitand(ib).value(), i128::from(a & b));
                assert_eq!(ia.bitor(ib).value(), i128::from(a | b));
                assert_eq!(ia.bitxor(ib).value(), i128::from(a ^ b));
            }
        }
        // Widths without a Rust primitive keep their own width
        assert_eq!(Int::zero(6).bitnot(), Int::new(-1, 6));
        assert_eq!(Int::max(6).bitnot(), Int::min(6));
    }

    /// At 8 bits the model must agree with `i8`, for amounts past the width too.
    #[test]
    fn shifts_and_rotations_match_i8_at_8_bits() {
        for a in i8::MIN..=i8::MAX {
            let ia = Int::new(a.into(), 8);
            let sign = if a < 0 { -1 } else { 0 };
            for amount in 0..20u32 {
                let wide_amount = u128::from(amount);
                let expected_shl = a.checked_shl(amount).unwrap_or(0);
                let expected_shr = a.checked_shr(amount).unwrap_or(sign);
                assert_eq!(ia.shl(wide_amount).value(), i128::from(expected_shl));
                assert_eq!(ia.shr(wide_amount).value(), i128::from(expected_shr));
                assert_eq!(
                    ia.rotate_left(wide_amount).value(),
                    i128::from(a.rotate_left(amount))
                );
                assert_eq!(
                    ia.rotate_right(wide_amount).value(),
                    i128::from(a.rotate_right(amount))
                );
            }
        }
    }

    /// Widths without a Rust primitive, and amounts that do not fit in a u64.
    #[test]
    fn shifts_and_rotations_at_odd_widths_and_wide_amounts() {
        // -405 is 0b10_0110_1011 on 10 bits, and 2⁶⁴ ≡ 6 (mod 10)
        let x = Int::new(-405, 10);
        assert_eq!(x.rotate_left(1 << 64), Int::new(-282, 10));
        assert_eq!(x.rotate_right(1 << 64), Int::new(-327, 10));
        // Overshifts, whatever the low 64 bits are
        assert_eq!(x.shl((1 << 64) + 1), Int::zero(10));
        assert_eq!(x.shr((1 << 64) + 1), Int::new(-1, 10));
        assert_eq!(Int::max(10).shr((1 << 64) + 1), Int::zero(10));
        // 128 bits, the widest model
        assert_eq!(Int::one(128).shl(127), Int::min(128));
        assert_eq!(Int::min(128).shr(127), Int::new(-1, 128));
        assert_eq!(Int::min(128).shr(u128::MAX), Int::new(-1, 128));
        assert_eq!(Int::max(128).rotate_left(1), Int::new(-2, 128));
        assert_eq!(Int::min(128).rotate_right(u128::MAX), Int::one(128));
    }
}
