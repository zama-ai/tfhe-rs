//! [`Uint`]: unsigned clear integer with a *runtime* bit-width, the clear model for
//! unsigned radix ciphertexts in tests.
use rand::{Rng, RngCore};

/// Unsigned clear integer with a *runtime* bit-width, for testing widths that
/// have no Rust primitive (6, 12, 40 bits, ...). Values are always kept
/// reduced modulo `2^bits`, so arithmetic on it models the encrypted type.
///
/// Its input generator is `Uint::random(bits)`, which lets a test loop over
/// widths at runtime.
#[derive(Copy, Clone, PartialEq, Eq, Debug)]
pub(crate) struct Uint {
    value: u128,
    bits: u32,
}

impl Uint {
    pub(crate) fn bits(self) -> u32 {
        self.bits
    }

    pub(crate) fn value(self) -> u128 {
        self.value
    }

    pub(crate) fn new(value: u128, bits: u32) -> Self {
        assert!(
            (1..=128).contains(&bits),
            "Uint width must be in 1..=128, got {bits}"
        );
        Self {
            bits,
            value: value & Self::mask(bits),
        }
    }
    pub(crate) fn one(bits: u32) -> Self {
        Self::new(1, bits)
    }

    pub(crate) fn zero(bits: u32) -> Self {
        Self::new(0, bits)
    }
    /// The largest value representable on `bits` bits (`2^bits - 1`).
    pub(crate) fn max(bits: u32) -> Self {
        Self::new(Self::mask(bits), bits)
    }

    /// `2^bits - 1` as a raw integer, used to reduce a value modulo `2^bits`.
    fn mask(bits: u32) -> u128 {
        if bits >= 128 {
            u128::MAX
        } else {
            (1u128 << bits) - 1
        }
    }

    /// Input generator drawing uniformly in `0..2^bits`.
    pub(crate) fn random(bits: u32) -> impl Fn(&mut dyn RngCore) -> Self {
        move |rng| Self::new(rng.gen(), bits)
    }
    pub(crate) fn assert_same_width(self, other: Self) {
        assert_eq!(
            self.bits, other.bits,
            "Uint arithmetic on mismatched widths ({} vs {})",
            self.bits, other.bits
        );
    }
    pub(crate) fn wrapping_add(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value.wrapping_add(other.value), self.bits)
    }
    pub(crate) fn wrapping_sub(self, other: Self) -> Self {
        self.assert_same_width(other);
        Self::new(self.value.wrapping_sub(other.value), self.bits)
    }
    pub(crate) fn wrapping_neg(self) -> Self {
        Self::new(self.value.wrapping_neg(), self.bits)
    }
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
    /// Negation, which overflows for every value but zero: `-x` is representable on an
    /// unsigned width only when `x` is zero.
    pub(crate) fn overflowing_neg(self) -> (Self, bool) {
        (self.wrapping_neg(), self.value != 0)
    }
    pub(crate) fn overflowing_add(self, other: Self) -> (Self, bool) {
        self.assert_same_width(other);
        let overflowed = self
            .value
            .checked_add(other.value)
            .is_none_or(|sum| sum > Self::max(self.bits).value);
        (self.wrapping_add(other), overflowed)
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
        // A u128 overflow means the exact product fits no width the model supports
        let overflowed = self
            .value
            .checked_mul(other.value)
            .is_none_or(|product| product > Self::max(self.bits).value);
        (self.wrapping_mul(other), overflowed)
    }
    /// Quotient and remainder, with the FHE division's result for a zero divisor: the
    /// largest value and the numerator.
    pub(crate) fn div_rem(self, other: Self) -> (Self, Self) {
        self.assert_same_width(other);
        if other.value == 0 {
            return (Self::max(self.bits), self);
        }
        (
            Self::new(self.value / other.value, self.bits),
            Self::new(self.value % other.value, self.bits),
        )
    }
    /// `self + scalar` where `scalar` may have any width: the result is on `self`'s width,
    /// the overflow is that of the exact sum, like the FHE `overflowing_scalar_add`.
    pub(crate) fn overflowing_scalar_add(self, scalar: Self) -> (Self, bool) {
        let result = self.wrapping_add(scalar.cast(self.bits));
        // A u128 overflow means the exact sum fits no width the model supports
        let overflowed = self
            .value
            .checked_add(scalar.value)
            .is_none_or(|exact| exact > Self::max(self.bits).value);
        (result, overflowed)
    }

    /// `self - scalar` where `scalar` may have any width: the result is on `self`'s width,
    /// the overflow is that of the exact difference, like the FHE `overflowing_scalar_sub`.
    pub(crate) fn overflowing_scalar_sub(self, scalar: Self) -> (Self, bool) {
        let result = self.wrapping_sub(scalar.cast(self.bits));
        (result, self.value < scalar.value)
    }

    pub(crate) fn cast(self, bits: u32) -> Self {
        Self::new(self.value, bits)
    }
    /// Left shift, an amount of at least the width shifts every bit out.
    ///
    /// Unlike Rust's `wrapping_shl`, the amount is not reduced modulo the width.
    pub(crate) fn shl(self, amount: u128) -> Self {
        if amount >= u128::from(self.bits) {
            return Self::zero(self.bits);
        }
        Self::new(self.value << amount, self.bits)
    }
    /// Logical right shift, an amount of at least the width shifts every bit out.
    ///
    /// Unlike Rust's `wrapping_shr`, the amount is not reduced modulo the width.
    pub(crate) fn shr(self, amount: u128) -> Self {
        if amount >= u128::from(self.bits) {
            return Self::zero(self.bits);
        }
        Self::new(self.value >> amount, self.bits)
    }
    /// Rotation within the width, the amount is reduced modulo the width.
    pub(crate) fn rotate_left(self, amount: u128) -> Self {
        let amount = (amount % u128::from(self.bits)) as u32;
        if amount == 0 {
            return self;
        }
        Self::new(
            (self.value << amount) | (self.value >> (self.bits - amount)),
            self.bits,
        )
    }
    /// Rotation within the width, the amount is reduced modulo the width.
    pub(crate) fn rotate_right(self, amount: u128) -> Self {
        let amount = (amount % u128::from(self.bits)) as u32;
        // Rotating right by n is rotating left by bits - n
        self.rotate_left(u128::from((self.bits - amount) % self.bits))
    }
}

/// Ordering of two values of the same width.
///
/// Like the arithmetic operations, comparing different widths is a test bug: the derived
/// `Eq` already tells values of different widths apart, so an ordering across widths could
/// not agree with it.
impl Ord for Uint {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.assert_same_width(*other);
        self.value.cmp(&other.value)
    }
}

impl PartialOrd for Uint {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// The value alone, for reports.
impl std::fmt::Display for Uint {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand::rngs::StdRng;
    use rand::SeedableRng;

    #[test]
    fn new_reduces_the_value_modulo_the_width() {
        // 19 = 16 + 3: only the low 4 bits survive
        assert_eq!(Uint::new(19, 4).value(), 3);
        assert_eq!(Uint::new(19, 4).bits(), 4);
        assert_eq!(Uint::new(3, 1).value(), 1);
        assert_eq!(Uint::new(u128::MAX, 128).value(), u128::MAX);
    }

    #[test]
    #[should_panic(expected = "Uint width must be in 1..=128")]
    fn new_rejects_a_zero_width() {
        let _ = Uint::new(0, 0);
    }

    #[test]
    #[should_panic(expected = "Uint width must be in 1..=128")]
    fn new_rejects_widths_above_128() {
        let _ = Uint::new(0, 129);
    }

    #[test]
    fn constants_at_various_widths() {
        for bits in [1, 2, 6, 8, 13, 64, 127, 128] {
            assert_eq!(Uint::zero(bits).value(), 0);
            assert_eq!(Uint::one(bits).value(), 1);
            let expected_max = if bits == 128 {
                u128::MAX
            } else {
                (1u128 << bits) - 1
            };
            assert_eq!(Uint::max(bits).value(), expected_max, "bits = {bits}");
            assert_eq!(Uint::max(bits).bits(), bits);
        }
    }

    /// At 8 bits the model must agree with `u8`.
    #[test]
    fn arithmetic_matches_u8_at_8_bits() {
        let values: [u8; 7] = [0, 1, 2, 127, 128, 254, 255];
        for &a in &values {
            let ua = Uint::new(a.into(), 8);
            assert_eq!(ua.wrapping_neg().value(), u128::from(a.wrapping_neg()));
            let (neg, overflowed) = ua.overflowing_neg();
            let (expected_neg, expected_overflow) = a.overflowing_neg();
            assert_eq!(neg.value(), u128::from(expected_neg), "-{a}");
            assert_eq!(overflowed, expected_overflow, "-{a}");

            for &b in &values {
                let ub = Uint::new(b.into(), 8);
                assert_eq!(ua.cmp(&ub), a.cmp(&b), "{a} cmp {b}");
                assert_eq!(ua == ub, a == b, "{a} == {b}");
                assert_eq!(ua < ub, a < b, "{a} < {b}");
                assert_eq!(ua <= ub, a <= b, "{a} <= {b}");
                assert_eq!(ua.wrapping_add(ub).value(), u128::from(a.wrapping_add(b)));
                assert_eq!(ua.wrapping_sub(ub).value(), u128::from(a.wrapping_sub(b)));
                let (sum, overflowed) = ua.overflowing_add(ub);
                let (expected_sum, expected_overflow) = a.overflowing_add(b);
                assert_eq!(sum.value(), u128::from(expected_sum), "{a} + {b}");
                assert_eq!(overflowed, expected_overflow, "{a} + {b}");
            }
        }
    }

    /// Widths without a Rust primitive wrap at their own modulus.
    #[test]
    fn arithmetic_wraps_at_odd_widths() {
        let max = Uint::max(6);
        let one = Uint::one(6);
        assert_eq!(max.wrapping_add(one), Uint::zero(6));
        assert_eq!(Uint::zero(6).wrapping_sub(one), max);
        assert_eq!(max.overflowing_add(one), (Uint::zero(6), true));
        assert_eq!(
            Uint::new(62, 6).overflowing_add(one),
            (Uint::new(63, 6), false)
        );
        // 128 bits: the checked addition itself overflows u128
        assert_eq!(
            Uint::max(128).overflowing_add(Uint::one(128)),
            (Uint::zero(128), true)
        );
        // Only the negation of zero does not overflow
        assert_eq!(Uint::zero(6).overflowing_neg(), (Uint::zero(6), false));
        assert_eq!(one.overflowing_neg(), (max, true));
        assert_eq!(max.overflowing_neg(), (one, true));
        assert_eq!(Uint::max(128).overflowing_neg(), (Uint::one(128), true));
    }

    /// Ordering is by value within a width, and comparing widths is rejected.
    #[test]
    fn ordering_at_odd_widths() {
        assert!(Uint::zero(6) < Uint::one(6));
        assert!(Uint::one(6) < Uint::max(6));
        assert!(Uint::max(6) > Uint::new(62, 6));
        assert_eq!(Uint::max(6), Uint::new(63, 6));
        // The top bit does not make the value negative, unlike `Int`
        assert!(Uint::new(1 << 127, 128) > Uint::max(127).cast(128));
        assert!(Uint::max(128) > Uint::zero(128));
    }

    #[test]
    #[should_panic(expected = "mismatched widths")]
    fn ordering_on_mismatched_widths_panics() {
        let _ = Uint::one(4) < Uint::one(8);
    }

    #[test]
    fn scalar_ops_accept_any_scalar_width() {
        // 250 + 10 = 260 does not fit 8 bits, the result is 260 - 256
        assert_eq!(
            Uint::new(250, 8).overflowing_scalar_add(Uint::new(10, 4)),
            (Uint::new(4, 8), true)
        );
        // 5 - 300: 300 reduced to 8 bits is 44, and the exact difference is negative
        assert_eq!(
            Uint::new(5, 8).overflowing_scalar_sub(Uint::new(300, 16)),
            (Uint::new(217, 8), true)
        );
        // 5 - 256: the scalar reduces to 0, the exact difference is still negative
        assert_eq!(
            Uint::new(5, 8).overflowing_scalar_sub(Uint::new(256, 16)),
            (Uint::new(5, 8), true)
        );
    }

    #[test]
    #[should_panic(expected = "mismatched widths")]
    fn arithmetic_on_mismatched_widths_panics() {
        let _ = Uint::one(4).wrapping_add(Uint::one(8));
    }

    #[test]
    fn cast_truncates_when_narrowing_and_zero_extends_when_widening() {
        // 171 = 10 * 16 + 11
        let x = Uint::new(171, 8);
        assert_eq!(x.cast(4), Uint::new(11, 4));
        assert_eq!(x.cast(16), Uint::new(171, 16));
        assert_eq!(x.cast(8), x);
    }

    /// At 8 bits the model must agree with `u8`.
    #[test]
    fn bitwise_ops_match_u8_at_8_bits() {
        for a in u8::MIN..=u8::MAX {
            let ua = Uint::new(a.into(), 8);
            assert_eq!(ua.bitnot().value(), u128::from(!a));
            for b in u8::MIN..=u8::MAX {
                let ub = Uint::new(b.into(), 8);
                assert_eq!(ua.bitand(ub).value(), u128::from(a & b));
                assert_eq!(ua.bitor(ub).value(), u128::from(a | b));
                assert_eq!(ua.bitxor(ub).value(), u128::from(a ^ b));
            }
        }
        // Widths without a Rust primitive keep their own width
        assert_eq!(Uint::zero(6).bitnot(), Uint::max(6));
    }

    /// At 8 bits the model must agree with `u8`, for amounts past the width too.
    #[test]
    fn shifts_and_rotations_match_u8_at_8_bits() {
        for a in u8::MIN..=u8::MAX {
            let ua = Uint::new(a.into(), 8);
            for amount in 0..20u32 {
                let wide_amount = u128::from(amount);
                let expected_shl = a.checked_shl(amount).unwrap_or(0);
                let expected_shr = a.checked_shr(amount).unwrap_or(0);
                assert_eq!(ua.shl(wide_amount).value(), u128::from(expected_shl));
                assert_eq!(ua.shr(wide_amount).value(), u128::from(expected_shr));
                assert_eq!(
                    ua.rotate_left(wide_amount).value(),
                    u128::from(a.rotate_left(amount))
                );
                assert_eq!(
                    ua.rotate_right(wide_amount).value(),
                    u128::from(a.rotate_right(amount))
                );
            }
        }
    }

    /// Widths without a Rust primitive, and amounts that do not fit in a u64.
    #[test]
    fn shifts_and_rotations_at_odd_widths_and_wide_amounts() {
        // 2⁶⁴ ≡ 6 (mod 10)
        let x = Uint::new(0b00_0000_0011, 10);
        assert_eq!(x.rotate_left(1 << 64), Uint::new(0b00_1100_0000, 10));
        assert_eq!(x.rotate_right(1 << 64), Uint::new(0b00_0011_0000, 10));
        // Overshifts, whatever the low 64 bits are
        assert_eq!(Uint::max(10).shl((1 << 64) + 1), Uint::zero(10));
        assert_eq!(Uint::max(10).shr((1 << 64) + 1), Uint::zero(10));
        // 128 bits, the widest model
        assert_eq!(Uint::max(128).shl(127), Uint::new(1 << 127, 128));
        assert_eq!(Uint::max(128).shr(127), Uint::one(128));
        assert_eq!(Uint::max(128).shl(128), Uint::zero(128));
        assert_eq!(Uint::one(128).rotate_right(1), Uint::new(1 << 127, 128));
        assert_eq!(
            Uint::one(128).rotate_left(u128::MAX),
            Uint::new(1 << 127, 128)
        );
    }

    #[test]
    fn random_draws_fit_the_width() {
        let mut rng = StdRng::seed_from_u64(42);
        let draw = Uint::random(5);
        for _ in 0..1000 {
            let x = draw(&mut rng);
            assert_eq!(x.bits(), 5);
            assert!(x.value() <= Uint::max(5).value());
        }
        // and are not stuck on a single value
        let distinct: std::collections::HashSet<u128> =
            (0..1000).map(|_| draw(&mut rng).value()).collect();
        assert!(distinct.len() > 1);
    }
}
