use crate::integer::server_key::radix_parallel::ilog2::{BitValue, Direction};
use crate::integer::server_key::radix_parallel::test_harness::{
    ExecuteOn, RadixInputSize, TestBuilder, TestContext,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::CpuFunctionExecutor;
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::uint::Uint;
use crate::integer::{BooleanBlock, RadixCiphertext, ServerKey};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_parameterized_test!(integer_default_trailing_zeros);
create_parameterized_test!(integer_default_trailing_ones);
create_parameterized_test!(integer_default_leading_zeros);
create_parameterized_test!(integer_default_leading_ones);
create_parameterized_test!(integer_default_ilog2);
create_parameterized_test!(integer_default_checked_ilog2);

//=============================================================================
// Clear models, shared with the signed tests
//=============================================================================

/// The low `bits` bits of `pattern`.
pub(crate) fn low_bits(pattern: u128, bits: u32) -> u128 {
    if bits >= u128::BITS {
        pattern
    } else {
        pattern & ((1 << bits) - 1)
    }
}

/// Bit patterns of `bits` bits worth testing the bit counting operations with: zero, all
/// ones, and at some positions (the first two, the middle two and the last two) a single set
/// bit, the ones up to it and the ones from it.
pub(crate) fn bit_patterns(bits: u32) -> Vec<u128> {
    let mut positions = vec![
        0,
        1,
        (bits / 2).saturating_sub(1),
        bits / 2,
        bits.saturating_sub(2),
        bits - 1,
    ];
    positions.retain(|&position| position < bits);
    let all_ones = low_bits(u128::MAX, bits);
    let mut patterns = vec![0, all_ones];
    for position in positions {
        let single_bit = 1u128 << position;
        patterns.extend([
            single_bit,
            low_bits((single_bit << 1).wrapping_sub(1), bits),
            all_ones & !(single_bit - 1),
        ]);
    }
    patterns.sort_unstable();
    patterns.dedup();
    patterns
}

/// Number of consecutive `bit_value` bits of the `bits` bit `pattern`, counted from its
/// `direction`.
pub(crate) fn count_consecutive_bits(
    pattern: u128,
    bits: u32,
    direction: Direction,
    bit_value: BitValue,
) -> u32 {
    // Counting ones is counting zeros in the complement
    let pattern = match bit_value {
        BitValue::Zero => low_bits(pattern, bits),
        BitValue::One => low_bits(!pattern, bits),
    };
    if pattern == 0 {
        return bits;
    }
    match direction {
        Direction::Trailing => pattern.trailing_zeros(),
        Direction::Leading => pattern.leading_zeros() - (u128::BITS - bits),
    }
}

/// Width of a radix of whole blocks able to hold every value up to `max_value`.
pub(crate) fn counter_width(max_value: u32, bits_per_block: u32) -> u32 {
    let bits = u32::BITS - max_value.leading_zeros();
    bits.max(1).div_ceil(bits_per_block) * bits_per_block
}

/// Width of the result of `ilog2` on a radix of `radix_bits` bits: room for `radix_bits - 1`
/// and one more bit, or a single block on a one bit radix.
pub(crate) fn ilog2_width(radix_bits: u32, bits_per_block: u32) -> u32 {
    if radix_bits == 1 {
        return bits_per_block;
    }
    let bits = (radix_bits - 1).ilog2() + 2;
    bits.div_ceil(bits_per_block) * bits_per_block
}

/// `ilog2` of the `bits` bit `pattern`: the position of its most significant set bit, the
/// sign bit included for a signed radix.
///
/// Zero has none, the result has no meaning then: it is the largest value of `width` bits,
/// except on a one bit radix where the result is always zero (the `ilog2` of 1).
pub(crate) fn ilog2_of_pattern(pattern: u128, bits: u32, width: u32) -> Uint {
    if bits == 1 {
        return Uint::zero(width);
    }
    if low_bits(pattern, bits) == 0 {
        return Uint::max(width);
    }
    let leading_zeros = count_consecutive_bits(pattern, bits, Direction::Leading, BitValue::Zero);
    Uint::new(u128::from(bits - 1 - leading_zeros), width)
}

/// Width of the result of `count_ones` / `count_zeros`: 32 bits, in whole blocks.
pub(crate) fn bit_count_width(bits_per_block: u32) -> u32 {
    u32::BITS.div_ceil(bits_per_block) * bits_per_block
}

/// Fixed cases for the bit counting operations, see [`bit_patterns`].
pub(crate) fn bit_pattern_fixed_cases(
    input_size: RadixInputSize,
    ctx: &TestContext,
) -> Vec<(Uint,)> {
    let bits = ctx.radix_bits(input_size.n_blocks);
    bit_patterns(bits)
        .into_iter()
        .map(|pattern| (Uint::new(pattern, bits),))
        .collect()
}

//=============================================================================
// Default Tests
//=============================================================================

fn integer_default_trailing_zeros<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::trailing_zeros_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_trailing_zeros_test(&ctx, executor);
}

fn integer_default_trailing_ones<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::trailing_ones_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_trailing_ones_test(&ctx, executor);
}

fn integer_default_leading_zeros<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::leading_zeros_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_leading_zeros_test(&ctx, executor);
}

fn integer_default_leading_ones<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::leading_ones_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_leading_ones_test(&ctx, executor);
}

pub(crate) fn default_count_consecutive_bits_test<E>(
    direction: Direction,
    bit_value: BitValue,
    ctx: &TestContext,
    executor: E,
) where
    E: ExecuteOn<(RadixCiphertext,), RadixCiphertext>,
{
    let bits_per_block = ctx.bits_per_block();
    TestBuilder::new(ctx)
        .fixed_cases(bit_pattern_fixed_cases)
        .execute(executor, move |(value,): (Uint,)| {
            let count = count_consecutive_bits(value.value(), value.bits(), direction, bit_value);
            Uint::new(
                u128::from(count),
                counter_width(value.bits(), bits_per_block),
            )
        });
}

pub(crate) fn default_trailing_zeros_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext,), RadixCiphertext>,
{
    default_count_consecutive_bits_test(Direction::Trailing, BitValue::Zero, ctx, executor);
}

pub(crate) fn default_trailing_ones_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext,), RadixCiphertext>,
{
    default_count_consecutive_bits_test(Direction::Trailing, BitValue::One, ctx, executor);
}

pub(crate) fn default_leading_zeros_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext,), RadixCiphertext>,
{
    default_count_consecutive_bits_test(Direction::Leading, BitValue::Zero, ctx, executor);
}

pub(crate) fn default_leading_ones_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext,), RadixCiphertext>,
{
    default_count_consecutive_bits_test(Direction::Leading, BitValue::One, ctx, executor);
}

fn integer_default_ilog2<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::ilog2_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_ilog2_test(&ctx, executor);
}

pub(crate) fn default_ilog2_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext,), RadixCiphertext>,
{
    let bits_per_block = ctx.bits_per_block();
    TestBuilder::new(ctx)
        .fixed_cases(bit_pattern_fixed_cases)
        .execute(executor, move |(value,): (Uint,)| {
            let width = ilog2_width(value.bits(), bits_per_block);
            ilog2_of_pattern(value.value(), value.bits(), width)
        });
}

fn integer_default_checked_ilog2<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_ilog2_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_checked_ilog2_test(&ctx, executor);
}

pub(crate) fn default_checked_ilog2_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext,), (RadixCiphertext, BooleanBlock)>,
{
    let bits_per_block = ctx.bits_per_block();
    TestBuilder::new(ctx)
        .fixed_cases(bit_pattern_fixed_cases)
        .execute(executor, move |(value,): (Uint,)| {
            let width = ilog2_width(value.bits(), bits_per_block);
            (
                ilog2_of_pattern(value.value(), value.bits(), width),
                value.value() != 0,
            )
        });
}
