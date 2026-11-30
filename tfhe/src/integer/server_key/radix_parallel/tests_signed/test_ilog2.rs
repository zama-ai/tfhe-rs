use crate::integer::server_key::radix_parallel::ilog2::{BitValue, Direction};
use crate::integer::server_key::radix_parallel::test_harness::{
    ExecuteOn, RadixInputSize, TestBuilder, TestContext,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::test_ilog2::{
    bit_patterns, count_consecutive_bits, counter_width, ilog2_of_pattern, ilog2_width, low_bits,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::CpuFunctionExecutor;
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::int::Int;
use crate::integer::tests::uint::Uint;
use crate::integer::{BooleanBlock, RadixCiphertext, ServerKey, SignedRadixCiphertext};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_parameterized_test!(integer_signed_default_trailing_zeros);
create_parameterized_test!(integer_signed_default_trailing_ones);
create_parameterized_test!(integer_signed_default_leading_zeros);
create_parameterized_test!(integer_signed_default_leading_ones);
create_parameterized_test!(integer_signed_default_ilog2);
create_parameterized_test!(integer_signed_default_checked_ilog2);

/// The two's complement bits of `value`, on its width.
pub(crate) fn bit_pattern(value: Int) -> u128 {
    low_bits(value.value() as u128, value.bits())
}

/// Fixed cases for the bit counting operations, see [`bit_patterns`]: on a signed radix the
/// patterns with the top bit set are the negative values.
pub(crate) fn bit_pattern_fixed_cases(
    input_size: RadixInputSize,
    ctx: &TestContext,
) -> Vec<(Int,)> {
    let bits = ctx.radix_bits(input_size.n_blocks);
    bit_patterns(bits)
        .into_iter()
        .map(|pattern| (Int::new(pattern as i128, bits),))
        .collect()
}

fn integer_signed_default_trailing_zeros<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::trailing_zeros_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_trailing_zeros_test(&ctx, executor);
}

fn integer_signed_default_trailing_ones<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::trailing_ones_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_trailing_ones_test(&ctx, executor);
}

fn integer_signed_default_leading_zeros<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::leading_zeros_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_leading_zeros_test(&ctx, executor);
}

fn integer_signed_default_leading_ones<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::leading_ones_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_leading_ones_test(&ctx, executor);
}

/// The counts are on the two's complement bits of the value.
pub(crate) fn signed_default_count_consecutive_bits_test<E>(
    direction: Direction,
    bit_value: BitValue,
    ctx: &TestContext,
    executor: E,
) where
    E: ExecuteOn<(SignedRadixCiphertext,), RadixCiphertext>,
{
    let bits_per_block = ctx.bits_per_block();
    TestBuilder::new(ctx)
        .fixed_cases(bit_pattern_fixed_cases)
        .execute(executor, move |(value,): (Int,)| {
            let count =
                count_consecutive_bits(bit_pattern(value), value.bits(), direction, bit_value);
            Uint::new(
                u128::from(count),
                counter_width(value.bits(), bits_per_block),
            )
        });
}

pub(crate) fn default_trailing_zeros_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext,), RadixCiphertext>,
{
    signed_default_count_consecutive_bits_test(Direction::Trailing, BitValue::Zero, ctx, executor);
}

pub(crate) fn default_trailing_ones_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext,), RadixCiphertext>,
{
    signed_default_count_consecutive_bits_test(Direction::Trailing, BitValue::One, ctx, executor);
}

pub(crate) fn default_leading_zeros_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext,), RadixCiphertext>,
{
    signed_default_count_consecutive_bits_test(Direction::Leading, BitValue::Zero, ctx, executor);
}

pub(crate) fn default_leading_ones_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext,), RadixCiphertext>,
{
    signed_default_count_consecutive_bits_test(Direction::Leading, BitValue::One, ctx, executor);
}

fn integer_signed_default_ilog2<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::ilog2_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_ilog2_test(&ctx, executor);
}

/// A negative value has its sign bit set, which counts as the most significant set bit, so
/// its `ilog2` is the width minus one.
pub(crate) fn default_ilog2_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext,), RadixCiphertext>,
{
    let bits_per_block = ctx.bits_per_block();
    TestBuilder::new(ctx)
        .fixed_cases(bit_pattern_fixed_cases)
        .execute(executor, move |(value,): (Int,)| {
            let width = ilog2_width(value.bits(), bits_per_block);
            ilog2_of_pattern(bit_pattern(value), value.bits(), width)
        });
}

fn integer_signed_default_checked_ilog2<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_ilog2_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_checked_ilog2_test(&ctx, executor);
}

/// The result is only valid for positive values, see [`default_ilog2_test`] for the others.
pub(crate) fn default_checked_ilog2_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext,), (RadixCiphertext, BooleanBlock)>,
{
    let bits_per_block = ctx.bits_per_block();
    TestBuilder::new(ctx)
        .fixed_cases(bit_pattern_fixed_cases)
        .execute(executor, move |(value,): (Int,)| {
            let width = ilog2_width(value.bits(), bits_per_block);
            (
                ilog2_of_pattern(bit_pattern(value), value.bits(), width),
                value.value() > 0,
            )
        });
}
