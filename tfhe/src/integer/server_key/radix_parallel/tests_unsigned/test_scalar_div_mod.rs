use crate::integer::ciphertext::RadixCiphertext;
use crate::integer::server_key::radix_parallel::test_harness::{
    default_scalar_fixed_cases, ExecuteOn, OpCost, RadixInputSize, ScalarType, TestBuilder,
    TestContext, TestScalar,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::CpuFunctionExecutor;
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::uint::Uint;
use crate::integer::ServerKey;
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use itertools::iproduct;

create_parameterized_test!(integer_default_scalar_div_rem);
create_parameterized_test!(integer_default_scalar_div_rem_narrow_u8);
create_parameterized_test!(integer_default_scalar_div);
create_parameterized_test!(integer_default_scalar_div_narrow_u8);
create_parameterized_test!(integer_default_scalar_rem);
create_parameterized_test!(integer_default_scalar_rem_narrow_u8);

/// Quotient and remainder of `numerator` by the whole `divisor`, which may exceed the radix.
fn scalar_div_rem(numerator: Uint, divisor: Uint) -> (Uint, Uint) {
    let divisor = divisor.value();
    (
        Uint::new(numerator.value() / divisor, numerator.bits()),
        Uint::new(numerator.value() % divisor, numerator.bits()),
    )
}

/// A scalar division by zero panics, like Rust's, see [`assert_panics_on_zero_divisor`].
fn non_zero_divisor<T: ScalarType<Clear = Uint>>((_, divisor): &(Uint, TestScalar<T>)) -> bool {
    divisor.clear().value() != 0
}

/// Cases for a `u8` divisor: zero, one and the radix maximum divided by one, a
/// power of two and two others, the `u8` maximum included.
fn narrow_divisor_cases(
    input_size: RadixInputSize,
    ctx: &TestContext,
) -> Vec<(Uint, TestScalar<u8>)> {
    let radix_bits = ctx.radix_bits(input_size.n_blocks);
    let numerators = [
        Uint::zero(radix_bits),
        Uint::one(radix_bits),
        Uint::max(radix_bits),
    ];
    let divisors = [1, 3, 128, u8::MAX]
        .map(|divisor| TestScalar::<u8>::new(Uint::new(divisor.into(), u8::BITS)));
    iproduct!(numerators, divisors).collect()
}

/// Block counts for a `u8` divisor: one block and the divisor's width. The divisor type must
/// be at least as wide as the radix, see [`assert_panics_on_too_narrow_divisor`].
fn narrow_divisor_input_sizes(ctx: &TestContext) -> Vec<RadixInputSize> {
    [1, u8::BITS / ctx.bits_per_block()]
        .map(RadixInputSize::new)
        .to_vec()
}

/// A divisor type narrower than the radix is rejected.
fn assert_panics_on_too_narrow_divisor<E, O>(ctx: &TestContext, executor: &mut E)
where
    E: ExecuteOn<(RadixCiphertext, u8), O>,
{
    let n_blocks = (u8::BITS / ctx.bits_per_block() + 1) as usize;
    let numerator: RadixCiphertext = ctx.server_key().create_trivial_radix(1u64, n_blocks);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.execute_on(&(numerator, 3u8));
    }));
    assert!(
        result.is_err(),
        "a u8 divisor on a {n_blocks} blocks radix should panic"
    );
}

fn assert_panics_on_zero_divisor<E, O>(ctx: &TestContext, executor: &mut E)
where
    E: ExecuteOn<(RadixCiphertext, u128), O>,
{
    let numerator: RadixCiphertext = ctx.server_key().create_trivial_radix(1u64, 1);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.execute_on(&(numerator, 0u128));
    }));
    assert!(result.is_err(), "division by zero should panic");
}

fn integer_default_scalar_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_div_rem_parallelized::<u128>);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_div_rem_test(&ctx, executor);
}

pub(crate) fn default_scalar_div_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u128), (RadixCiphertext, RadixCiphertext)>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<u128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u128>)| {
            scalar_div_rem(lhs, rhs.clear())
        });
}

fn integer_default_scalar_div_rem_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_div_rem_parallelized::<u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_div_rem_test(&ctx, executor);
}

/// Only the cases a `u8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type: wider ones are rejected.
pub(crate) fn narrow_scalar_scalar_div_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), (RadixCiphertext, RadixCiphertext)>,
{
    assert_panics_on_too_narrow_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: default_scalar_div_rem_test already draws random inputs, this test only
        // adds the edges of a u8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            scalar_div_rem(lhs, rhs.clear())
        });
}

fn integer_default_scalar_div<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_div_parallelized::<u128>);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_div_test(&ctx, executor);
}

pub(crate) fn default_scalar_div_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u128), RadixCiphertext>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<u128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u128>)| {
            scalar_div_rem(lhs, rhs.clear()).0
        });
}

fn integer_default_scalar_div_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_div_parallelized::<u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_div_test(&ctx, executor);
}

/// Only the cases a `u8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type: wider ones are rejected.
pub(crate) fn narrow_scalar_scalar_div_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), RadixCiphertext>,
{
    assert_panics_on_too_narrow_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: default_scalar_div_test already draws random inputs, this test only
        // adds the edges of a u8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            scalar_div_rem(lhs, rhs.clear()).0
        });
}

fn integer_default_scalar_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_rem_parallelized::<u128>);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_rem_test(&ctx, executor);
}

pub(crate) fn default_scalar_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u128), RadixCiphertext>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<u128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u128>)| {
            scalar_div_rem(lhs, rhs.clear()).1
        });
}

fn integer_default_scalar_rem_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_rem_parallelized::<u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_rem_test(&ctx, executor);
}

/// Only the cases a `u8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type: wider ones are rejected.
pub(crate) fn narrow_scalar_scalar_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), RadixCiphertext>,
{
    assert_panics_on_too_narrow_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: default_scalar_rem_test already draws random inputs, this test only
        // adds the edges of a u8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            scalar_div_rem(lhs, rhs.clear()).1
        });
}
