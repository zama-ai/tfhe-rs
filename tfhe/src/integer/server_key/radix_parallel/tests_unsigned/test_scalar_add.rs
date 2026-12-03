use crate::integer::server_key::radix_parallel::test_harness::{
    default_scalar_fixed_cases, ExecuteOn, RadixInputSize, TestBuilder, TestContext, TestScalar,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::{
    narrow_scalar_cases, CpuFunctionExecutor,
};
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::uint::Uint;
use crate::integer::{BooleanBlock, RadixCiphertext, ServerKey};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_parameterized_test!(integer_default_scalar_add);
create_parameterized_test!(integer_default_scalar_add_narrow_u8);
create_parameterized_test!(integer_default_overflowing_scalar_add);
create_parameterized_test!(integer_default_overflowing_scalar_add_narrow_u8);

fn integer_default_scalar_add<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_add_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_add_test(&ctx, executor);
}

pub(crate) fn default_scalar_add_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u64), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(default_scalar_fixed_cases::<u64>)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u64>)| {
            // The scalar is reduced to the radix width
            lhs.wrapping_add(rhs.cast(lhs.bits()))
        });
}

fn integer_default_overflowing_scalar_add<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::unsigned_overflowing_scalar_add_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_overflowing_scalar_add_test(&ctx, executor);
}

pub(crate) fn default_overflowing_scalar_add_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u64), (RadixCiphertext, BooleanBlock)>,
{
    TestBuilder::new(ctx)
        .fixed_cases(default_scalar_fixed_cases::<u64>)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u64>)| {
            // The overflow is that of the exact sum, the scalar may exceed the radix
            lhs.overflowing_scalar_add(rhs.clear())
        });
}

fn integer_default_overflowing_scalar_add_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::unsigned_overflowing_scalar_add_parallelized::<u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_overflowing_scalar_add_test(&ctx, executor);
}

/// Block counts for the tests of a scalar narrower than the radix: one block, the scalar's
/// width, one block past it and twice it.
fn narrow_scalar_input_sizes(ctx: &TestContext) -> Vec<RadixInputSize> {
    let scalar_width = u8::BITS.div_ceil(ctx.bits_per_block());
    [1, scalar_width, scalar_width + 1, 2 * scalar_width]
        .map(RadixInputSize::new)
        .to_vec()
}

/// Only the cases a scalar narrower than the radix adds, see [`narrow_scalar_cases`].
pub(crate) fn narrow_scalar_overflowing_scalar_add_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), (RadixCiphertext, BooleanBlock)>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_overflowing_scalar_add_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_scalar_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            lhs.overflowing_scalar_add(rhs.clear())
        });
}

fn integer_default_scalar_add_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_add_parallelized::<RadixCiphertext, u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_add_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see [`narrow_scalar_cases`].
pub(crate) fn narrow_scalar_scalar_add_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_add_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_scalar_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            lhs.wrapping_add(rhs.cast(lhs.bits()))
        });
}
