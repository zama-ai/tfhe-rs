use crate::integer::server_key::radix_parallel::test_harness::{
    default_scalar_fixed_cases, ExecuteOn, TestBuilder, TestContext, TestScalar,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::{
    narrow_scalar_cases, narrow_scalar_input_sizes, narrow_signed_scalar_on_unsigned_radix_cases,
    CpuFunctionExecutor,
};
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::uint::Uint;
use crate::integer::{RadixCiphertext, ServerKey};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_parameterized_test!(integer_default_scalar_bitand);
create_parameterized_test!(integer_default_scalar_bitand_narrow_u8);
create_parameterized_test!(integer_default_scalar_bitand_narrow_i8);
create_parameterized_test!(integer_default_scalar_bitor);
create_parameterized_test!(integer_default_scalar_bitor_narrow_u8);
create_parameterized_test!(integer_default_scalar_bitor_narrow_i8);
create_parameterized_test!(integer_default_scalar_bitxor);
create_parameterized_test!(integer_default_scalar_bitxor_narrow_u8);
create_parameterized_test!(integer_default_scalar_bitxor_narrow_i8);

fn integer_default_scalar_bitand<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_bitand_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_bitand_test(&ctx, executor);
}

pub(crate) fn default_scalar_bitand_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u64), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(default_scalar_fixed_cases::<u64>)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u64>)| {
            // The scalar bits past the radix width have nothing to apply to
            lhs.bitand(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_bitand_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_bitand_parallelized::<RadixCiphertext, u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_bitand_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see [`narrow_scalar_cases`].
pub(crate) fn narrow_scalar_bitand_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_bitand_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_scalar_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            lhs.bitand(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_bitand_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_bitand_parallelized::<RadixCiphertext, i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_signed_scalar_bitand_test(&ctx, executor);
}

/// Only the cases a signed scalar narrower than the radix adds, see
/// [`narrow_signed_scalar_on_unsigned_radix_cases`].
pub(crate) fn narrow_signed_scalar_bitand_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, i8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_bitand_test already draws random inputs,
        // this test only adds the edges of a signed scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_signed_scalar_on_unsigned_radix_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<i8>)| {
            // The scalar's two's complement bits, sign extended to the radix width
            lhs.bitand(Uint::new(rhs.clear().value() as u128, lhs.bits()))
        });
}

fn integer_default_scalar_bitor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_bitor_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_bitor_test(&ctx, executor);
}

pub(crate) fn default_scalar_bitor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u64), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(default_scalar_fixed_cases::<u64>)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u64>)| {
            lhs.bitor(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_bitor_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_bitor_parallelized::<RadixCiphertext, u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_bitor_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see [`narrow_scalar_cases`].
pub(crate) fn narrow_scalar_bitor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_bitor_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_scalar_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            lhs.bitor(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_bitor_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_bitor_parallelized::<RadixCiphertext, i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_signed_scalar_bitor_test(&ctx, executor);
}

/// Only the cases a signed scalar narrower than the radix adds, see
/// [`narrow_signed_scalar_on_unsigned_radix_cases`].
pub(crate) fn narrow_signed_scalar_bitor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, i8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_bitor_test already draws random inputs,
        // this test only adds the edges of a signed scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_signed_scalar_on_unsigned_radix_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<i8>)| {
            // The scalar's two's complement bits, sign extended to the radix width
            lhs.bitor(Uint::new(rhs.clear().value() as u128, lhs.bits()))
        });
}

fn integer_default_scalar_bitxor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_bitxor_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_bitxor_test(&ctx, executor);
}

pub(crate) fn default_scalar_bitxor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u64), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(default_scalar_fixed_cases::<u64>)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u64>)| {
            lhs.bitxor(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_bitxor_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_bitxor_parallelized::<RadixCiphertext, u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_bitxor_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see [`narrow_scalar_cases`].
pub(crate) fn narrow_scalar_bitxor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_bitxor_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_scalar_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            lhs.bitxor(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_bitxor_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_bitxor_parallelized::<RadixCiphertext, i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_signed_scalar_bitxor_test(&ctx, executor);
}

/// Only the cases a signed scalar narrower than the radix adds, see
/// [`narrow_signed_scalar_on_unsigned_radix_cases`].
pub(crate) fn narrow_signed_scalar_bitxor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, i8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_bitxor_test already draws random inputs,
        // this test only adds the edges of a signed scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_signed_scalar_on_unsigned_radix_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<i8>)| {
            // The scalar's two's complement bits, sign extended to the radix width
            lhs.bitxor(Uint::new(rhs.clear().value() as u128, lhs.bits()))
        });
}
