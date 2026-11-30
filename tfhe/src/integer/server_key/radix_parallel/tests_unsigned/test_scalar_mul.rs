use crate::integer::server_key::radix_parallel::test_harness::{
    default_scalar_fixed_cases, ExecuteOn, OpCost, TestBuilder, TestContext, TestScalar,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::{
    default_scalar_mul_u128_fix_non_reg_test, unchecked_scalar_mul_corner_cases_test,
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

create_parameterized_test!(integer_unchecked_scalar_mul_corner_cases);
create_parameterized_test!(
    integer_default_scalar_mul_u128_fix_non_reg_test {
        coverage => {
            COVERAGE_PARAM_MESSAGE_2_CARRY_2_KS_PBS,
        },
        no_coverage => {
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        }
    }
);
create_parameterized_test!(integer_default_scalar_mul);
create_parameterized_test!(integer_default_scalar_mul_narrow_u8);
create_parameterized_test!(integer_default_scalar_mul_narrow_i8);

fn integer_unchecked_scalar_mul_corner_cases<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::scalar_mul_parallelized);
    unchecked_scalar_mul_corner_cases_test(param, executor);
}

fn integer_default_scalar_mul_u128_fix_non_reg_test<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::scalar_mul_parallelized);
    default_scalar_mul_u128_fix_non_reg_test(param, executor);
}

fn integer_default_scalar_mul<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_mul_parallelized::<RadixCiphertext, u64>);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_mul_test(&ctx, executor);
}

pub(crate) fn default_scalar_mul_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u64), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<u64>)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u64>)| {
            // The scalar bits past the radix width do not change the result
            lhs.wrapping_mul(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_mul_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_mul_parallelized::<RadixCiphertext, u8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_mul_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see [`narrow_scalar_cases`].
pub(crate) fn narrow_scalar_scalar_mul_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, u8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_mul_test already draws random inputs, this test only
        // adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_scalar_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<u8>)| {
            lhs.wrapping_mul(rhs.cast(lhs.bits()))
        });
}

fn integer_default_scalar_mul_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::scalar_mul_parallelized::<RadixCiphertext, i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_signed_scalar_scalar_mul_test(&ctx, executor);
}

/// Only the cases a signed scalar narrower than the radix adds, see
/// [`narrow_signed_scalar_on_unsigned_radix_cases`].
pub(crate) fn narrow_signed_scalar_scalar_mul_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, i8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_mul_test already draws random inputs, this test only
        // adds the edges of a signed scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(narrow_signed_scalar_on_unsigned_radix_cases)
        .execute(executor, |(lhs, rhs): (Uint, TestScalar<i8>)| {
            // The scalar's two's complement bits, sign extended to the radix width
            lhs.wrapping_mul(Uint::new(rhs.clear().value() as u128, lhs.bits()))
        });
}
