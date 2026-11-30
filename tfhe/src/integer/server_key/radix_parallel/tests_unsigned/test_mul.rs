use crate::integer::server_key::radix_parallel::test_harness::{
    radix_edges_fixed_cases, radix_pair_fixed_cases, ExecuteOn, OpCost, TestBuilder, TestContext,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::{
    unchecked_mul_corner_cases_test, unchecked_mul_test,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::CpuFunctionExecutor;
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::uint::Uint;
use crate::integer::{BooleanBlock, RadixCiphertext, ServerKey};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use itertools::iproduct;

create_parameterized_test!(integer_unchecked_mul_corner_cases);
create_parameterized_test!(integer_default_mul);
create_parameterized_test!(integer_default_mul_by_boolean);
create_parameterized_test!(integer_default_unsigned_overflowing_mul);
create_parameterized_test!(integer_unchecked_mul);

fn integer_unchecked_mul<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_mul_parallelized);
    unchecked_mul_test(param, executor);
}

fn integer_unchecked_mul_corner_cases<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_mul_parallelized);
    unchecked_mul_corner_cases_test(param, executor);
}

fn integer_default_mul<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::mul_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_mul_test(&ctx, executor);
}

pub(crate) fn default_mul_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, RadixCiphertext), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(radix_pair_fixed_cases::<Uint>)
        .execute(executor, |(lhs, rhs): (Uint, Uint)| lhs.wrapping_mul(rhs));
}

fn integer_default_mul_by_boolean<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    // A boolean as a radix (first block of degree at most one, trivial zeros above) takes a
    // dedicated path, on either side of the multiplication
    let func = |sks: &ServerKey, lhs: &RadixCiphertext, rhs: &BooleanBlock| {
        let rhs: RadixCiphertext = rhs.clone().into_radix(lhs.blocks.len(), sks);
        (
            sks.mul_parallelized(lhs, &rhs),
            sks.mul_parallelized(&rhs, lhs),
        )
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_mul_by_boolean_test(&ctx, executor);
}

pub(crate) fn default_mul_by_boolean_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, BooleanBlock), (RadixCiphertext, RadixCiphertext)>,
{
    TestBuilder::new(ctx)
        .fixed_cases(|input_size, ctx| {
            iproduct!(
                radix_edges_fixed_cases::<Uint>(input_size, ctx),
                [false, true]
            )
            .map(|((lhs,), rhs)| (lhs, rhs))
            .collect()
        })
        .execute(executor, |(lhs, rhs): (Uint, bool)| {
            let product = if rhs { lhs } else { Uint::zero(lhs.bits()) };
            (product, product)
        });
}

fn integer_default_unsigned_overflowing_mul<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::unsigned_overflowing_mul_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_overflowing_mul_test(&ctx, executor);
}

pub(crate) fn default_overflowing_mul_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, RadixCiphertext), (RadixCiphertext, BooleanBlock)>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(radix_pair_fixed_cases::<Uint>)
        .execute(executor, |(lhs, rhs): (Uint, Uint)| {
            lhs.overflowing_mul(rhs)
        });
}
