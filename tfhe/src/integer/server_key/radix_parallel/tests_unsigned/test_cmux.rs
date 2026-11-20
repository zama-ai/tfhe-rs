use crate::integer::prelude::*;
use crate::integer::server_key::radix_parallel::test_harness::{
    condition_radix_pair_fixed_cases, condition_radix_scalar_fixed_cases,
    condition_scalar_radix_fixed_cases, scalar_if_then_else_fixed_cases, scalar_on_the_left,
    selected_scalar_cases, with_both_conditions, ExecuteOn, NumBlocks, RadixInputSize, TestBuilder,
    TestContext, TestScalar,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::{
    narrow_scalar_cases, narrow_scalar_input_sizes, CpuFunctionExecutor,
};
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::uint::Uint;
use crate::integer::{BooleanBlock, RadixCiphertext, ServerKey};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_parameterized_test!(integer_default_if_then_else);
create_parameterized_test!(integer_default_left_scalar_if_then_else);
create_parameterized_test!(integer_default_left_scalar_if_then_else_narrow_u8);
create_parameterized_test!(integer_default_right_scalar_if_then_else);
create_parameterized_test!(integer_default_right_scalar_if_then_else_narrow_u8);
create_parameterized_test!(integer_default_scalar_if_then_else);
create_parameterized_test!(integer_default_scalar_if_then_else_narrow_u8);
create_parameterized_test!(integer_default_flip);
create_parameterized_test!(integer_default_left_scalar_flip);
create_parameterized_test!(integer_default_left_scalar_flip_narrow_u8);
create_parameterized_test!(integer_default_right_scalar_flip);
create_parameterized_test!(integer_default_right_scalar_flip_narrow_u8);

fn integer_default_if_then_else<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func =
        |sks: &ServerKey, cond: &BooleanBlock, lhs: &RadixCiphertext, rhs: &RadixCiphertext| {
            sks.if_then_else_parallelized(cond, lhs, rhs)
        };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_if_then_else_test(&ctx, executor);
}

pub(crate) fn default_if_then_else_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, RadixCiphertext, RadixCiphertext), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(condition_radix_pair_fixed_cases::<Uint>)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, Uint, Uint)| {
                if cond {
                    lhs
                } else {
                    rhs
                }
            },
        );
}

fn integer_default_left_scalar_if_then_else<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: u64, rhs: &RadixCiphertext| {
        sks.if_then_else_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_left_scalar_if_then_else_test(&ctx, executor);
}

pub(crate) fn default_left_scalar_if_then_else_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, u64, RadixCiphertext), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(condition_scalar_radix_fixed_cases::<u64>)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, TestScalar<u64>, Uint)| {
                // The scalar bits past the radix width are dropped
                if cond {
                    lhs.cast(rhs.bits())
                } else {
                    rhs
                }
            },
        );
}

fn integer_default_left_scalar_if_then_else_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: u8, rhs: &RadixCiphertext| {
        sks.if_then_else_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_left_scalar_if_then_else_test(&ctx, executor);
}

/// [`narrow_scalar_cases`] under both conditions, the scalar on the left.
fn condition_narrow_scalar_radix_cases(
    input_size: RadixInputSize,
    ctx: &TestContext,
) -> Vec<(bool, TestScalar<u8>, Uint)> {
    with_both_conditions(scalar_on_the_left(narrow_scalar_cases(input_size, ctx)))
}

/// [`narrow_scalar_cases`] under both conditions.
fn condition_radix_narrow_scalar_cases(
    input_size: RadixInputSize,
    ctx: &TestContext,
) -> Vec<(bool, Uint, TestScalar<u8>)> {
    with_both_conditions(narrow_scalar_cases(input_size, ctx))
}

/// Only the cases a scalar narrower than the radix adds, see
/// [`condition_narrow_scalar_radix_cases`].
pub(crate) fn narrow_scalar_left_scalar_if_then_else_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, u8, RadixCiphertext), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_left_scalar_if_then_else_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(condition_narrow_scalar_radix_cases)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, TestScalar<u8>, Uint)| {
                if cond {
                    lhs.cast(rhs.bits())
                } else {
                    rhs
                }
            },
        );
}

fn integer_default_right_scalar_if_then_else<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: &RadixCiphertext, rhs: u64| {
        sks.if_then_else_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_right_scalar_if_then_else_test(&ctx, executor);
}

pub(crate) fn default_right_scalar_if_then_else_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, RadixCiphertext, u64), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(condition_radix_scalar_fixed_cases::<u64>)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, Uint, TestScalar<u64>)| {
                if cond {
                    lhs
                } else {
                    rhs.cast(lhs.bits())
                }
            },
        );
}

fn integer_default_right_scalar_if_then_else_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: &RadixCiphertext, rhs: u8| {
        sks.if_then_else_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_right_scalar_if_then_else_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see
/// [`condition_radix_narrow_scalar_cases`].
pub(crate) fn narrow_scalar_right_scalar_if_then_else_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, RadixCiphertext, u8), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_right_scalar_if_then_else_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(condition_radix_narrow_scalar_cases)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, Uint, TestScalar<u8>)| {
                if cond {
                    lhs
                } else {
                    rhs.cast(lhs.bits())
                }
            },
        );
}

fn integer_default_scalar_if_then_else<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: u64, rhs: u64, num_blocks: usize| {
        sks.scalar_if_then_else_parallelized(cond, lhs, rhs, num_blocks)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_if_then_else_test(&ctx, executor);
}

pub(crate) fn default_scalar_if_then_else_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, u64, u64, usize), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(scalar_if_then_else_fixed_cases::<u64>)
        .execute(
            executor,
            |(cond, lhs, rhs, num_blocks): (bool, TestScalar<u64>, TestScalar<u64>, NumBlocks)| {
                if cond {
                    lhs.cast(num_blocks.bits())
                } else {
                    rhs.cast(num_blocks.bits())
                }
            },
        );
}

fn integer_default_scalar_if_then_else_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey,
                cond: &BooleanBlock,
                lhs: u8,
                rhs: u8,
                num_blocks: usize|
     -> RadixCiphertext {
        sks.scalar_if_then_else_parallelized(cond, lhs, rhs, num_blocks)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_if_then_else_test(&ctx, executor);
}

/// Only the cases scalars narrower than the radix add: zero, one and the `u8` maximum, zero
/// extended to the radix width.
pub(crate) fn narrow_scalar_scalar_if_then_else_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, u8, u8, usize), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_scalar_if_then_else_test already draws random inputs,
        // this test only adds the edges of scalars narrower than the radix
        .fixed_cases_only()
        .fixed_cases(|input_size, ctx| {
            let scalars = [0, 1, u8::MAX]
                .map(|scalar| TestScalar::<u8>::new(Uint::new(scalar.into(), u8::BITS)));
            selected_scalar_cases(&scalars, NumBlocks::new(input_size, ctx))
        })
        .execute(
            executor,
            |(cond, lhs, rhs, num_blocks): (bool, TestScalar<u8>, TestScalar<u8>, NumBlocks)| {
                if cond {
                    lhs.cast(num_blocks.bits())
                } else {
                    rhs.cast(num_blocks.bits())
                }
            },
        );
}

fn integer_default_flip<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey,
                cond: &BooleanBlock,
                lhs: &RadixCiphertext,
                rhs: &RadixCiphertext| { sks.flip_parallelized(cond, lhs, rhs) };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_flip_test(&ctx, executor);
}

pub(crate) fn default_flip_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (BooleanBlock, RadixCiphertext, RadixCiphertext),
        (RadixCiphertext, RadixCiphertext),
    >,
{
    TestBuilder::new(ctx)
        .fixed_cases(condition_radix_pair_fixed_cases::<Uint>)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, Uint, Uint)| {
                if cond {
                    (rhs, lhs)
                } else {
                    (lhs, rhs)
                }
            },
        );
}

fn integer_default_left_scalar_flip<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: u64, rhs: &RadixCiphertext| {
        sks.flip_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_left_scalar_flip_test(&ctx, executor);
}

pub(crate) fn default_left_scalar_flip_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, u64, RadixCiphertext), (RadixCiphertext, RadixCiphertext)>,
{
    TestBuilder::new(ctx)
        .fixed_cases(condition_scalar_radix_fixed_cases::<u64>)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, TestScalar<u64>, Uint)| {
                let lhs = lhs.cast(rhs.bits());
                if cond {
                    (rhs, lhs)
                } else {
                    (lhs, rhs)
                }
            },
        );
}

fn integer_default_left_scalar_flip_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: u8, rhs: &RadixCiphertext| {
        sks.flip_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_left_scalar_flip_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see
/// [`condition_narrow_scalar_radix_cases`].
pub(crate) fn narrow_scalar_left_scalar_flip_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, u8, RadixCiphertext), (RadixCiphertext, RadixCiphertext)>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_left_scalar_flip_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(condition_narrow_scalar_radix_cases)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, TestScalar<u8>, Uint)| {
                let lhs = lhs.cast(rhs.bits());
                if cond {
                    (rhs, lhs)
                } else {
                    (lhs, rhs)
                }
            },
        );
}

fn integer_default_right_scalar_flip<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: &RadixCiphertext, rhs: u64| {
        sks.flip_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    default_right_scalar_flip_test(&ctx, executor);
}

pub(crate) fn default_right_scalar_flip_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, RadixCiphertext, u64), (RadixCiphertext, RadixCiphertext)>,
{
    TestBuilder::new(ctx)
        .fixed_cases(condition_radix_scalar_fixed_cases::<u64>)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, Uint, TestScalar<u64>)| {
                let rhs = rhs.cast(lhs.bits());
                if cond {
                    (rhs, lhs)
                } else {
                    (lhs, rhs)
                }
            },
        );
}

fn integer_default_right_scalar_flip_narrow_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let func = |sks: &ServerKey, cond: &BooleanBlock, lhs: &RadixCiphertext, rhs: u8| {
        sks.flip_parallelized(cond, lhs, rhs)
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_right_scalar_flip_test(&ctx, executor);
}

/// Only the cases a scalar narrower than the radix adds, see
/// [`condition_radix_narrow_scalar_cases`].
pub(crate) fn narrow_scalar_right_scalar_flip_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(BooleanBlock, RadixCiphertext, u8), (RadixCiphertext, RadixCiphertext)>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_scalar_input_sizes(ctx))
        // Only fixed_cases: default_right_scalar_flip_test already draws random inputs,
        // this test only adds the edges of a scalar narrower than the radix
        .fixed_cases_only()
        .fixed_cases(condition_radix_narrow_scalar_cases)
        .execute(
            executor,
            |(cond, lhs, rhs): (bool, Uint, TestScalar<u8>)| {
                let rhs = rhs.cast(lhs.bits());
                if cond {
                    (rhs, lhs)
                } else {
                    (lhs, rhs)
                }
            },
        );
}
