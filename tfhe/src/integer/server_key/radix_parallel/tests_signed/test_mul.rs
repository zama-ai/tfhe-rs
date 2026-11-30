use crate::integer::keycache::KEY_CACHE;
use crate::integer::server_key::radix_parallel::test_harness::{
    radix_edges_fixed_cases, radix_pair_fixed_cases, ExecuteOn, OpCost, TestBuilder, TestContext,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::FunctionExecutor;
use crate::integer::server_key::radix_parallel::tests_signed::{
    create_iterator_of_signed_random_pairs, signed_mul_under_modulus, NB_CTXT,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::{
    nb_unchecked_tests_for_params, CpuFunctionExecutor,
};
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::int::Int;
use crate::integer::{BooleanBlock, RadixClientKey, ServerKey, SignedRadixCiphertext};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use itertools::iproduct;
use std::sync::Arc;

create_parameterized_test!(integer_signed_unchecked_mul);
create_parameterized_test!(integer_signed_default_mul);
create_parameterized_test!(integer_signed_default_mul_by_boolean);
create_parameterized_test!(
    integer_signed_default_overflowing_mul {
        coverage => {
            COVERAGE_PARAM_MESSAGE_2_CARRY_2_KS_PBS,
            COVERAGE_PARAM_MULTI_BIT_MESSAGE_2_CARRY_2_GROUP_2_KS_PBS,
        },
        no_coverage => {
            // Uses comparisons internally, so no 1_1
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
            // 2M128 is too slow for 4_4, it is estimated to be 2x slower
            TEST_PARAM_MESSAGE_4_CARRY_4_KS_PBS_GAUSSIAN_2M64,
            TEST_PARAM_MULTI_BIT_GROUP_2_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M64,
            TEST_PARAM_MULTI_BIT_GROUP_2_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M64,
            TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M64,
            TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M64,
        }
    }
);

fn integer_signed_unchecked_mul<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_mul_parallelized);
    signed_unchecked_mul_test(param, executor);
}

fn integer_signed_default_mul<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::mul_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_mul_test(&ctx, executor);
}

pub(crate) fn signed_default_mul_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, SignedRadixCiphertext), SignedRadixCiphertext>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| lhs.wrapping_mul(rhs));
}

fn integer_signed_default_mul_by_boolean<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    // A boolean as a radix (first block of degree at most one, trivial zeros above) takes a
    // dedicated path, on either side of the multiplication
    let func = |sks: &ServerKey, lhs: &SignedRadixCiphertext, rhs: &BooleanBlock| {
        let rhs: SignedRadixCiphertext = rhs.clone().into_radix(lhs.blocks.len(), sks);
        (
            sks.mul_parallelized(lhs, &rhs),
            sks.mul_parallelized(&rhs, lhs),
        )
    };
    let mut executor = CpuFunctionExecutor::new(&func);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_mul_by_boolean_test(&ctx, executor);
}

pub(crate) fn signed_default_mul_by_boolean_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (SignedRadixCiphertext, BooleanBlock),
        (SignedRadixCiphertext, SignedRadixCiphertext),
    >,
{
    TestBuilder::new(ctx)
        .fixed_cases(|input_size, ctx| {
            iproduct!(
                radix_edges_fixed_cases::<Int>(input_size, ctx),
                [false, true]
            )
            .map(|((lhs,), rhs)| (lhs, rhs))
            .collect()
        })
        .execute(executor, |(lhs, rhs): (Int, bool)| {
            let product = if rhs { lhs } else { Int::zero(lhs.bits()) };
            (product, product)
        });
}

fn integer_signed_default_overflowing_mul<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::signed_overflowing_mul_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_overflowing_mul_test(&ctx, executor);
}

pub(crate) fn signed_default_overflowing_mul_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (SignedRadixCiphertext, SignedRadixCiphertext),
        (SignedRadixCiphertext, BooleanBlock),
    >,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| lhs.overflowing_mul(rhs));
}

pub(crate) fn signed_unchecked_mul_test<P, T>(param: P, mut executor: T)
where
    P: Into<TestParameters>,
    T: for<'a> FunctionExecutor<
        (&'a SignedRadixCiphertext, &'a SignedRadixCiphertext),
        SignedRadixCiphertext,
    >,
{
    let param = param.into();
    let nb_unchecked_tests = nb_unchecked_tests_for_params(param);
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let cks = RadixClientKey::from((cks, NB_CTXT));
    let sks = Arc::new(sks);

    let mut rng = rand::thread_rng();

    let modulus = (cks.parameters().message_modulus().0.pow(NB_CTXT as u32) / 2) as i64;

    executor.setup(&cks, sks);

    for (clear_0, clear_1) in
        create_iterator_of_signed_random_pairs(&mut rng, modulus, nb_unchecked_tests)
    {
        let ctxt_0 = cks.encrypt_signed(clear_0);
        let ctxt_1 = cks.encrypt_signed(clear_1);

        let ct_res = executor.execute((&ctxt_0, &ctxt_1));
        let dec_res: i64 = cks.decrypt_signed(&ct_res);
        let clear_res = signed_mul_under_modulus(clear_0, clear_1, modulus);
        assert_eq!(clear_res, dec_res);
    }
}
