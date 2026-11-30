use crate::integer::keycache::KEY_CACHE;
use crate::integer::server_key::radix_parallel::test_harness::{
    radix_pair_fixed_cases, ExecuteOn, OpCost, TestBuilder, TestContext,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::FunctionExecutor;
use crate::integer::server_key::radix_parallel::tests_signed::{
    signed_div_rem_floor_under_modulus, signed_div_under_modulus, signed_rem_under_modulus, NB_CTXT,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::{
    nb_tests_smaller_for_params, CpuFunctionExecutor,
};
use crate::integer::tests::create_parameterized_test_without_1_1;
use crate::integer::tests::int::Int;
use crate::integer::{BooleanBlock, RadixClientKey, ServerKey, SignedRadixCiphertext};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use rand::Rng;
use std::sync::Arc;

create_parameterized_test_without_1_1!(integer_signed_unchecked_div_rem);
create_parameterized_test_without_1_1!(integer_signed_unchecked_div_rem_floor);
create_parameterized_test_without_1_1!(integer_signed_default_div_rem);
create_parameterized_test_without_1_1!(integer_signed_default_div);
create_parameterized_test_without_1_1!(integer_signed_default_rem);
create_parameterized_test_without_1_1!(integer_signed_default_checked_div_rem);
create_parameterized_test_without_1_1!(integer_signed_default_checked_div);
create_parameterized_test_without_1_1!(integer_signed_default_checked_rem);
create_parameterized_test_without_1_1!(integer_signed_default_div_rem_floor);

fn integer_signed_unchecked_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_div_rem_parallelized);
    signed_unchecked_div_rem_test(param, executor);
}

fn integer_signed_unchecked_div_rem_floor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_div_rem_floor_parallelized);
    signed_unchecked_div_rem_floor_test(param, executor);
}

fn integer_signed_default_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::div_rem_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_div_rem_test(&ctx, executor);
}

/// The zero divisor edge covers the division by zero, see [`Int::div_rem`].
pub(crate) fn signed_default_div_rem_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (SignedRadixCiphertext, SignedRadixCiphertext),
        (SignedRadixCiphertext, SignedRadixCiphertext),
    >,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| lhs.div_rem(rhs));
}

fn integer_signed_default_div<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::div_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_div_test(&ctx, executor);
}

pub(crate) fn signed_default_div_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, SignedRadixCiphertext), SignedRadixCiphertext>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| lhs.div_rem(rhs).0);
}

fn integer_signed_default_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::rem_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_rem_test(&ctx, executor);
}

pub(crate) fn signed_default_rem_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, SignedRadixCiphertext), SignedRadixCiphertext>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| lhs.div_rem(rhs).1);
}

fn integer_signed_default_checked_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_div_rem_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_checked_div_rem_test(&ctx, executor);
}

/// The flag tells whether the divisor is zero.
pub(crate) fn signed_default_checked_div_rem_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (SignedRadixCiphertext, SignedRadixCiphertext),
        (SignedRadixCiphertext, SignedRadixCiphertext, BooleanBlock),
    >,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| {
            let (quotient, remainder) = lhs.div_rem(rhs);
            (quotient, remainder, rhs.value() == 0)
        });
}

fn integer_signed_default_checked_div<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_div_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_checked_div_test(&ctx, executor);
}

pub(crate) fn signed_default_checked_div_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (SignedRadixCiphertext, SignedRadixCiphertext),
        (SignedRadixCiphertext, BooleanBlock),
    >,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| {
            (lhs.div_rem(rhs).0, rhs.value() == 0)
        });
}

fn integer_signed_default_checked_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_rem_parallelized::<SignedRadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_checked_rem_test(&ctx, executor);
}

pub(crate) fn signed_default_checked_rem_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (SignedRadixCiphertext, SignedRadixCiphertext),
        (SignedRadixCiphertext, BooleanBlock),
    >,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| {
            (lhs.div_rem(rhs).1, rhs.value() == 0)
        });
}

fn integer_signed_default_div_rem_floor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::div_rem_floor_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_div_rem_floor_test(&ctx, executor);
}

/// See [`Int::div_rem_floor`], zero divisor included.
pub(crate) fn signed_default_div_rem_floor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (SignedRadixCiphertext, SignedRadixCiphertext),
        (SignedRadixCiphertext, SignedRadixCiphertext),
    >,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Int>)
        .execute(executor, |(lhs, rhs): (Int, Int)| lhs.div_rem_floor(rhs));
}

pub(crate) fn signed_unchecked_div_rem_test<P, T>(param: P, mut executor: T)
where
    P: Into<TestParameters>,
    T: for<'a> FunctionExecutor<
        (&'a SignedRadixCiphertext, &'a SignedRadixCiphertext),
        (SignedRadixCiphertext, SignedRadixCiphertext),
    >,
{
    let param = param.into();
    let nb_tests_smaller = nb_tests_smaller_for_params(param);
    let (cks, mut sks) = KEY_CACHE.get_from_params(param);
    let cks = RadixClientKey::from((cks, NB_CTXT));

    sks.set_deterministic_pbs_execution(true);
    let sks = Arc::new(sks);

    executor.setup(&cks, sks);

    let mut rng = rand::thread_rng();

    let modulus = (cks.parameters().message_modulus().0.pow(NB_CTXT as u32) / 2) as i64;

    // Test case of division by 0
    // This is mainly to show we know the behaviour of division by 0
    // using the current algorithm
    for clear_0 in [0i64, rng.gen::<i64>() % modulus] {
        let ctxt_0 = cks.encrypt_signed(clear_0);
        let ctxt_1 = cks.encrypt_signed(0);

        let (q_res, r_res) = executor.execute((&ctxt_0, &ctxt_1));
        let q: i64 = cks.decrypt_signed(&q_res);
        let r: i64 = cks.decrypt_signed(&r_res);

        assert_eq!(r, clear_0);
        assert_eq!(q, if clear_0 >= 0 { -1 } else { 1 });
    }

    // Div is the slowest operation
    for _ in 0..nb_tests_smaller {
        let clear_0 = rng.gen::<i64>() % modulus;
        let clear_1 = loop {
            let value = rng.gen::<i64>() % modulus;
            if value != 0 {
                break value;
            }
        };

        let ctxt_0 = cks.encrypt_signed(clear_0);
        let ctxt_1 = cks.encrypt_signed(clear_1);

        let (q_res, r_res) = executor.execute((&ctxt_0, &ctxt_1));
        let q: i64 = cks.decrypt_signed(&q_res);
        let r: i64 = cks.decrypt_signed(&r_res);
        let expected_q = signed_div_under_modulus(clear_0, clear_1, modulus);
        assert_eq!(
            q, expected_q,
            "Invalid division result, for {clear_0} / {clear_1} \
            expected quotient: {expected_q} got: {q}"
        );
        let expected_r = signed_rem_under_modulus(clear_0, clear_1, modulus);
        assert_eq!(
            r, expected_r,
            "Invalid remainder result, for {clear_0} % {clear_1} \
            expected quotient: {expected_r} got: {r}"
        );
    }
}

pub(crate) fn signed_unchecked_div_rem_floor_test<P, T>(param: P, mut executor: T)
where
    P: Into<TestParameters>,
    T: for<'a> FunctionExecutor<
        (&'a SignedRadixCiphertext, &'a SignedRadixCiphertext),
        (SignedRadixCiphertext, SignedRadixCiphertext),
    >,
{
    let param = param.into();
    let (cks, mut sks) = KEY_CACHE.get_from_params(param);
    let cks = RadixClientKey::from((cks, NB_CTXT));

    sks.set_deterministic_pbs_execution(true);
    let sks = Arc::new(sks);

    executor.setup(&cks, sks);

    let mut rng = rand::thread_rng();

    let modulus = (cks.parameters().message_modulus().0.pow(NB_CTXT as u32) / 2) as i64;

    if modulus > 8 {
        // Some hard coded test for flooring div
        // For example, truncating_div(-7, 3) would give q = -2 and r = -1
        // truncating div is the default in rust (and many other languages)
        // Python does use a flooring div, so you can try these values in you local
        // interpreter.
        let values = [
            (-8, 3, -3, 1),
            (8, -3, -3, -1),
            (7, 3, 2, 1),
            (-7, 3, -3, 2),
            (7, -3, -3, -2),
            (-7, -3, 2, -1),
        ];
        for (clear_0, clear_1, expected_q, expected_r) in values {
            let ctxt_0 = cks.encrypt_signed(clear_0);
            let ctxt_1 = cks.encrypt_signed(clear_1);

            let (q_res, r_res) = executor.execute((&ctxt_0, &ctxt_1));
            let q: i64 = cks.decrypt_signed(&q_res);
            let r: i64 = cks.decrypt_signed(&r_res);

            // Uses the hardcoded values to also test our clear function
            let (q2, r2) = signed_div_rem_floor_under_modulus(clear_0, clear_1, modulus);

            assert_eq!(q2, expected_q);
            assert_eq!(r2, expected_r);
            assert_eq!(q, expected_q);
            assert_eq!(r, expected_r);
        }
    }

    // A test where the division is whole, aka remainder is zero
    {
        let ctxt_0 = cks.encrypt_signed(4);
        let ctxt_1 = cks.encrypt_signed(-2);

        let (q_res, r_res) = executor.execute((&ctxt_0, &ctxt_1));
        let q: i64 = cks.decrypt_signed(&q_res);
        let r: i64 = cks.decrypt_signed(&r_res);

        // Uses the hardcoded values to also test our clear function
        let (q2, r2) = signed_div_rem_floor_under_modulus(4, -2, modulus);

        assert_eq!(q2, -2);
        assert_eq!(r2, 0);
        assert_eq!(q, -2);
        assert_eq!(r, 0);
    }

    // Div is the slowest operation
    for _ in 0..5 {
        let clear_0 = rng.gen::<i64>() % modulus;
        let clear_1 = loop {
            let value = rng.gen::<i64>() % modulus;
            if value != 0 {
                break value;
            }
        };

        let ctxt_0 = cks.encrypt_signed(clear_0);
        let ctxt_1 = cks.encrypt_signed(clear_1);

        let (q_res, r_res) = executor.execute((&ctxt_0, &ctxt_1));
        let q: i64 = cks.decrypt_signed(&q_res);
        let r: i64 = cks.decrypt_signed(&r_res);
        let (expected_q, expected_r) =
            signed_div_rem_floor_under_modulus(clear_0, clear_1, modulus);

        println!("{clear_0} / {clear_1} -> ({q}, {r})");
        assert_eq!(q, expected_q);
        assert_eq!(r, expected_r);
    }
}
