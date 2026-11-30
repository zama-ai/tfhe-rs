use crate::integer::keycache::KEY_CACHE;
use crate::integer::server_key::radix_parallel::test_harness::{
    radix_pair_fixed_cases, ExecuteOn, OpCost, TestBuilder, TestContext,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::FunctionExecutor;
use crate::integer::server_key::radix_parallel::tests_unsigned::{CpuFunctionExecutor, NB_CTXT};
use crate::integer::tests::uint::Uint;
use crate::integer::tests::{create_parameterized_test, create_parameterized_test_without_1_1};
use crate::integer::{BooleanBlock, RadixCiphertext, RadixClientKey, ServerKey};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use rand::Rng;
use std::sync::Arc;

create_parameterized_test_without_1_1!(integer_default_div_rem);
create_parameterized_test_without_1_1!(integer_default_checked_div_rem);
create_parameterized_test_without_1_1!(integer_default_checked_div);
create_parameterized_test_without_1_1!(integer_default_checked_rem);

create_parameterized_test!(
    integer_extensive_trivial_div_rem {
        coverage => {
            COVERAGE_PARAM_MESSAGE_2_CARRY_2_KS_PBS,
        },
        no_coverage => {
            // Due to the use of comparison,
            // this algorithm requires 3 bits
            // The algorithm is agnostic to multibit so we don't test those params
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
            TEST_PARAM_MESSAGE_4_CARRY_4_KS_PBS_GAUSSIAN_2M64,
        }
    }
);

#[test]
fn integer_div_rem_panics_on_unsupported_params() {
    // 1_1 has neither the carry space nor the noise headroom the long division needs
    let (_, sks) = KEY_CACHE.get_from_params(TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128);
    let ct: RadixCiphertext = sks.create_trivial_radix(1u64, 2);
    let result = std::panic::catch_unwind(|| sks.unchecked_div_rem_parallelized(&ct, &ct));
    assert!(result.is_err(), "division should reject 1_1 parameters");
}

//=============================================================================
// Default Tests
//=============================================================================
//
// The zero divisor edge covers the division by zero, see [`Uint::div_rem`].

fn integer_default_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::div_rem_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_div_rem_test(&ctx, executor);
}

pub(crate) fn default_div_rem_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, RadixCiphertext), (RadixCiphertext, RadixCiphertext)>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Uint>)
        .execute(executor, |(lhs, rhs): (Uint, Uint)| lhs.div_rem(rhs));
}

fn integer_default_checked_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_div_rem_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_checked_div_rem_test(&ctx, executor);
}

/// The flag tells whether the divisor is zero.
pub(crate) fn default_checked_div_rem_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<
        (RadixCiphertext, RadixCiphertext),
        (RadixCiphertext, RadixCiphertext, BooleanBlock),
    >,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Uint>)
        .execute(executor, |(lhs, rhs): (Uint, Uint)| {
            let (quotient, remainder) = lhs.div_rem(rhs);
            (quotient, remainder, rhs.value() == 0)
        });
}

fn integer_default_checked_div<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_div_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_checked_div_test(&ctx, executor);
}

pub(crate) fn default_checked_div_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, RadixCiphertext), (RadixCiphertext, BooleanBlock)>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Uint>)
        .execute(executor, |(lhs, rhs): (Uint, Uint)| {
            (lhs.div_rem(rhs).0, rhs.value() == 0)
        });
}

fn integer_default_checked_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::checked_rem_parallelized::<RadixCiphertext>);
    executor.setup_with_server_key(ctx.server_key());
    default_checked_rem_test(&ctx, executor);
}

pub(crate) fn default_checked_rem_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, RadixCiphertext), (RadixCiphertext, BooleanBlock)>,
{
    TestBuilder::new(ctx)
        .cost(OpCost::Division)
        .fixed_cases(radix_pair_fixed_cases::<Uint>)
        .execute(executor, |(lhs, rhs): (Uint, Uint)| {
            (lhs.div_rem(rhs).1, rhs.value() == 0)
        });
}

//=============================================================================
// Extensive Trivial Tests
//=============================================================================

fn integer_extensive_trivial_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::div_rem_parallelized);
    extensive_trivial_div_rem_tests(param, executor);
}

pub(crate) fn extensive_trivial_div_rem_tests<P, T>(param: P, mut executor: T)
where
    P: Into<TestParameters>,
    T: for<'a> FunctionExecutor<
        (&'a RadixCiphertext, &'a RadixCiphertext),
        (RadixCiphertext, RadixCiphertext),
    >,
{
    let param = param.into();
    let (cks, mut sks) = KEY_CACHE.get_from_params(param);
    let cks = RadixClientKey::from((cks, NB_CTXT));

    sks.set_deterministic_pbs_execution(true);
    let sks = Arc::new(sks);

    executor.setup(&cks, sks.clone());

    let cks: crate::integer::ClientKey = cks.into();

    let bits_in_blocks = param.message_modulus().0.ilog2() as usize;
    // 2_2 uses a faster algorithm
    let num_test_per_block_size: usize = if bits_in_blocks == 2 { 25 } else { 5 };

    let mut rng = rand::thread_rng();

    for num_blocks in 1usize..=(128 / bits_in_blocks) {
        let max = u128::MAX >> (128 - (num_blocks * bits_in_blocks));

        for _ in 0..num_test_per_block_size {
            let clear_0 = rng.gen_range(0..=max);
            let clear_1 = rng.gen_range(1..=max);

            let ctxt_0 = sks.create_trivial_radix(clear_0, num_blocks);
            let ctxt_1 = sks.create_trivial_radix(clear_1, num_blocks);

            let (q, r) = sks.div_rem_parallelized(&ctxt_0, &ctxt_1);

            let decrypted_result: u128 = cks.decrypt_radix(&q);
            let expected_result = clear_0 / clear_1;
            assert_eq!(
                decrypted_result, expected_result,
                "Invalid result for ({clear_0} / {clear_1}) ({num_blocks} blocks) \
                     expected {expected_result}, got {decrypted_result}"
            );

            let decrypted_result: u128 = cks.decrypt_radix(&r);
            let expected_result = clear_0 % clear_1;
            assert_eq!(
                decrypted_result, expected_result,
                "Invalid result for ({clear_0} % {clear_1}) ({num_blocks} blocks) \
                     expected {expected_result}, got {decrypted_result}"
            );
        }
    }
}
