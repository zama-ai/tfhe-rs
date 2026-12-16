use crate::integer::keycache::KEY_CACHE;
use crate::integer::server_key::radix_parallel::test_harness::{
    scalar_shift_amount_fixed_cases, ExecuteOn, ShiftAmount, ShiftAmountOperand, TestBuilder,
    TestContext,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::{
    unchecked_scalar_left_shift_test, unchecked_scalar_right_shift_test, FunctionExecutor, NB_CTXT,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::CpuFunctionExecutor;
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::uint::Uint;
use crate::integer::{RadixCiphertext, RadixClientKey, ServerKey};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use rand::Rng;
use std::sync::Arc;

create_parameterized_test!(integer_unchecked_scalar_left_shift);
create_parameterized_test!(integer_default_scalar_left_shift);
create_parameterized_test!(integer_unchecked_scalar_right_shift);
create_parameterized_test!(integer_default_scalar_right_shift);
// Legacy shift requires 2 message bits and 2 carry bits
create_parameterized_test!(integer_legacy_scalar_overshift_amount_reduction {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});

fn integer_default_scalar_left_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_left_shift_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_left_shift_test(&ctx, executor);
}

pub(crate) fn default_scalar_left_shift_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, ShiftAmountOperand<u128>), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(scalar_shift_amount_fixed_cases::<Uint, u128>)
        .execute(executor, |(lhs, amount): (Uint, ShiftAmount<u128>)| {
            lhs.shl(amount.value())
        });
}

fn integer_unchecked_scalar_left_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_left_shift_parallelized);
    unchecked_scalar_left_shift_test(param, executor);
}

fn integer_default_scalar_right_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::scalar_right_shift_parallelized);
    executor.setup_with_server_key(ctx.server_key());
    default_scalar_right_shift_test(&ctx, executor);
}

pub(crate) fn default_scalar_right_shift_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(RadixCiphertext, ShiftAmountOperand<u128>), RadixCiphertext>,
{
    TestBuilder::new(ctx)
        .fixed_cases(scalar_shift_amount_fixed_cases::<Uint, u128>)
        .execute(executor, |(lhs, amount): (Uint, ShiftAmount<u128>)| {
            lhs.shr(amount.value())
        });
}

fn integer_unchecked_scalar_right_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_right_shift_parallelized);
    unchecked_scalar_right_shift_test(param, executor);
}

fn integer_legacy_scalar_overshift_amount_reduction<P>(param: P)
where
    P: Into<TestParameters>,
{
    let left_shift =
        CpuFunctionExecutor::new(&|sks: &ServerKey, ct: &RadixCiphertext, amount: u128| {
            sks.legacy_shift()
                .scalar_left_shift_parallelized(ct, amount)
        });
    let right_shift =
        CpuFunctionExecutor::new(&|sks: &ServerKey, ct: &RadixCiphertext, amount: u128| {
            sks.legacy_shift()
                .scalar_right_shift_parallelized(ct, amount)
        });
    legacy_scalar_overshift_amount_reduction_test(param, left_shift, right_shift);
}

/// Scalar amounts for a six-bit ciphertext (three blocks): the legacy shift
/// reduces them modulo six, the width. Amounts at or above 2^64 check that the
/// reduction uses all the bits of the amount. Random amounts are appended to
/// the fixed ones.
pub(crate) fn legacy_scalar_overshift_amounts(rng: &mut impl Rng) -> Vec<u128> {
    let mut amounts = vec![
        1u128,
        5,
        6,
        7,
        12,
        13,
        65,
        u128::from(u64::MAX),
        1 << 64,
        (1 << 64) + 1,
        u128::MAX,
    ];
    amounts.push(rng.gen_range(0..64));
    amounts.push(rng.gen());
    amounts
}

pub(crate) fn legacy_scalar_overshift_amount_reduction_test<P, L, R>(
    param: P,
    mut left_shift: L,
    mut right_shift: R,
) where
    P: Into<TestParameters>,
    L: for<'a> FunctionExecutor<(&'a RadixCiphertext, u128), RadixCiphertext>,
    R: for<'a> FunctionExecutor<(&'a RadixCiphertext, u128), RadixCiphertext>,
{
    use crate::integer::IntegerRadixCiphertext;

    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let sks = Arc::new(sks);
    let radix_cks = RadixClientKey::from((cks.clone(), NB_CTXT));
    left_shift.setup(&radix_cks, sks.clone());
    right_shift.setup(&radix_cks, sks);

    let mut rng = rand::thread_rng();
    let values = [19u64, rng.gen_range(0..64)];
    for amount in legacy_scalar_overshift_amounts(&mut rng) {
        for value in values {
            let ct = cks.encrypt_radix(value, 3);
            let left = left_shift.execute((&ct, amount));
            let right = right_shift.execute((&ct, amount));
            assert!(left.is_clean() && right.is_clean());
            assert_eq!(
                cks.decrypt_radix::<u64>(&left),
                (value << (amount % 6)) & 63,
                "{value} << {amount}"
            );
            assert_eq!(
                cks.decrypt_radix::<u64>(&right),
                value >> (amount % 6),
                "{value} >> {amount}"
            );
        }
    }
}
