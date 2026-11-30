use crate::integer::ciphertext::SignedRadixCiphertext;
use crate::integer::keycache::KEY_CACHE;
use crate::integer::server_key::radix_parallel::test_harness::{
    default_scalar_fixed_cases, ExecuteOn, OpCost, RadixInputSize, ScalarType, TestBuilder,
    TestContext, TestScalar,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::FunctionExecutor;
use crate::integer::server_key::radix_parallel::tests_signed::{
    random_non_zero_signed_value_under_modulus, random_signed_value_under_modulus,
    signed_div_under_modulus, signed_rem_under_modulus, NB_CTXT,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::CpuFunctionExecutor;
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::int::Int;
use crate::integer::{RadixClientKey, ServerKey};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use itertools::iproduct;
use rand::prelude::*;
use std::sync::Arc;

create_parameterized_test!(integer_signed_unchecked_scalar_div_rem);
create_parameterized_test!(integer_signed_default_scalar_div_rem);
create_parameterized_test!(integer_signed_default_scalar_div_rem_narrow_i8);
create_parameterized_test!(integer_signed_default_scalar_div);
create_parameterized_test!(integer_signed_default_scalar_div_narrow_i8);
create_parameterized_test!(integer_signed_default_scalar_rem);
create_parameterized_test!(integer_signed_default_scalar_rem_narrow_i8);
create_parameterized_test!(integer_signed_default_scalar_div_floor);
create_parameterized_test!(integer_signed_default_scalar_div_floor_narrow_i8);
create_parameterized_test!(integer_signed_default_scalar_div_rem_floor);
create_parameterized_test!(integer_signed_default_scalar_div_rem_floor_narrow_i8);

fn integer_signed_unchecked_scalar_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor =
        CpuFunctionExecutor::new(&ServerKey::unchecked_signed_scalar_div_rem_parallelized);
    signed_unchecked_scalar_div_rem_test(param, executor);
}

pub(crate) fn signed_unchecked_scalar_div_rem_test<P, T>(param: P, mut executor: T)
where
    P: Into<TestParameters>,
    T: for<'a> FunctionExecutor<
            (&'a SignedRadixCiphertext, i64),
            (SignedRadixCiphertext, SignedRadixCiphertext),
        > + std::panic::UnwindSafe,
{
    let param = param.into();
    let (cks, sks) = KEY_CACHE.get_from_params(param);

    let mut rng = rand::thread_rng();
    let cks = RadixClientKey::from((cks, NB_CTXT));
    let sks = Arc::new(sks);

    let modulus = (cks.parameters().message_modulus().0.pow(NB_CTXT as u32) / 2) as i64;

    executor.setup(&cks, sks.clone());

    // check when scalar is out of ciphertext MIN..=MAX
    for d in [
        rng.gen_range(i64::MIN..-modulus),
        rng.gen_range(modulus..=i64::MAX),
    ] {
        for numerator in [rng.gen_range(-modulus..=0), rng.gen_range(0..modulus)] {
            let ctxt_0 = cks.encrypt_signed(numerator);

            let (q_res, r_res) = executor.execute((&ctxt_0, d));
            let q: i64 = cks.decrypt_signed(&q_res);
            let r: i64 = cks.decrypt_signed(&r_res);
            assert_eq!(q, signed_div_under_modulus(numerator, d, modulus));
            assert_eq!(r, signed_rem_under_modulus(numerator, d, modulus));
        }
    }

    // The algorithm has a special case for when divisor is 1 or -1
    for d in [1i64, -1i64] {
        let clear_0 = rng.gen::<i64>() % modulus;

        let ctxt_0 = cks.encrypt_signed(clear_0);

        let (q_res, r_res) = executor.execute((&ctxt_0, d));
        let q: i64 = cks.decrypt_signed(&q_res);
        let r: i64 = cks.decrypt_signed(&r_res);
        assert_eq!(q, signed_div_under_modulus(clear_0, d, modulus));
        assert_eq!(r, signed_rem_under_modulus(clear_0, d, modulus));
    }

    // 3 / -3 takes the second branch in the if else if series
    for d in [3, -3] {
        {
            let neg_clear_0 = rng.gen_range(-modulus..=0);
            let ctxt_0 = cks.encrypt_signed(neg_clear_0);
            println!("{neg_clear_0} / {d}");
            let (q_res, r_res) = executor.execute((&ctxt_0, d));
            let q: i64 = cks.decrypt_signed(&q_res);
            let r: i64 = cks.decrypt_signed(&r_res);
            assert_eq!(q, signed_div_under_modulus(neg_clear_0, d, modulus));
            assert_eq!(r, signed_rem_under_modulus(neg_clear_0, d, modulus));
        }

        {
            let pos_clear_0 = rng.gen_range(0..modulus);
            let ctxt_0 = cks.encrypt_signed(pos_clear_0);
            println!("{pos_clear_0} / {d}");
            let (q_res, r_res) = executor.execute((&ctxt_0, d));
            let q: i64 = cks.decrypt_signed(&q_res);
            let r: i64 = cks.decrypt_signed(&r_res);
            assert_eq!(q, signed_div_under_modulus(pos_clear_0, d, modulus));
            assert_eq!(r, signed_rem_under_modulus(pos_clear_0, d, modulus));
        }
    }

    // Param 1_1 cannot do this, with our NB_CTXT
    if modulus >= 43 {
        // For param_2_2 this will take the third branch in the if else if series
        for d in [-89, 89] {
            {
                let neg_clear_0 = rng.gen_range(-modulus..=0);
                let ctxt_0 = cks.encrypt_signed(neg_clear_0);
                let (q_res, r_res) = executor.execute((&ctxt_0, d));
                let q: i64 = cks.decrypt_signed(&q_res);
                let r: i64 = cks.decrypt_signed(&r_res);
                assert_eq!(q, signed_div_under_modulus(neg_clear_0, d, modulus));
                assert_eq!(r, signed_rem_under_modulus(neg_clear_0, d, modulus));
            }

            {
                let pos_clear_0 = rng.gen_range(0..modulus);
                let ctxt_0 = cks.encrypt_signed(pos_clear_0);
                println!("{pos_clear_0} / {d}");
                let (q_res, r_res) = executor.execute((&ctxt_0, d));
                let q: i64 = cks.decrypt_signed(&q_res);
                let r: i64 = cks.decrypt_signed(&r_res);
                assert_eq!(q, signed_div_under_modulus(pos_clear_0, d, modulus));
                assert_eq!(r, signed_rem_under_modulus(pos_clear_0, d, modulus));
            }
        }

        // For param_2_2 this will take the first branch
        for (clear_0, clear_1) in [(43, 8), (43, -8), (-43, 8), (-43, -8)] {
            let ctxt_0 = cks.encrypt_signed(clear_0);

            let (q_res, r_res) = executor.execute((&ctxt_0, clear_1));
            let q: i64 = cks.decrypt_signed(&q_res);
            let r: i64 = cks.decrypt_signed(&r_res);
            assert_eq!(q, signed_div_under_modulus(clear_0, clear_1, modulus));
            assert_eq!(r, signed_rem_under_modulus(clear_0, clear_1, modulus));
        }
    }

    for d in [-modulus, modulus - 1] {
        {
            let neg_clear_0 = rng.gen_range(-modulus..=0);
            let ctxt_0 = cks.encrypt_signed(neg_clear_0);
            let (q_res, r_res) = executor.execute((&ctxt_0, d));
            let q: i64 = cks.decrypt_signed(&q_res);
            let r: i64 = cks.decrypt_signed(&r_res);
            assert_eq!(q, signed_div_under_modulus(neg_clear_0, d, modulus));
            assert_eq!(r, signed_rem_under_modulus(neg_clear_0, d, modulus));
        }

        {
            let pos_clear_0 = rng.gen_range(0..modulus);
            let ctxt_0 = cks.encrypt_signed(pos_clear_0);
            let (q_res, r_res) = executor.execute((&ctxt_0, d));
            let q: i64 = cks.decrypt_signed(&q_res);
            let r: i64 = cks.decrypt_signed(&r_res);
            assert_eq!(q, signed_div_under_modulus(pos_clear_0, d, modulus));
            assert_eq!(r, signed_rem_under_modulus(pos_clear_0, d, modulus));
        }
    }

    let lhs_values = random_signed_value_under_modulus::<6>(&mut rng, modulus);
    let rhs_values = random_non_zero_signed_value_under_modulus::<6>(&mut rng, modulus);

    for (clear_lhs, clear_rhs) in iproduct!(lhs_values, rhs_values) {
        let ctxt_0 = cks.encrypt_signed(clear_lhs);

        let (q_res, r_res) = executor.execute((&ctxt_0, clear_rhs));
        let q: i64 = cks.decrypt_signed(&q_res);
        let r: i64 = cks.decrypt_signed(&r_res);
        assert_eq!(q, signed_div_under_modulus(clear_lhs, clear_rhs, modulus));
        assert_eq!(r, signed_rem_under_modulus(clear_lhs, clear_rhs, modulus));
    }

    // Do this test last, so we can move the executor into the closure
    let result = std::panic::catch_unwind(move || {
        let numerator = sks.create_trivial_radix(1, NB_CTXT);
        executor.execute((&numerator, 0i64));
    });
    assert!(result.is_err(), "division by zero should panic");
}

/// `div` ([`Int::div_rem`] or [`Int::div_rem_floor`]) of `numerator` by the whole `divisor`,
/// which may exceed the radix range: computed on 128 bits, then reduced to the radix width.
fn signed_scalar_div(numerator: Int, divisor: Int, div: fn(Int, Int) -> (Int, Int)) -> (Int, Int) {
    let (quotient, remainder) = div(numerator.cast(i128::BITS), divisor.cast(i128::BITS));
    (
        quotient.cast(numerator.bits()),
        remainder.cast(numerator.bits()),
    )
}

/// A scalar division by zero panics, like Rust's, see [`assert_panics_on_zero_divisor`].
fn non_zero_divisor<T: ScalarType<Clear = Int>>((_, divisor): &(Int, TestScalar<T>)) -> bool {
    divisor.clear().value() != 0
}

/// Cases for a `i8` divisor: the radix bounds, minus one, zero and one divided
/// by the `i8` bounds, minus one, one and divisors of both signs, a power of two included.
fn narrow_divisor_cases(
    input_size: RadixInputSize,
    ctx: &TestContext,
) -> Vec<(Int, TestScalar<i8>)> {
    let radix_bits = ctx.radix_bits(input_size.n_blocks);
    let numerators = [
        Int::min(radix_bits),
        Int::new(-1, radix_bits),
        Int::zero(radix_bits),
        Int::one(radix_bits),
        Int::max(radix_bits),
    ];
    let divisors = [i8::MIN, -3, -1, 1, 64, i8::MAX]
        .map(|divisor| TestScalar::<i8>::new(Int::new(divisor.into(), i8::BITS)));
    iproduct!(numerators, divisors).collect()
}

/// Block counts for a `i8` divisor: one block and the divisor's width. The divisor type must
/// be at least as wide as the radix, see [`assert_panics_on_too_narrow_divisor`].
fn narrow_divisor_input_sizes(ctx: &TestContext) -> Vec<RadixInputSize> {
    [1, i8::BITS / ctx.bits_per_block()]
        .map(RadixInputSize::new)
        .to_vec()
}

/// A divisor type narrower than the radix is rejected.
fn assert_panics_on_too_narrow_divisor<E, O>(ctx: &TestContext, executor: &mut E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i8), O>,
{
    let n_blocks = (i8::BITS / ctx.bits_per_block() + 1) as usize;
    let numerator: SignedRadixCiphertext = ctx.server_key().create_trivial_radix(1i64, n_blocks);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.execute_on(&(numerator, 3i8));
    }));
    assert!(
        result.is_err(),
        "a i8 divisor on a {n_blocks} blocks radix should panic"
    );
}

fn assert_panics_on_zero_divisor<E, O>(ctx: &TestContext, executor: &mut E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i128), O>,
{
    let numerator: SignedRadixCiphertext = ctx.server_key().create_trivial_radix(1i64, 1);
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        executor.execute_on(&(numerator, 0i128));
    }));
    assert!(result.is_err(), "division by zero should panic");
}

fn integer_signed_default_scalar_div_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_rem_parallelized::<i128>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_scalar_div_rem_test(&ctx, executor);
}

pub(crate) fn signed_default_scalar_div_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i128), (SignedRadixCiphertext, SignedRadixCiphertext)>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<i128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i128>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem)
        });
}

fn integer_signed_default_scalar_div_rem_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_rem_parallelized::<i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_div_rem_test(&ctx, executor);
}

/// Only the cases a `i8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type: wider ones are rejected.
pub(crate) fn narrow_scalar_scalar_div_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i8), (SignedRadixCiphertext, SignedRadixCiphertext)>,
{
    assert_panics_on_too_narrow_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: signed_default_scalar_div_rem_test already draws random inputs, this
        // test only adds the edges of a i8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i8>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem)
        });
}

fn integer_signed_default_scalar_div<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_parallelized::<i128>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_scalar_div_test(&ctx, executor);
}

pub(crate) fn signed_default_scalar_div_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i128), SignedRadixCiphertext>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<i128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i128>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem).0
        });
}

fn integer_signed_default_scalar_div_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_parallelized::<i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_div_test(&ctx, executor);
}

/// Only the cases a `i8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type: wider ones are rejected.
pub(crate) fn narrow_scalar_scalar_div_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i8), SignedRadixCiphertext>,
{
    assert_panics_on_too_narrow_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: signed_default_scalar_div_test already draws random inputs, this test
        // only adds the edges of a i8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i8>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem).0
        });
}

fn integer_signed_default_scalar_rem<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::signed_scalar_rem_parallelized::<i128>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_scalar_rem_test(&ctx, executor);
}

pub(crate) fn signed_default_scalar_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i128), SignedRadixCiphertext>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<i128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i128>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem).1
        });
}

fn integer_signed_default_scalar_rem_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = CpuFunctionExecutor::new(&ServerKey::signed_scalar_rem_parallelized::<i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_rem_test(&ctx, executor);
}

/// Only the cases a `i8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type: wider ones are rejected.
pub(crate) fn narrow_scalar_scalar_rem_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i8), SignedRadixCiphertext>,
{
    assert_panics_on_too_narrow_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: signed_default_scalar_rem_test already draws random inputs, this test
        // only adds the edges of a i8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i8>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem).1
        });
}

fn integer_signed_default_scalar_div_floor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_floor_parallelized::<i128>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_scalar_div_floor_test(&ctx, executor);
}

pub(crate) fn signed_default_scalar_div_floor_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i128), SignedRadixCiphertext>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<i128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i128>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem_floor).0
        });
}

fn integer_signed_default_scalar_div_floor_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_floor_parallelized::<i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_div_floor_test(&ctx, executor);
}

/// Only the cases a `i8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type.
pub(crate) fn narrow_scalar_scalar_div_floor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i8), SignedRadixCiphertext>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: signed_default_scalar_div_floor_test already draws random inputs, this
        // test only adds the edges of a i8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i8>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem_floor).0
        });
}

fn integer_signed_default_scalar_div_rem_floor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_rem_floor_parallelized::<i128>);
    executor.setup_with_server_key(ctx.server_key());
    signed_default_scalar_div_rem_floor_test(&ctx, executor);
}

/// A remainder out of the radix range (the divisor exceeds it and the signs differ) wraps.
pub(crate) fn signed_default_scalar_div_rem_floor_test<E>(ctx: &TestContext, mut executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i128), (SignedRadixCiphertext, SignedRadixCiphertext)>,
{
    assert_panics_on_zero_divisor(ctx, &mut executor);
    TestBuilder::new(ctx)
        .cost(OpCost::Quadratic)
        .fixed_cases(default_scalar_fixed_cases::<i128>)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i128>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem_floor)
        });
}

fn integer_signed_default_scalar_div_rem_floor_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        CpuFunctionExecutor::new(&ServerKey::signed_scalar_div_rem_floor_parallelized::<i8>);
    executor.setup_with_server_key(ctx.server_key());
    narrow_scalar_scalar_div_rem_floor_test(&ctx, executor);
}

/// Only the cases a `i8` divisor adds, see [`narrow_divisor_cases`], on radixes at most as
/// wide as the divisor type.
pub(crate) fn narrow_scalar_scalar_div_rem_floor_test<E>(ctx: &TestContext, executor: E)
where
    E: ExecuteOn<(SignedRadixCiphertext, i8), (SignedRadixCiphertext, SignedRadixCiphertext)>,
{
    TestBuilder::new(ctx)
        .input_sizes(narrow_divisor_input_sizes(ctx))
        // Only fixed_cases: signed_default_scalar_div_rem_floor_test already draws random inputs,
        // this test only adds the edges of a i8 divisor
        .fixed_cases_only()
        .fixed_cases(narrow_divisor_cases)
        .valid_inputs(non_zero_divisor)
        .execute(executor, |(lhs, rhs): (Int, TestScalar<i8>)| {
            signed_scalar_div(lhs, rhs.clear(), Int::div_rem_floor)
        });
}
