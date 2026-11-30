use crate::core_crypto::prelude::SignedNumeric;
use crate::integer::block_decomposition::{DecomposableInto, RecomposableSignedInteger};
use crate::integer::ciphertext::SignedRadixCiphertext;
use crate::integer::keycache::KEY_CACHE;
use crate::integer::server_key::radix_parallel::test_harness::{
    default_scalar_fixed_cases, ExecuteOn, TestBuilder, TestContext, TestScalar,
};
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::FunctionExecutor;
use crate::integer::server_key::radix_parallel::tests_signed::narrow_scalar_cases;
use crate::integer::server_key::radix_parallel::tests_unsigned::{
    narrow_scalar_input_sizes, panic_if_any_block_is_not_clean_or_trivial, CpuFunctionExecutor,
};
use crate::integer::tests::create_parameterized_test;
use crate::integer::tests::int::Int;
use crate::integer::{BooleanBlock, RadixClientKey, ServerKey, I256};
#[cfg(tarpaulin)]
use crate::shortint::parameters::coverage_parameters::*;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use rand::distributions::Standard;
use rand::prelude::*;
use std::sync::Arc;

/// Function to test an "unchecked_scalar" comparator function.
///
/// This calls the `unchecked_scalar_server_key_method` with fresh ciphertexts
/// and compares that it gives the same results as the `clear_fn`.
pub(crate) fn test_signed_unchecked_scalar_function<P, T, ClearF, Scalar>(
    param: P,
    num_test: usize,
    mut executor: T,
    clear_fn: ClearF,
) where
    P: Into<TestParameters>,
    Scalar: SignedNumeric + RecomposableSignedInteger + DecomposableInto<u64> + From<bool>,
    T: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, Scalar), BooleanBlock>,
    ClearF: Fn(Scalar, Scalar) -> Scalar,
    Standard: Distribution<Scalar>,
{
    let mut rng = rand::thread_rng();

    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let num_block = Scalar::BITS.div_ceil(cks.parameters().message_modulus().0.ilog2() as usize);

    let sks = Arc::new(sks);
    let cks = RadixClientKey::from((cks, num_block));

    executor.setup(&cks, sks);

    // Some hard coded tests
    let pairs = [
        (Scalar::ONE, Scalar::TWO),
        (Scalar::TWO, Scalar::ONE),
        (-Scalar::ONE, Scalar::ONE),
        (Scalar::ONE, -Scalar::ONE),
        (-Scalar::ONE, -Scalar::TWO),
        (-Scalar::TWO, -Scalar::ONE),
        (Scalar::ZERO, -Scalar::ONE),
        (Scalar::MAX, Scalar::ZERO),
    ];
    for (clear_a, clear_b) in pairs {
        let a = cks.encrypt_signed(clear_a);

        let result = executor.execute((&a, clear_b));
        let decrypted: Scalar = cks.decrypt_bool(&result).into();
        let expected_result = clear_fn(clear_a, clear_b);
        assert_eq!(decrypted, expected_result);
    }

    for _ in 0..num_test {
        let clear_a = rng.gen::<Scalar>();
        let clear_b = rng.gen::<Scalar>();

        let a = cks.encrypt_signed(clear_a);

        {
            let result = executor.execute((&a, clear_b));
            let decrypted: Scalar = cks.decrypt_bool(&result).into();
            let expected_result = clear_fn(clear_a, clear_b);
            assert_eq!(decrypted, expected_result);
        }

        {
            // Force case where lhs == rhs
            let result = executor.execute((&a, clear_a));
            let decrypted: Scalar = cks.decrypt_bool(&result).into();
            let expected_result = clear_fn(clear_a, clear_a);
            assert_eq!(decrypted, expected_result);
        }
    }
}

/// This macro generates the `unchecked` tests for a given scalar comparison fn
///
/// Scalar comparisons only keep one unchecked variant,
/// `unchecked_scalar_$comparison_name_parallelized`, so this macro generates a single test per
/// comparison. The `default` variant is tested through the harness, see
/// [`define_signed_default_scalar_comparison_tests`].
macro_rules! define_signed_unchecked_scalar_comparison_test_functions {
    ($comparison_name:ident, $clear_type:ty) => {
        ::paste::paste!{
            fn [<integer_signed_unchecked_scalar_ $comparison_name _parallelized_  $clear_type>]<P>(param: P) where P: Into<TestParameters>{
                let num_tests = 2;
                let executor = CpuFunctionExecutor::new(&ServerKey::[<unchecked_scalar_ $comparison_name _parallelized>]);
                test_signed_unchecked_scalar_function(
                    param,
                    num_tests,
                    executor,
                    |lhs, rhs| $clear_type::from(<$clear_type>::$comparison_name(&lhs, &rhs)),
                )
            }

            create_parameterized_test!([<integer_signed_unchecked_scalar_ $comparison_name _parallelized_  $clear_type>]
            {

                TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,

                PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,

                TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,

                // 2M128 is too slow for 4_4, it is estimated to be 2x slower
                TEST_PARAM_MESSAGE_4_CARRY_4_KS_PBS_GAUSSIAN_2M64,
                #[cfg(tarpaulin)]
                COVERAGE_PARAM_MESSAGE_2_CARRY_2_KS_PBS
            });
        }
    };
}

//=============================================================================
// Default Tests
//=============================================================================

/// Generates, for each scalar comparison, the harness based tests of its `default` variant and
/// the `integer_signed_default_scalar_*` entry points driving them: with an `i64` scalar, and
/// with a narrower `i8` one.
///
/// `$op` is the Rust operator the clear models are compared with. Comparisons are on the
/// exact values, a scalar out of the radix range included.
macro_rules! define_signed_default_scalar_comparison_tests {
    ($($comparison_name:ident => $op:tt),+ $(,)?) => {
        ::paste::paste! {
            $(
                pub(crate) fn [<signed_default_scalar_ $comparison_name _test>]<E>(ctx: &TestContext, executor: E)
                where
                    E: ExecuteOn<(SignedRadixCiphertext, i64), BooleanBlock>,
                {
                    TestBuilder::new(ctx)
                        .fixed_cases(default_scalar_fixed_cases::<i64>)
                        .execute(executor, |(lhs, rhs): (Int, TestScalar<i64>)| {
                            lhs.value() $op rhs.clear().value()
                        });
                }

                fn [<integer_signed_default_scalar_ $comparison_name>]<P>(param: P)
                where
                    P: Into<TestParameters>,
                {
                    let ctx = TestContext::from_env(param);
                    let mut executor = CpuFunctionExecutor::new(
                        &ServerKey::[<scalar_ $comparison_name _parallelized>]::<SignedRadixCiphertext, i64>,
                    );
                    executor.setup_with_server_key(ctx.server_key());
                    [<signed_default_scalar_ $comparison_name _test>](&ctx, executor);
                }

                /// Only the cases a scalar narrower than the radix adds, see
                /// [`narrow_scalar_cases`].
                pub(crate) fn [<narrow_scalar_scalar_ $comparison_name _test>]<E>(ctx: &TestContext, executor: E)
                where
                    E: ExecuteOn<(SignedRadixCiphertext, i8), BooleanBlock>,
                {
                    TestBuilder::new(ctx)
                        .input_sizes(narrow_scalar_input_sizes(ctx))
                        // Only fixed_cases: the default scalar test of this operation already draws
                        // random inputs, this test only adds the edges of a scalar narrower than
                        // the radix
                        .fixed_cases_only()
                        .fixed_cases(narrow_scalar_cases)
                        .execute(executor, |(lhs, rhs): (Int, TestScalar<i8>)| {
                            lhs.value() $op rhs.clear().value()
                        });
                }

                fn [<integer_signed_default_scalar_ $comparison_name _narrow_i8>]<P>(param: P)
                where
                    P: Into<TestParameters>,
                {
                    let ctx = TestContext::from_env(param);
                    let mut executor = CpuFunctionExecutor::new(
                        &ServerKey::[<scalar_ $comparison_name _parallelized>]::<SignedRadixCiphertext, i8>,
                    );
                    executor.setup_with_server_key(ctx.server_key());
                    [<narrow_scalar_scalar_ $comparison_name _test>](&ctx, executor);
                }

                create_parameterized_test!([<integer_signed_default_scalar_ $comparison_name>]);
                create_parameterized_test!([<integer_signed_default_scalar_ $comparison_name _narrow_i8>]);
            )+
        }
    };
}

define_signed_default_scalar_comparison_tests!(
    eq => ==,
    ne => !=,
    lt => <,
    le => <=,
    gt => >,
    ge => >=,
);

/// Generates, for `min` and `max`, the harness based tests of its `default` variant and the
/// `integer_signed_default_scalar_*` entry points driving them: with an `i64` scalar, and with
/// a narrower `i8` one.
///
/// `$op` is the comparison under which the radix is selected (`<` for `min`, `>` for `max`),
/// on the exact values. Otherwise the result is the scalar reduced to the radix width, which
/// only differs from it when it is out of the radix range.
macro_rules! define_signed_default_scalar_minmax_tests {
    ($($name:ident => $op:tt),+ $(,)?) => {
        ::paste::paste! {
            $(
                pub(crate) fn [<signed_default_scalar_ $name _test>]<E>(ctx: &TestContext, executor: E)
                where
                    E: ExecuteOn<(SignedRadixCiphertext, i64), SignedRadixCiphertext>,
                {
                    TestBuilder::new(ctx)
                        .fixed_cases(default_scalar_fixed_cases::<i64>)
                        .execute(executor, |(lhs, rhs): (Int, TestScalar<i64>)| {
                            if lhs.value() $op rhs.clear().value() {
                                lhs
                            } else {
                                rhs.cast(lhs.bits())
                            }
                        });
                }

                fn [<integer_signed_default_scalar_ $name>]<P>(param: P)
                where
                    P: Into<TestParameters>,
                {
                    let ctx = TestContext::from_env(param);
                    let mut executor = CpuFunctionExecutor::new(
                        &ServerKey::[<scalar_ $name _parallelized>]::<SignedRadixCiphertext, i64>,
                    );
                    executor.setup_with_server_key(ctx.server_key());
                    [<signed_default_scalar_ $name _test>](&ctx, executor);
                }

                /// Only the cases a scalar narrower than the radix adds, see
                /// [`narrow_scalar_cases`].
                pub(crate) fn [<narrow_scalar_scalar_ $name _test>]<E>(ctx: &TestContext, executor: E)
                where
                    E: ExecuteOn<(SignedRadixCiphertext, i8), SignedRadixCiphertext>,
                {
                    TestBuilder::new(ctx)
                        .input_sizes(narrow_scalar_input_sizes(ctx))
                        // Only fixed_cases: the default scalar test of this operation already draws
                        // random inputs, this test only adds the edges of a scalar narrower than
                        // the radix
                        .fixed_cases_only()
                        .fixed_cases(narrow_scalar_cases)
                        .execute(executor, |(lhs, rhs): (Int, TestScalar<i8>)| {
                            if lhs.value() $op rhs.clear().value() {
                                lhs
                            } else {
                                rhs.cast(lhs.bits())
                            }
                        });
                }

                fn [<integer_signed_default_scalar_ $name _narrow_i8>]<P>(param: P)
                where
                    P: Into<TestParameters>,
                {
                    let ctx = TestContext::from_env(param);
                    let mut executor = CpuFunctionExecutor::new(
                        &ServerKey::[<scalar_ $name _parallelized>]::<SignedRadixCiphertext, i8>,
                    );
                    executor.setup_with_server_key(ctx.server_key());
                    [<narrow_scalar_scalar_ $name _test>](&ctx, executor);
                }

                create_parameterized_test!([<integer_signed_default_scalar_ $name>]);
                create_parameterized_test!([<integer_signed_default_scalar_ $name _narrow_i8>]);
            )+
        }
    };
}

define_signed_default_scalar_minmax_tests!(min => <, max => >);

fn integer_signed_is_scalar_out_of_bounds(param: ClassicPBSParameters) {
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let num_block = (128f64 / (param.message_modulus.0 as f64).log(2.0)).ceil() as usize;

    let mut rng = rand::thread_rng();

    let clear_0 = rng.gen::<i128>();
    let ct = cks.encrypt_signed_radix(clear_0, num_block);

    // Positive scalars
    {
        // This one is in range
        let scalar = I256::from(i128::MAX);
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Equal);

        let scalar = I256::from(i128::MAX) + I256::ONE;
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Greater);

        let scalar = I256::from(i128::MAX) + I256::from(rng.gen_range(2i128..=i128::MAX));
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Greater);

        let scalar = I256::from(i128::MAX) + I256::from(i128::MAX);
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Greater);
    }

    // Negative scalars
    {
        // This one is in range
        let scalar = I256::from(i128::MIN);
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Equal);

        let scalar = I256::from(i128::MIN) - I256::ONE;
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Less);

        let scalar = I256::from(i128::MIN) + I256::from(rng.gen_range(i128::MIN..=-2));
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Less);

        let scalar = I256::from(i128::MIN) + I256::from(i128::MIN);
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Less);

        let scalar = I256::from(i128::MIN) - I256::from(rng.gen_range(2..=i128::MAX));
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Less);

        let scalar = I256::from(i128::MIN) - I256::from(i128::MAX);
        let res = sks.is_scalar_out_of_bounds(&ct, scalar);
        assert_eq!(res, std::cmp::Ordering::Less);
    }
}

/// Function to test an "unchecked_scalar" comparator min or max.
///
/// This calls the `unchecked_scalar_server_key_method` with fresh ciphertexts
/// and compares that it gives the same results as the `clear_fn`.
pub(crate) fn test_signed_unchecked_scalar_minmax<P, T, ClearF, Scalar>(
    param: P,
    num_test: usize,
    mut executor: T,
    clear_fn: ClearF,
) where
    P: Into<TestParameters>,
    Scalar: SignedNumeric + RecomposableSignedInteger + DecomposableInto<u64>,
    T: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, Scalar), SignedRadixCiphertext>,
    ClearF: Fn(Scalar, Scalar) -> Scalar,
    Standard: Distribution<Scalar>,
{
    let mut rng = rand::thread_rng();

    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let num_block = Scalar::BITS.div_ceil(cks.parameters().message_modulus().0.ilog2() as usize);

    let sks = Arc::new(sks);
    let cks = RadixClientKey::from((cks, num_block));

    executor.setup(&cks, sks);

    // Some hard coded tests
    let pairs = [
        (Scalar::ONE, Scalar::TWO),
        (Scalar::TWO, Scalar::ONE),
        (-Scalar::ONE, Scalar::ONE),
        (Scalar::ONE, -Scalar::ONE),
        (-Scalar::ONE, -Scalar::TWO),
        (-Scalar::TWO, -Scalar::ONE),
        (Scalar::ZERO, -Scalar::ONE),
        (Scalar::MAX, Scalar::ZERO),
    ];
    for (clear_a, clear_b) in pairs {
        let a = cks.encrypt_signed(clear_a);

        let result = executor.execute((&a, clear_b));
        let decrypted: Scalar = cks.decrypt_signed(&result);
        let expected_result = clear_fn(clear_a, clear_b);
        assert_eq!(decrypted, expected_result);
    }

    for _ in 0..num_test {
        let clear_a = rng.gen::<Scalar>();
        let clear_b = rng.gen::<Scalar>();

        let a = cks.encrypt_signed(clear_a);

        {
            let result = executor.execute((&a, clear_b));
            let decrypted: Scalar = cks.decrypt_signed(&result);
            let expected_result = clear_fn(clear_a, clear_b);
            assert_eq!(decrypted, expected_result);
        }

        {
            // Force case where lhs == rhs
            let result = executor.execute((&a, clear_a));
            let decrypted: Scalar = cks.decrypt_signed(&result);
            let expected_result = clear_fn(clear_a, clear_a);
            assert_eq!(decrypted, expected_result);
        }
    }
}

/// Function to test a signed scalar min or max function with a clear scalar of type `Scalar` that
/// may be outside the range of values the ciphertext can represent, or narrower than the
/// ciphertext.
///
/// A scalar outside the range selects one of the operands without computation, and a selected
/// scalar is taken at the width of the ciphertext (wrapping).
///
/// The executor always receives the scalar as an i64, whatever `Scalar` is: every value passed
/// fits in `Scalar`, so the tested function can narrow it back to `Scalar` losslessly. This lets
/// one executor input type cover all the scalar widths.
///
/// Two ciphertext widths are tested:
/// - narrower than `Scalar`: scalars can be out of range, and in-range negative scalars decompose
///   into more blocks than the ciphertext has
/// - wider than `Scalar`: every scalar is in range, negative scalars decompose into fewer blocks
///   than the ciphertext has
///
/// `clear_fn` is applied on the full-width values, the result is then wrapped to the
/// ciphertext's width.
pub(crate) fn test_signed_scalar_minmax_out_of_range<Scalar, P, T, ClearF>(
    param: P,
    mut executor: T,
    clear_fn: ClearF,
) where
    Scalar: SignedNumeric + Into<i64>,
    P: Into<TestParameters>,
    T: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, i64), SignedRadixCiphertext>,
    ClearF: Fn(i128, i128) -> i128,
{
    let (cks, sks) = KEY_CACHE.get_from_params(param);
    let bits_per_block = cks.parameters().message_modulus().0.ilog2();
    let scalar_bits = Scalar::BITS as u32;
    // At least one bit narrower than the scalar, at most 4 blocks to keep the test fast
    let num_blocks_narrow = ((scalar_bits - 1) / bits_per_block).clamp(1, 4) as usize;
    let num_blocks_wide = (scalar_bits.div_ceil(bits_per_block) + 1) as usize;
    let cks = RadixClientKey::from((cks, num_blocks_narrow));

    executor.setup(&cks, Arc::new(sks));

    let scalar_name = std::any::type_name::<Scalar>();
    let scalar_max = i128::from(Scalar::MAX.into());
    let scalar_min = -scalar_max - 1;

    for num_blocks in [num_blocks_narrow, num_blocks_wide] {
        let num_bits = num_blocks as u32 * bits_per_block;
        let modulus = 1i128 << num_bits;
        let half = modulus / 2;
        let (ct_min, ct_max) = (-half, half - 1);
        let wrap = |value: i128| {
            let value = value.rem_euclid(modulus);
            if value >= half {
                value - modulus
            } else {
                value
            }
        };

        let scalars = [
            0,
            1,
            -1,
            ct_max,
            ct_min,
            ct_max + 1,
            ct_min - 1,
            scalar_max,
            scalar_min,
        ]
        .into_iter()
        .filter(|scalar| (scalar_min..=scalar_max).contains(scalar))
        .map(|scalar| scalar as i64);

        for clear in [ct_min, -1, 0, ct_max] {
            let ct = cks.as_ref().encrypt_signed_radix(clear, num_blocks);
            for scalar in scalars.clone() {
                let result = executor.execute((&ct, scalar));
                assert_eq!(
                    result.blocks.len(),
                    num_blocks,
                    "Invalid number of blocks for ct {clear} and {scalar_name} scalar {scalar}"
                );
                panic_if_any_block_is_not_clean_or_trivial(&result, &cks);
                let decrypted: i128 = cks.as_ref().decrypt_signed_radix(&result);
                let expected = wrap(clear_fn(clear, i128::from(scalar)));
                assert_eq!(
                    decrypted, expected,
                    "Invalid result for ct {clear} and {scalar_name} scalar {scalar} \
                     ({num_bits} bits ciphertext): expected {expected}, got {decrypted}"
                );
            }
        }
    }
}

#[cfg(not(tarpaulin))]
mod no_coverage {
    use super::*;

    fn integer_signed_unchecked_scalar_min_out_of_range_parallelized(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor =
            CpuFunctionExecutor::new(|sks: &ServerKey, ct: &SignedRadixCiphertext, scalar: i64| {
                sks.unchecked_scalar_min_parallelized(ct, i8::try_from(scalar).unwrap())
            });
        test_signed_scalar_minmax_out_of_range::<i8, _, _, _>(
            params,
            executor,
            std::cmp::min::<i128>,
        );

        let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_min_parallelized);
        test_signed_scalar_minmax_out_of_range::<i64, _, _, _>(
            params,
            executor,
            std::cmp::min::<i128>,
        );
    }

    fn integer_signed_unchecked_scalar_max_out_of_range_parallelized(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor =
            CpuFunctionExecutor::new(|sks: &ServerKey, ct: &SignedRadixCiphertext, scalar: i64| {
                sks.unchecked_scalar_max_parallelized(ct, i8::try_from(scalar).unwrap())
            });
        test_signed_scalar_minmax_out_of_range::<i8, _, _, _>(
            params,
            executor,
            std::cmp::max::<i128>,
        );

        let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_max_parallelized);
        test_signed_scalar_minmax_out_of_range::<i64, _, _, _>(
            params,
            executor,
            std::cmp::max::<i128>,
        );
    }

    fn integer_signed_scalar_min_out_of_range_parallelized(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor =
            CpuFunctionExecutor::new(|sks: &ServerKey, ct: &SignedRadixCiphertext, scalar: i64| {
                sks.scalar_min_parallelized(ct, i8::try_from(scalar).unwrap())
            });
        test_signed_scalar_minmax_out_of_range::<i8, _, _, _>(
            params,
            executor,
            std::cmp::min::<i128>,
        );

        let executor = CpuFunctionExecutor::new(&ServerKey::scalar_min_parallelized);
        test_signed_scalar_minmax_out_of_range::<i64, _, _, _>(
            params,
            executor,
            std::cmp::min::<i128>,
        );
    }

    fn integer_signed_scalar_max_out_of_range_parallelized(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor =
            CpuFunctionExecutor::new(|sks: &ServerKey, ct: &SignedRadixCiphertext, scalar: i64| {
                sks.scalar_max_parallelized(ct, i8::try_from(scalar).unwrap())
            });
        test_signed_scalar_minmax_out_of_range::<i8, _, _, _>(
            params,
            executor,
            std::cmp::max::<i128>,
        );

        let executor = CpuFunctionExecutor::new(&ServerKey::scalar_max_parallelized);
        test_signed_scalar_minmax_out_of_range::<i64, _, _, _>(
            params,
            executor,
            std::cmp::max::<i128>,
        );
    }

    create_parameterized_test!(
        integer_signed_unchecked_scalar_min_out_of_range_parallelized {
            TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
        }
    );
    create_parameterized_test!(
        integer_signed_unchecked_scalar_max_out_of_range_parallelized {
            TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
            PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
        }
    );
    create_parameterized_test!(integer_signed_scalar_min_out_of_range_parallelized {
        TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
    });
    create_parameterized_test!(integer_signed_scalar_max_out_of_range_parallelized {
        TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
    });

    fn integer_signed_unchecked_scalar_min_parallelized_i128(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_min_parallelized);
        test_signed_unchecked_scalar_minmax(params, 2, executor, std::cmp::min::<i128>);
    }

    fn integer_signed_unchecked_scalar_max_parallelized_i128(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_max_parallelized);
        test_signed_unchecked_scalar_minmax(params, 2, executor, std::cmp::max::<i128>);
    }

    create_parameterized_test!(integer_signed_unchecked_scalar_max_parallelized_i128 {
        TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
        // 2M128 is too slow for 4_4, it is estimated to be 2x slower
        TEST_PARAM_MESSAGE_4_CARRY_4_KS_PBS_GAUSSIAN_2M64
    });
    create_parameterized_test!(integer_signed_unchecked_scalar_min_parallelized_i128 {
        TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
        // 2M128 is too slow for 4_4, it is estimated to be 2x slower
        TEST_PARAM_MESSAGE_4_CARRY_4_KS_PBS_GAUSSIAN_2M64
    });
    define_signed_unchecked_scalar_comparison_test_functions!(eq, i128);
    define_signed_unchecked_scalar_comparison_test_functions!(ne, i128);
    define_signed_unchecked_scalar_comparison_test_functions!(lt, i128);
    define_signed_unchecked_scalar_comparison_test_functions!(le, i128);
    define_signed_unchecked_scalar_comparison_test_functions!(gt, i128);
    define_signed_unchecked_scalar_comparison_test_functions!(ge, i128);

    create_parameterized_test!(integer_signed_is_scalar_out_of_bounds {
        TEST_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        // We don't use PARAM_MESSAGE_3_CARRY_3_KS_PBS,
        // as the test relies on the ciphertext to encrypt 128bits
        // but with param 3_3 we actually encrypt more that 128bits
        // 2M128 is too slow for 4_4, it is estimated to be 2x slower
        TEST_PARAM_MESSAGE_4_CARRY_4_KS_PBS_GAUSSIAN_2M64,
    });
}

// Smaller integers are used in coverage to speed-up execution.
#[cfg(tarpaulin)]
mod coverage {
    use super::*;
    use crate::integer::tests::create_parameterized_test_classical_params;

    fn integer_signed_unchecked_scalar_min_parallelized_i8(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_min_parallelized);
        test_signed_unchecked_scalar_minmax(params, 1, executor, std::cmp::min::<i8>);
    }

    fn integer_signed_unchecked_scalar_max_parallelized_i8(
        params: crate::shortint::ClassicPBSParameters,
    ) {
        let executor = CpuFunctionExecutor::new(&ServerKey::unchecked_scalar_max_parallelized);
        test_signed_unchecked_scalar_minmax(params, 1, executor, std::cmp::max::<i8>);
    }
    create_parameterized_test_classical_params!(
        integer_signed_unchecked_scalar_min_parallelized_i8
    );
    create_parameterized_test_classical_params!(
        integer_signed_unchecked_scalar_max_parallelized_i8
    );

    define_signed_unchecked_scalar_comparison_test_functions!(eq, i8);
    define_signed_unchecked_scalar_comparison_test_functions!(ne, i8);
    define_signed_unchecked_scalar_comparison_test_functions!(lt, i8);
    define_signed_unchecked_scalar_comparison_test_functions!(le, i8);
    define_signed_unchecked_scalar_comparison_test_functions!(gt, i8);
    define_signed_unchecked_scalar_comparison_test_functions!(ge, i8);

    create_parameterized_test_classical_params!(integer_signed_is_scalar_out_of_bounds);
}

create_parameterized_test!(integer_extensive_trivial_signed_default_scalar_comparisons);

fn integer_extensive_trivial_signed_default_scalar_comparisons(params: impl Into<TestParameters>) {
    let lt_executor = CpuFunctionExecutor::new(&ServerKey::scalar_lt_parallelized);
    let le_executor = CpuFunctionExecutor::new(&ServerKey::scalar_le_parallelized);
    let gt_executor = CpuFunctionExecutor::new(&ServerKey::scalar_gt_parallelized);
    let ge_executor = CpuFunctionExecutor::new(&ServerKey::scalar_ge_parallelized);
    let min_executor = CpuFunctionExecutor::new(&ServerKey::scalar_min_parallelized);
    let max_executor = CpuFunctionExecutor::new(&ServerKey::scalar_max_parallelized);

    extensive_trivial_signed_default_scalar_comparisons_test(
        params,
        lt_executor,
        le_executor,
        gt_executor,
        ge_executor,
        min_executor,
        max_executor,
    )
}

/// Although this uses the executor pattern and could be plugged in other backends,
/// It is not recommended to do so unless the backend is extremely fast on trivial ciphertexts
/// or extremely extremely fast in general, or if its plugged just as a one time thing.
#[allow(clippy::eq_op)]
pub(crate) fn extensive_trivial_signed_default_scalar_comparisons_test<P, E1, E2, E3, E4, E5, E6>(
    param: P,
    mut lt_executor: E1,
    mut le_executor: E2,
    mut gt_executor: E3,
    mut ge_executor: E4,
    mut min_executor: E5,
    mut max_executor: E6,
) where
    P: Into<TestParameters>,
    E1: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, i128), BooleanBlock>,
    E2: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, i128), BooleanBlock>,
    E3: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, i128), BooleanBlock>,
    E4: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, i128), BooleanBlock>,
    E5: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, i128), SignedRadixCiphertext>,
    E6: for<'a> FunctionExecutor<(&'a SignedRadixCiphertext, i128), SignedRadixCiphertext>,
{
    let params = param.into();
    let (cks, mut sks) = KEY_CACHE.get_from_params(params);
    let cks = RadixClientKey::from((cks, 4));

    sks.set_deterministic_pbs_execution(true);
    let sks = Arc::new(sks);

    let mut rng = thread_rng();

    lt_executor.setup(&cks, sks.clone());
    le_executor.setup(&cks, sks.clone());
    gt_executor.setup(&cks, sks.clone());
    ge_executor.setup(&cks, sks.clone());
    min_executor.setup(&cks, sks.clone());
    max_executor.setup(&cks, sks.clone());

    for num_blocks in 1..=128 {
        let Some(modulus) = (params.message_modulus().0 as i128).checked_pow(num_blocks as u32)
        else {
            break;
        };
        if modulus == 2 {
            continue;
        }
        let modulus = modulus / 2;
        for _ in 0..25 {
            let clear_a = rng.gen_range(0..modulus);
            let clear_b = rng.gen_range(0..modulus);

            let a: SignedRadixCiphertext = sks.create_trivial_radix(clear_a, num_blocks);

            {
                let result = lt_executor.execute((&a, clear_b));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a < clear_b, "{clear_a} < {clear_b}");

                let result = lt_executor.execute((&a, clear_a));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a < clear_a, "{clear_a} < {clear_a}");
            }

            {
                let result = le_executor.execute((&a, clear_b));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a <= clear_b, "{clear_a} <= {clear_b}");

                let result = le_executor.execute((&a, clear_a));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a <= clear_a, "{clear_a} <= {clear_a}");
            }

            {
                let result = gt_executor.execute((&a, clear_b));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a > clear_b, "{clear_a} > {clear_b}");

                let result = gt_executor.execute((&a, clear_a));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a > clear_a, "{clear_a} > {clear_a}");
            }

            {
                let result = ge_executor.execute((&a, clear_b));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a >= clear_b, "{clear_a} >= {clear_b}");

                let result = ge_executor.execute((&a, clear_a));
                let result = cks.decrypt_bool(&result);
                assert_eq!(result, clear_a >= clear_a, "{clear_a} >= {clear_a}");
            }

            {
                let result = min_executor.execute((&a, clear_b));
                let result: i128 = cks.decrypt_signed(&result);
                assert_eq!(result, clear_a.min(clear_b), "{clear_a}.min({clear_b})");

                let result = min_executor.execute((&a, clear_a));
                let result: i128 = cks.decrypt_signed(&result);
                assert_eq!(result, clear_a.min(clear_a), "{clear_a}.min({clear_a})");
            }

            {
                let result = max_executor.execute((&a, clear_b));
                let result: i128 = cks.decrypt_signed(&result);
                assert_eq!(result, clear_a.max(clear_b), "{clear_a}.max({clear_b})");

                let result = max_executor.execute((&a, clear_a));
                let result: i128 = cks.decrypt_signed(&result);
                assert_eq!(result, clear_a.max(clear_a), "{clear_a}.max({clear_a})");
            }
        }
    }
}
