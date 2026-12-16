use crate::core_crypto::prelude::SignedInteger;
use crate::high_level_api::integers::unsigned::tests::{rotate_left_u256, rotate_right_u256};
use crate::high_level_api::tests::legacy_overshift_applies;
use crate::integer::{I256, U256};
use crate::prelude::*;
use crate::{
    ClientKey, FheBool, FheInt16, FheInt160, FheInt32, FheInt4, FheInt64, FheInt8, FheIntegerType,
    FheUint64, FheUint8, IntegerId,
};
use rand::prelude::*;
use std::ops::{Div, Mul};

mod cpu;
#[cfg(feature = "gpu")]
mod gpu;

#[allow(clippy::eq_op)]
fn test_case_int32_compare(cks: &ClientKey) {
    let mut rng = thread_rng();

    let clear_a = rng.gen::<i32>();
    let clear_b = rng.gen::<i32>();

    let a = FheInt32::encrypt(clear_a, cks);
    let b = FheInt32::encrypt(clear_b, cks);

    // Test comparing encrypted with encrypted
    {
        let result = &a.eq(&b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a == clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.eq(&a);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a == clear_a;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.ne(&b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a != clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.ne(&a);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a != clear_a;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.le(&b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a <= clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.lt(&b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a < clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.ge(&b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a >= clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.gt(&b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a > clear_b;
        assert_eq!(decrypted_result, clear_result);
    }

    // Test comparing encrypted with clear
    {
        let result = &a.eq(clear_b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a == clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.eq(clear_a);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a == clear_a;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.ne(clear_b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a != clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.ne(clear_a);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a != clear_a;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.le(clear_b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a <= clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.lt(clear_b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a < clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.ge(clear_b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a >= clear_b;
        assert_eq!(decrypted_result, clear_result);

        let result = &a.gt(clear_b);
        let decrypted_result = result.decrypt(cks);
        let clear_result = clear_a > clear_b;
        assert_eq!(decrypted_result, clear_result);
    }
}

fn test_case_int32_bitwise(cks: &ClientKey) {
    let mut rng = rand::thread_rng();
    let clear_a = rng.gen::<i32>();
    let clear_b = rng.gen::<i32>();

    let a = FheInt32::try_encrypt(clear_a, cks).unwrap();
    let b = FheInt32::try_encrypt(clear_b, cks).unwrap();

    // encrypted bitwise
    {
        let c = &a | &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a | clear_b);

        let c = &a & &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a & clear_b);

        let c = &a ^ &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a ^ clear_b);

        let mut c = a.clone();
        c |= &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a | clear_b);

        let mut c = a.clone();
        c &= &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a & clear_b);

        let mut c = a.clone();
        c ^= &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a ^ clear_b);
    }

    // clear bitwise
    {
        let c = &a | b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a | clear_b);

        let c = &a & clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a & clear_b);

        let c = &a ^ clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a ^ clear_b);

        let mut c = a.clone();
        c |= clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a | clear_b);

        let mut c = a.clone();
        c &= clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a & clear_b);

        let mut c = a;
        c ^= clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a ^ clear_b);
    }
}

fn test_case_int64_rotate(cks: &ClientKey) {
    let mut rng = thread_rng();
    let clear_a = rng.gen::<i64>();
    let clear_b = rng.gen_range(0u32..64u32);

    let a = FheInt64::try_encrypt(clear_a, cks).unwrap();
    let b = FheUint64::try_encrypt(clear_b, cks).unwrap();

    // encrypted rotate
    {
        let c = (&a).rotate_left(&b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_left(clear_b));

        let c = (&a).rotate_right(&b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_right(clear_b));

        let mut c = a.clone();
        c.rotate_right_assign(&b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_right(clear_b));

        let mut c = a.clone();
        c.rotate_left_assign(&b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_left(clear_b));
    }

    // clear rotate
    {
        let c = (&a).rotate_left(clear_b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_left(clear_b));

        let c = (&a).rotate_right(clear_b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_right(clear_b));

        let mut c = a.clone();
        c.rotate_right_assign(clear_b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_right(clear_b));

        let mut c = a;
        c.rotate_left_assign(clear_b);
        let decrypted: i64 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a.rotate_left(clear_b));
    }
}

fn test_case_int32_div_rem(cks: &ClientKey) {
    let mut rng = rand::thread_rng();
    let clear_a = rng.gen::<i32>();
    let clear_b = loop {
        let value = rng.gen::<i32>();
        if value != 0 {
            break value;
        }
    };

    let a = FheInt32::try_encrypt(clear_a, cks).unwrap();
    let b = FheInt32::try_encrypt(clear_b, cks).unwrap();

    // encrypted div/rem
    {
        let c = &a / &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a / clear_b);

        let c = &a % &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a % clear_b);

        let (q, r) = (&a).div_rem(&b);
        let decrypted_q: i32 = q.decrypt(cks);
        let decrypted_r: i32 = r.decrypt(cks);
        assert_eq!(decrypted_q, clear_a / clear_b);
        assert_eq!(decrypted_r, clear_a % clear_b);

        let mut c = a.clone();
        c /= &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a / clear_b);

        let mut c = a.clone();
        c %= &b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a % clear_b);
    }

    // clear div/rem
    {
        let c = &a / clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a / clear_b);

        let c = &a % clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a % clear_b);

        let (q, r) = (&a).div_rem(clear_b);
        let decrypted_q: i32 = q.decrypt(cks);
        let decrypted_r: i32 = r.decrypt(cks);
        assert_eq!(decrypted_q, clear_a / clear_b);
        assert_eq!(decrypted_r, clear_a % clear_b);

        let mut c = a.clone();
        c /= clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a / clear_b);

        let mut c = a;
        c %= clear_b;
        let decrypted: i32 = c.decrypt(cks);
        assert_eq!(decrypted, clear_a % clear_b);
    }
}

fn test_case_integer_casting(cks: &ClientKey) {
    let mut rng = rand::thread_rng();

    // Ensure casting works for both negative and positive values
    for clear in [rng.gen_range(i16::MIN..0), rng.gen_range(0..=i16::MAX)] {
        // Downcasting then Upcasting
        {
            let a = FheInt16::encrypt(clear, cks);

            // Downcasting
            let a: FheInt8 = a.cast_into();
            let da: i8 = a.decrypt(cks);
            assert_eq!(da, clear as i8);

            // Upcasting
            let a: FheInt32 = a.cast_into();
            let da: i32 = a.decrypt(cks);
            assert_eq!(da, (clear as i8) as i32);
        }

        // Upcasting then Downcasting
        {
            let a = FheInt16::encrypt(clear, cks);

            // Upcasting
            let a = FheInt32::cast_from(a);
            let da: i32 = a.decrypt(cks);
            assert_eq!(da, clear as i32);

            // Downcasting
            let a = FheInt8::cast_from(a);
            let da: i8 = a.decrypt(cks);
            assert_eq!(da, (clear as i32) as i8);
        }

        // Casting to self, it not useful but is supported
        {
            let a = FheInt16::encrypt(clear, cks);
            let a = FheInt16::cast_from(a);
            let da: i16 = a.decrypt(cks);
            assert_eq!(da, clear);
        }

        // Casting to a smaller unsigned type, then casting to bigger signed type
        {
            let a = FheInt16::encrypt(clear, cks);

            // Downcasting to un
            let a: FheUint8 = a.cast_into();
            let da: u8 = a.decrypt(cks);
            assert_eq!(da, clear as u8);

            // Upcasting
            let a: FheInt32 = a.cast_into();
            let da: i32 = a.decrypt(cks);
            assert_eq!(da, (clear as u8) as i32);
        }

        // Casting to a bigger unsigned type, then casting to smaller signed type
        {
            let a = FheInt16::encrypt(clear, cks);

            // Downcasting to un
            let a: FheUint64 = a.cast_into();
            let da: u64 = a.decrypt(cks);
            assert_eq!(da, clear as u64);

            // Upcasting
            let a: FheInt32 = a.cast_into();
            let da: i32 = a.decrypt(cks);
            assert_eq!(da, (clear as u64) as i32);
        }
    }
}

fn test_case_if_then_else(cks: &ClientKey) {
    let mut rng = rand::thread_rng();

    let clear_a = rng.gen::<i8>();
    let clear_b = rng.gen::<i8>();

    let a = FheInt8::encrypt(clear_a, cks);
    let b = FheInt8::encrypt(clear_b, cks);

    let result = a.le(&b).if_then_else(&a, &b);
    let decrypted_result: i8 = result.decrypt(cks);
    assert_eq!(
        decrypted_result,
        if clear_a <= clear_b { clear_a } else { clear_b }
    );

    let result = a.le(&b).if_then_else(&b, &a);
    let decrypted_result: i8 = result.decrypt(cks);
    assert_eq!(
        decrypted_result,
        if clear_a <= clear_b { clear_b } else { clear_a }
    );
}

fn test_case_flip(client_key: &ClientKey) {
    let clear_a = rand::random::<i32>();
    let clear_b = rand::random::<i32>();

    let a = FheInt32::encrypt(clear_a, client_key);
    let b = FheInt32::encrypt(clear_b, client_key);

    let c = FheBool::encrypt(true, client_key);
    let (ra, rb) = c.flip(&a, &b);
    let decrypted_a: i32 = ra.decrypt(client_key);
    let decrypted_b: i32 = rb.decrypt(client_key);
    assert_eq!((decrypted_a, decrypted_b), (clear_b, clear_a));

    let c = FheBool::encrypt(false, client_key);

    let (ra, rb) = c.flip(&a, &b);
    let decrypted_a: i32 = ra.decrypt(client_key);
    let decrypted_b: i32 = rb.decrypt(client_key);
    assert_eq!((decrypted_a, decrypted_b), (clear_a, clear_b));
}

fn test_case_scalar_flip(client_key: &ClientKey) {
    let clear_a = rand::random::<i32>();
    let clear_b = rand::random::<i32>();

    let a = FheInt32::encrypt(clear_a, client_key);
    let b = FheInt32::encrypt(clear_b, client_key);

    let c = FheBool::encrypt(true, client_key);
    let (ra, rb) = c.flip(&a, clear_b);
    let decrypted_a: i32 = ra.decrypt(client_key);
    let decrypted_b: i32 = rb.decrypt(client_key);
    assert_eq!((decrypted_a, decrypted_b), (clear_b, clear_a));

    let c = FheBool::encrypt(false, client_key);
    let (ra, rb) = c.flip(clear_a, &b);
    let decrypted_a: i32 = ra.decrypt(client_key);
    let decrypted_b: i32 = rb.decrypt(client_key);
    assert_eq!((decrypted_a, decrypted_b), (clear_a, clear_b));
}

fn test_case_abs(cks: &ClientKey) {
    let mut rng = rand::thread_rng();

    for clear in [rng.gen_range(i64::MIN..0), rng.gen_range(0..=i64::MAX)] {
        let a = FheInt64::encrypt(clear, cks);
        let abs_a = a.abs();
        let decrypted_result: i64 = abs_a.decrypt(cks);
        assert_eq!(decrypted_result, clear.abs());
    }
}

fn test_case_integer_compress_decompress(cks: &ClientKey) {
    let a = FheInt8::try_encrypt(-83i8, cks).unwrap();

    let clear: i8 = a.compress().decompress().decrypt(cks);

    assert_eq!(clear, -83i8);
}

fn test_case_leading_trailing_zeros_ones(cks: &ClientKey) {
    let mut rng = thread_rng();
    for _ in 0..5 {
        let clear_a = rng.gen::<i32>();
        let a = FheInt32::try_encrypt(clear_a, cks).unwrap();

        let leading_zeros: u32 = a.leading_zeros().decrypt(cks);
        assert_eq!(leading_zeros, clear_a.leading_zeros());

        let leading_ones: u32 = a.leading_ones().decrypt(cks);
        assert_eq!(leading_ones, clear_a.leading_ones());

        let trailing_zeros: u32 = a.trailing_zeros().decrypt(cks);
        assert_eq!(trailing_zeros, clear_a.trailing_zeros());

        let trailing_ones: u32 = a.trailing_ones().decrypt(cks);
        assert_eq!(trailing_ones, clear_a.trailing_ones());
    }
}

fn test_case_count_zeros_ones(cks: &ClientKey) {
    let mut rng = thread_rng();
    let random_values: Vec<i32> = (0..5).map(|_| rng.gen()).collect();
    for clear_a in [0, -1, i32::MIN, i32::MAX].into_iter().chain(random_values) {
        let a = FheInt32::try_encrypt(clear_a, cks).unwrap();

        let count_ones: u32 = a.count_ones().decrypt(cks);
        assert_eq!(count_ones, clear_a.count_ones());

        let count_zeros: u32 = a.count_zeros().decrypt(cks);
        assert_eq!(count_zeros, clear_a.count_zeros());
    }
}

fn test_case_ilog2(cks: &ClientKey) {
    let mut rng = thread_rng();
    for _ in 0..5 {
        let clear_a = rng.gen_range(1..=i32::MAX);
        let a = FheInt32::try_encrypt(clear_a, cks).unwrap();

        let ilog2: u32 = a.ilog2().decrypt(cks);
        assert_eq!(ilog2, clear_a.ilog2());

        let (ilog2, is_ok) = a.checked_ilog2();
        let ilog2: u32 = ilog2.decrypt(cks);
        let is_ok = is_ok.decrypt(cks);
        assert!(is_ok);
        assert_eq!(ilog2, clear_a.ilog2());
    }

    for _ in 0..5 {
        let a = FheInt32::try_encrypt(rng.gen_range(i32::MIN..=0), cks).unwrap();

        let (_ilog2, is_ok) = a.checked_ilog2();
        let is_ok = is_ok.decrypt(cks);
        assert!(!is_ok);
    }
}

fn test_case_min_max(cks: &ClientKey) {
    let mut rng = rand::thread_rng();
    let a_val: i8 = rng.gen();
    let b_val: i8 = rng.gen();

    let a = FheInt8::encrypt(a_val, cks);
    let b = FheInt8::encrypt(b_val, cks);

    // Test by-reference operations
    let encrypted_min = a.min(&b);
    let encrypted_max = a.max(&b);
    let decrypted_min: i8 = encrypted_min.decrypt(cks);
    let decrypted_max: i8 = encrypted_max.decrypt(cks);
    assert_eq!(decrypted_min, a_val.min(b_val));
    assert_eq!(decrypted_max, a_val.max(b_val));

    // Test by-value operations
    let encrypted_min = a.min(b.clone());
    let encrypted_max = a.max(b);
    let decrypted_min: i8 = encrypted_min.decrypt(cks);
    let decrypted_max: i8 = encrypted_max.decrypt(cks);
    assert_eq!(decrypted_min, a_val.min(b_val));
    assert_eq!(decrypted_max, a_val.max(b_val));
}

fn test_case_fused_mul_div(cks: &ClientKey) {
    let mut rng = rand::thread_rng();

    // Widening prevents incorrect result with signed values:
    // (-200) * 200 = -40_000 which overflows i16 (min -32_768),
    // but with widening: -40_000 / 100 = -400, correct.
    {
        let input = -200i16;
        let mul = 200i16;
        let div = 100i16;
        let expected = -400i16;

        let a = FheInt16::try_encrypt(input, cks).unwrap();
        let b = FheInt16::try_encrypt(mul, cks).unwrap();

        let result = (&a).fused_mul_scalar_div(&b, div);
        let decrypted: i16 = result.decrypt(cks);
        assert_eq!(decrypted, expected);

        let result = (&a).fused_scalar_mul_scalar_div(mul, div);
        let decrypted: i16 = result.decrypt(cks);
        assert_eq!(decrypted, expected);
    }

    for _ in 0..5 {
        let clear_a: i16 = rng.gen();
        let clear_b: i16 = rng.gen();
        let clear_c: i16 = loop {
            let v: i16 = rng.gen();
            if v != 0 {
                break v;
            }
        };

        let a = FheInt16::try_encrypt(clear_a, cks).unwrap();
        let b = FheInt16::try_encrypt(clear_b, cks).unwrap();

        let expected = (i32::from(clear_a) * i32::from(clear_b) / i32::from(clear_c)) as i16;

        // encrypted * encrypted / scalar
        {
            let result = (&a).fused_mul_scalar_div(&b, clear_c);
            let decrypted: i16 = result.decrypt(cks);
            assert_eq!(decrypted, expected);
        }

        // encrypted * scalar / scalar
        {
            let result = (&a).fused_scalar_mul_scalar_div(clear_b, clear_c);
            let decrypted: i16 = result.decrypt(cks);
            assert_eq!(decrypted, expected);
        }

        // Owned variants
        {
            let result = a.fused_mul_scalar_div(b, clear_c);
            let decrypted: i16 = result.decrypt(cks);
            assert_eq!(decrypted, expected);

            // Need to encrypt again since "a" was consumed above
            let a = FheInt16::try_encrypt(clear_a, cks).unwrap();
            let result = a.fused_scalar_mul_scalar_div(clear_b, clear_c);
            let decrypted: i16 = result.decrypt(cks);
            assert_eq!(decrypted, expected);
        }
    }

    // FheInt types which do not have a clear type with the same width
    // we use the closest larger clear type, here we make sure the results
    // are as expected
    check_fused_mul_div::<FheInt4, i8, i16>(cks, 3, 127, 127);
    check_fused_mul_div::<FheInt4, i8, i16>(cks, -8, 127, 127);
    check_fused_mul_div::<FheInt4, i8, i16>(cks, 7, -128, -128);
    for _ in 0..5 {
        check_random_fused_mul_div::<FheInt4, i8, i16>(cks, &mut rng);
    }
}

/// Sign truncates `value` to the `num_bits` low bits, the signed counterpart of masking
/// with `(1 << num_bits) - 1`.
fn sign_truncate<Clear: SignedInteger>(value: Clear, num_bits: usize) -> Clear {
    let shift = Clear::BITS - num_bits;
    (value << shift) >> shift
}

fn check_random_fused_mul_div<FheType, Clear, WideClear>(
    cks: &ClientKey,
    rng: &mut dyn rand::RngCore,
) where
    FheType: FheIntegerType
        + FheTryEncrypt<Clear, ClientKey>
        + FheDecrypt<Clear>
        + FusedScalarMulScalarDiv<Clear, Output = FheType>,
    for<'a> &'a FheType: FusedScalarMulScalarDiv<Clear, Output = FheType>,
    Clear: SignedInteger,
    rand::distributions::Standard: rand::distributions::Distribution<Clear>,
    WideClear: From<Clear>
        + CastInto<Clear>
        + Mul<WideClear, Output = WideClear>
        + Div<WideClear, Output = WideClear>,
{
    let num_bits = <FheType::Id as IntegerId>::num_bits();
    let clear_a: Clear = sign_truncate(rng.gen(), num_bits);
    let clear_b: Clear = rng.gen();
    let clear_c: Clear = loop {
        let v: Clear = rng.gen();
        if v != Clear::ZERO {
            break v;
        }
    };

    check_fused_mul_div::<FheType, Clear, WideClear>(cks, clear_a, clear_b, clear_c);
}

fn check_fused_mul_div<FheType, Clear, WideClear>(
    cks: &ClientKey,
    clear_a: Clear,
    clear_b: Clear,
    clear_c: Clear,
) where
    FheType: FheIntegerType
        + FheTryEncrypt<Clear, ClientKey>
        + FheDecrypt<Clear>
        + FusedScalarMulScalarDiv<Clear, Output = FheType>,
    for<'a> &'a FheType: FusedScalarMulScalarDiv<Clear, Output = FheType>,
    Clear: SignedInteger,
    WideClear: From<Clear>
        + CastInto<Clear>
        + Mul<WideClear, Output = WideClear>
        + Div<WideClear, Output = WideClear>,
{
    let num_bits = <FheType::Id as IntegerId>::num_bits();
    assert!(num_bits < Clear::BITS);

    let expected = sign_truncate(
        ((WideClear::from(clear_a) * WideClear::from(clear_b)) / WideClear::from(clear_c))
            .cast_into(),
        num_bits,
    );

    let a = FheType::try_encrypt(clear_a, cks).unwrap();
    // encrypted * scalar / scalar
    {
        let result = (&a).fused_scalar_mul_scalar_div(clear_b, clear_c);
        let decrypted: Clear = result.decrypt(cks);
        assert_eq!(decrypted, expected);
    }

    // Owned variants
    {
        let result = a.fused_scalar_mul_scalar_div(clear_b, clear_c);
        let decrypted: Clear = result.decrypt(cks);
        assert_eq!(decrypted, expected);
    }
}

/// Non regression test of shift/rotate by a clear amount too wide for a u64 (or for the u32 the
/// GPU backend takes), which used to be truncated to its low bits.
///
/// The integer tests cover these amounts, this checks every operator passes them through.
fn test_case_scalar_shift_rotate_large_amount(cks: &ClientKey) {
    // On a width that is a power of two, rotating by the low bits of these amounts gives the
    // same result as rotating by the full amount: 160 is the only width that is not one
    let num_bits = FheInt160::num_bits() as u32;
    let bit = |i: u32| I256::ONE << i;
    // Bit 159 is the sign bit of the 160 bits: as an I256, setting it means subtracting 2¹⁵⁹.
    // A negative value tells an overshift right (-1) from a shift right by 3, bits at both ends
    // make rotations in both directions wrap some of them around
    let clear = bit(0) + bit(2) - bit(159);
    let a = FheInt160::encrypt(clear, cks);

    // Overshifts, while its low 64 bits read as a shift by 3
    let amount = (1u128 << 64) + 3;

    let (expected_left, expected_right) = if legacy_overshift_applies() {
        // (2^64 + 3) mod 160 = 99. Bit 159 shifts out on the left.
        (I256::from(5i64) << 99u32, clear >> 99u32)
    } else {
        (I256::ZERO, I256::from(-1i64))
    };
    let shifted_left: I256 = (&a << amount).decrypt(cks);
    assert_eq!(shifted_left, expected_left);
    let mut b = a.clone();
    b <<= amount;
    let shifted_left: I256 = b.decrypt(cks);
    assert_eq!(shifted_left, expected_left);

    let shifted_right: I256 = (&a >> amount).decrypt(cks);
    assert_eq!(shifted_right, expected_right);
    let mut b = a.clone();
    b >>= amount;
    let shifted_right: I256 = b.decrypt(cks);
    assert_eq!(shifted_right, expected_right);

    // Its low 64 bits give a rotation by 0
    let amount = 1u128 << 64;
    let expected_left = rotate_left_i256(clear, U256::from(amount), num_bits);
    let expected_right = rotate_right_i256(clear, U256::from(amount), num_bits);

    let rotated_left: I256 = (&a).rotate_left(amount).decrypt(cks);
    assert_eq!(rotated_left, expected_left);
    let mut b = a.clone();
    b.rotate_left_assign(amount);
    let rotated_left: I256 = b.decrypt(cks);
    assert_eq!(rotated_left, expected_left);

    let rotated_right: I256 = (&a).rotate_right(amount).decrypt(cks);
    assert_eq!(rotated_right, expected_right);
    let mut b = a.clone();
    b.rotate_right_assign(amount);
    let rotated_right: I256 = b.decrypt(cks);
    assert_eq!(rotated_right, expected_right);

    // 2³² ≡ 2⁶⁴ (mod 160), while its low 32 bits give a rotation by 0
    let amount = 1u64 << 32;

    let rotated_left: I256 = (&a).rotate_left(amount).decrypt(cks);
    assert_eq!(rotated_left, expected_left);
    let rotated_right: I256 = (&a).rotate_right(amount).decrypt(cks);
    assert_eq!(rotated_right, expected_right);
}

/// Clear model of the rotation of a `num_bits` bits value: rotates its two's complement bits
fn rotate_left_i256(value: I256, amount: U256, num_bits: u32) -> I256 {
    i256_from_twos_complement(
        rotate_left_u256(U256::cast_from(value), amount, num_bits),
        num_bits,
    )
}

/// Clear model of the rotation of a `num_bits` bits value: rotates its two's complement bits
fn rotate_right_i256(value: I256, amount: U256, num_bits: u32) -> I256 {
    i256_from_twos_complement(
        rotate_right_u256(U256::cast_from(value), amount, num_bits),
        num_bits,
    )
}

/// Reads the low `num_bits` bits of `value` as a two's complement integer
fn i256_from_twos_complement(value: U256, num_bits: u32) -> I256 {
    let unused_bits = U256::BITS - num_bits;
    I256::cast_from(value << unused_bits) >> unused_bits
}

/// The clear amount's type can be a big int, wider than any primitive integer:
/// The reduction of a rotation amount must be done in that type
///
/// e.g `FheInt160` accepts a `U256` amount, and as 160 is not a power of two,
/// reducing only the low 64 bits gives a different rotation
fn test_case_scalar_shift_rotate_big_int_amount_type(cks: &ClientKey) {
    let num_bits = FheInt160::num_bits() as u32;
    let bit = |i: u32| I256::ONE << i;
    // Bits at both ends, so that rotations wrap some of them around.
    // Bit 159 is the sign bit of the 160 bits: as an I256, setting it means subtracting 2¹⁵⁹
    let clear = bit(0) + bit(2) - bit(159);
    let a = FheInt160::encrypt(clear, cks);

    // Uses the top limb, while the low limb alone reads as a shift by 3
    let amount = (U256::ONE << 255u32) + U256::from(3u64);

    let (expected_left, expected_right) = if legacy_overshift_applies() {
        // (2^255 + 3) mod 160 = 131. Bit 159 shifts out on the left.
        (I256::from(5i64) << 131u32, clear >> 131u32)
    } else {
        (I256::ZERO, I256::from(-1i64))
    };
    let shifted_left: I256 = (&a << amount).decrypt(cks);
    assert_eq!(shifted_left, expected_left);

    let shifted_right: I256 = (&a >> amount).decrypt(cks);
    assert_eq!(shifted_right, expected_right);

    let rotated_left: I256 = (&a).rotate_left(amount).decrypt(cks);
    assert_eq!(
        rotated_left,
        rotate_left_i256(clear, amount, num_bits),
        "rotate left by 2²⁵⁵ + 3 should rotate by (2²⁵⁵ + 3) mod {num_bits}"
    );

    let rotated_right: I256 = (&a).rotate_right(amount).decrypt(cks);
    assert_eq!(
        rotated_right,
        rotate_right_i256(clear, amount, num_bits),
        "rotate right by 2²⁵⁵ + 3 should rotate by (2²⁵⁵ + 3) mod {num_bits}"
    );
}
