use super::*;
use crate::core_crypto::commons::test_tools::{modular_distance, new_random_generator};
use aligned_vec::{avec, ABox, AVec};
use dyn_stack::PodBuffer;

fn test_roundtrip<Scalar: UnsignedTorus>() {
    let mut generator = new_random_generator();
    // SIMD versions need size >= 32 in case of AVX512
    for size_log in 5..=14 {
        let size = 1_usize << size_log;

        let fft = Fft::new(PolynomialSize(size));
        let fft = fft.as_view();

        let mut poly = Polynomial::from_container(avec![Scalar::ZERO; size].into_boxed_slice());
        let mut roundtrip =
            Polynomial::from_container(avec![Scalar::ZERO; size].into_boxed_slice());
        let mut fourier = FourierPolynomial {
            data: avec![c64::default(); size / 2].into_boxed_slice(),
        };

        for x in poly.as_mut().iter_mut() {
            *x = generator.random_uniform();
        }

        let mut mem =
            PodBuffer::try_new(fft.forward_scratch().and(fft.backward_scratch())).unwrap();
        let stack = PodStack::new(&mut mem);

        // Simple roundtrip
        fft.forward_as_torus(fourier.as_mut_view(), poly.as_view(), stack);
        fft.backward_as_torus(roundtrip.as_mut_view(), fourier.as_view(), stack);

        for (expected, actual) in izip_eq!(poly.as_ref().iter(), roundtrip.as_ref().iter()) {
            if Scalar::BITS == 32 {
                assert_eq!(modular_distance(*expected, *actual), Scalar::ZERO);
            } else {
                assert!(modular_distance(*expected, *actual) < (Scalar::ONE << (64 - 50)));
            }
        }

        // Simple add roundtrip
        // Need to zero out the buffer to have a correct result as we will be adding the result
        roundtrip.as_mut().fill(Scalar::ZERO);
        fft.forward_as_torus(fourier.as_mut_view(), poly.as_view(), stack);
        fft.add_backward_as_torus(roundtrip.as_mut_view(), fourier.as_view(), stack);

        for (expected, actual) in izip_eq!(poly.as_ref().iter(), roundtrip.as_ref().iter()) {
            if Scalar::BITS == 32 {
                assert_eq!(modular_distance(*expected, *actual), Scalar::ZERO);
            } else {
                assert!(modular_distance(*expected, *actual) < (Scalar::ONE << (64 - 50)));
            }
        }

        // Forward, then add backward in place
        // Need to zero out the buffer to have a correct result as we will be adding the result
        roundtrip.as_mut().fill(Scalar::ZERO);
        fft.forward_as_torus(fourier.as_mut_view(), poly.as_view(), stack);
        fft.add_backward_in_place_as_torus(roundtrip.as_mut_view(), fourier.as_mut_view(), stack);

        for (expected, actual) in izip_eq!(poly.as_ref().iter(), roundtrip.as_ref().iter()) {
            if Scalar::BITS == 32 {
                assert_eq!(modular_distance(*expected, *actual), Scalar::ZERO);
            } else {
                assert!(modular_distance(*expected, *actual) < (Scalar::ONE << (64 - 50)));
            }
        }
    }
}

fn test_product<Scalar: UnsignedTorus>() {
    fn convolution_naive<Scalar: UnsignedTorus>(
        out: &mut [Scalar],
        lhs: &[Scalar],
        rhs: &[Scalar],
    ) {
        assert_eq!(out.len(), lhs.len());
        assert_eq!(out.len(), rhs.len());
        let n = out.len();
        let mut full_prod = vec![Scalar::ZERO; 2 * n];
        for i in 0..n {
            for j in 0..n {
                full_prod[i + j] = full_prod[i + j].wrapping_add(lhs[i].wrapping_mul(rhs[j]));
            }
        }
        for i in 0..n {
            out[i] = full_prod[i].wrapping_sub(full_prod[i + n]);
        }
    }

    let mut generator = new_random_generator();
    // SIMD versions need size >= 32 in case of AVX512
    for size_log in 5..=14 {
        for _ in 0..100 {
            let size = 1_usize << size_log;

            let fft = Fft::new(PolynomialSize(size));
            let fft = fft.as_view();

            let mut poly0 =
                Polynomial::from_container(avec![Scalar::ZERO; size].into_boxed_slice());
            let mut poly1 =
                Polynomial::from_container(avec![Scalar::ZERO; size].into_boxed_slice());

            let mut convolution_from_fft =
                Polynomial::from_container(avec![Scalar::ZERO; size].into_boxed_slice());
            let mut convolution_from_naive =
                Polynomial::from_container(avec![Scalar::ZERO; size].into_boxed_slice());

            let mut fourier0 = FourierPolynomial {
                data: avec![c64::default(); size / 2].into_boxed_slice(),
            };
            let mut fourier1 = FourierPolynomial {
                data: avec![c64::default(); size / 2 ].into_boxed_slice(),
            };

            let integer_magnitude = 16;
            for (x, y) in izip_eq!(poly0.as_mut().iter_mut(), poly1.as_mut().iter_mut()) {
                *x = generator.random_uniform();
                *y = generator.random_uniform();
                *y >>= Scalar::BITS - integer_magnitude;
            }

            let mut mem =
                PodBuffer::try_new(fft.forward_scratch().and(fft.backward_scratch())).unwrap();
            let stack = PodStack::new(&mut mem);

            fft.forward_as_torus(fourier0.as_mut_view(), poly0.as_view(), stack);
            fft.forward_as_integer(fourier1.as_mut_view(), poly1.as_view(), stack);

            for (f0, f1) in izip_eq!(&mut *fourier0.data, &*fourier1.data) {
                *f0 *= *f1;
            }

            convolution_naive(
                convolution_from_naive.as_mut(),
                poly0.as_ref(),
                poly1.as_ref(),
            );

            // Simple backward
            fft.backward_as_torus(
                convolution_from_fft.as_mut_view(),
                fourier0.as_view(),
                stack,
            );

            for (expected, actual) in izip_eq!(
                convolution_from_naive.as_ref().iter(),
                convolution_from_fft.as_ref().iter()
            ) {
                let threshold =
                    Scalar::ONE << (Scalar::BITS.saturating_sub(52 - integer_magnitude - size_log));
                let abs_diff = modular_distance(*expected, *actual);
                assert!(
                    abs_diff <= threshold,
                    "abs_diff: {abs_diff}, threshold: {threshold}",
                );
            }

            // Simple add backward
            // Need to zero out the buffer to have a correct result as we will be adding the result
            convolution_from_fft.as_mut().fill(Scalar::ZERO);
            fft.add_backward_as_torus(
                convolution_from_fft.as_mut_view(),
                fourier0.as_view(),
                stack,
            );

            for (expected, actual) in izip_eq!(
                convolution_from_naive.as_ref().iter(),
                convolution_from_fft.as_ref().iter()
            ) {
                let threshold =
                    Scalar::ONE << (Scalar::BITS.saturating_sub(52 - integer_magnitude - size_log));
                let abs_diff = modular_distance(*expected, *actual);
                assert!(
                    abs_diff <= threshold,
                    "abs_diff: {abs_diff}, threshold: {threshold}",
                );
            }

            // In place backward then add to output buffer
            // Need to zero out the buffer to have a correct result as we will be adding the result
            // Here fourier0 still contains the proper fourier transform, this call will overwrite
            // it
            convolution_from_fft.as_mut().fill(Scalar::ZERO);
            fft.add_backward_in_place_as_torus(
                convolution_from_fft.as_mut_view(),
                fourier0.as_mut_view(),
                stack,
            );

            for (expected, actual) in izip_eq!(
                convolution_from_naive.as_ref().iter(),
                convolution_from_fft.as_ref().iter()
            ) {
                let threshold =
                    Scalar::ONE << (Scalar::BITS.saturating_sub(52 - integer_magnitude - size_log));
                let abs_diff = modular_distance(*expected, *actual);
                assert!(
                    abs_diff <= threshold,
                    "abs_diff: {abs_diff}, threshold: {threshold}",
                );
            }
        }
    }
}

#[test]
fn test_product_u32() {
    test_product::<u32>();
}

#[test]
fn test_product_u64() {
    test_product::<u64>();
}

#[test]
fn test_roundtrip_u32() {
    test_roundtrip::<u32>();
}
#[test]
fn test_roundtrip_u64() {
    test_roundtrip::<u64>();
}

#[test]
fn f64_to_i64_bit_twiddles() {
    for x in [
        0.0,
        -0.0,
        37.1242161_f64,
        -37.1242161_f64,
        0.1,
        -0.1,
        1.0,
        -1.0,
        0.9,
        -0.9,
        2.0,
        -2.0,
        1e-310,
        -1e-310,
        2.0_f64.powi(62),
        -(2.0_f64.powi(62)),
        1.1 * 2.0_f64.powi(62),
        1.1 * -(2.0_f64.powi(62)),
        -(2.0_f64.powi(63)),
    ] {
        // this test checks the correctness of converting from f64 to i64 by manipulating the bits
        // of the ieee754 representation of the floating point values.
        //
        // if the value is not representable as an i64, the result is unspecified.
        //
        // https://en.wikipedia.org/wiki/Double-precision_floating-point_format
        let bits = x.to_bits();
        let implicit_mantissa = bits & 0xFFFFFFFFFFFFF;
        let explicit_mantissa = implicit_mantissa | 0x10000000000000;
        let biased_exp = ((bits >> 52) & 0x7FF) as i64;
        let sign = bits >> 63;

        let explicit_mantissa_lshift = explicit_mantissa << 11;

        // equivalent to:
        //
        // let exp = biased_exp - 1023;
        // let explicit_mantissa_shift = explicit_mantissa_lshift >> (63 - exp.max(0));
        let right_shift_amount = (1086 - biased_exp) as u64;

        let explicit_mantissa_shift = if right_shift_amount < 64 {
            explicit_mantissa_lshift >> right_shift_amount
        } else {
            0
        };

        let value = if sign == 0 {
            explicit_mantissa_shift as i64
        } else {
            (explicit_mantissa_shift as i64).wrapping_neg()
        };

        let value = if biased_exp == 0 { 0 } else { value };
        assert_eq!(value, x as i64);
    }
}

#[test]
fn fourier_polynomial_list_serde_roundtrip() {
    let polynomial_size = PolynomialSize(1024);
    let chunk_count = 3;
    let data: ABox<[c64]> = AVec::<c64>::from_iter(
        0,
        (0..polynomial_size.to_fourier_polynomial_size().0 * chunk_count)
            .map(|i| c64::new(i as f64, -(i as f64))),
    )
    .into_boxed_slice();
    let list = FourierPolynomialList {
        data,
        polynomial_size,
    };

    let bytes = bincode::serialize(&list).unwrap();
    let deserialized: FourierPolynomialList<ABox<[c64]>> = bincode::deserialize(&bytes).unwrap();

    assert_eq!(deserialized.polynomial_size, list.polynomial_size);
    assert_eq!(deserialized.data, list.data);
}

#[test]
fn fourier_polynomial_list_deserialize_rejects_invalid_header() {
    // Serialized header of a FourierPolynomialList: sequence length, polynomial size, chunk count
    let header = |polynomial_size: usize, chunk_count: usize| {
        bincode::serialize(&(
            chunk_count.saturating_add(2) as u64,
            polynomial_size as u64,
            chunk_count as u64,
        ))
        .unwrap()
    };

    for (polynomial_size, chunk_count) in [
        // odd
        (3, 0),
        (3, 1),
        // not a power of 2
        (0, 1),
        (6, 1),
        // too large
        (1 << 21, 1),
        // overflowing and/or larger than the serialized data
        (1024, usize::MAX),
    ] {
        let bytes = header(polynomial_size, chunk_count);
        assert!(
            bincode::deserialize::<FourierPolynomialList<ABox<[c64]>>>(&bytes).is_err(),
            "polynomial_size: {polynomial_size}, chunk_count: {chunk_count}"
        );
    }
}
