//! The passes of the fused CMux with AVX2 and FMA ([`V3`]) or AVX-512 ([`V4`]).

use super::{FusedCmux, Input, OneLevelDecomposition, Rotation, LANES};
use crate::core_crypto::commons::utils::izip_eq;
use crate::core_crypto::entities::Polynomial;
use crate::core_crypto::fft_impl::fft64::math::fft::{FftView, TwistiesView};
use crate::core_crypto::fft_impl::fft64::math::polynomial::FourierPolynomialMutView;
use aligned_vec::CACHELINE_ALIGN;
use bytemuck::Pod;
use core::arch::x86_64::*;
use dyn_stack::PodStack;
use pulp::x86::V3;
#[cfg(feature = "avx512")]
use pulp::x86::V4;
use pulp::NullaryFnOnce;
use tfhe_fft::c64;

/// The bits of `2^52` as an `f64`. Plus an integer `v <= 2^52`, they are the bits of `2^52 + v`:
/// below `2^52`, `v` fills the mantissa; `2^52` carries into the exponent, which makes `2^53`.
const TWO_POW_52_BITS: i64 = 0x4330_0000_0000_0000;

/// 8 `f64` and the operations of the passes on them, with the instructions of `Self`.
pub(super) trait Lanes: Copy {
    /// 8 `f64` in registers.
    type F64s: Pod;

    /// Run `op` with the instructions of `Self` enabled.
    fn vectorize<Op: NullaryFnOnce>(self, op: Op) -> Op::Output;

    #[inline(always)]
    fn load(self, x: [f64; LANES]) -> Self::F64s {
        pulp::cast(x)
    }

    fn mul(self, a: Self::F64s, b: Self::F64s) -> Self::F64s;

    /// `a * b + c`, rounded once.
    fn mul_add(self, a: Self::F64s, b: Self::F64s, c: Self::F64s) -> Self::F64s;

    /// `a * b - c`, rounded once.
    fn mul_sub(self, a: Self::F64s, b: Self::F64s, c: Self::F64s) -> Self::F64s;

    /// 8 points from their real parts and their imaginary parts.
    fn interleave(self, re: Self::F64s, im: Self::F64s) -> [c64; LANES];

    /// The real parts and the imaginary parts of 8 points, the points in an order of the
    /// implementation's choosing, which [`Lanes::join`] undoes. The product only combines values
    /// of the same lane, so it needs them in the same order, not in order.
    fn split(self, points: [c64; LANES]) -> (Self::F64s, Self::F64s);

    /// The inverse of [`Lanes::split`].
    fn join(self, re: Self::F64s, im: Self::F64s) -> [c64; LANES];

    /// The one-level signed digits of `rotated - original` as `f64`, `rotated` first negated where
    /// `negation` is all ones.
    ///
    /// The digit of a word `x` is the multiple of the unit `u = 2^(64 - base_log)` closest to `x`,
    /// half-way words rounded up, as an integer of `[-B/2, B/2]`. `-B/2` and `B/2` are the same
    /// digit modulo `B`: as [`SignedDecomposer`], the digit is `-B/2` for `x < 2^63` and `B/2`
    /// above.
    ///
    /// `v = (x + 2^63 + u/2) >> (64 - base_log)` is the digit plus `B/2`, in `[0, B)`, with `-B/2`
    /// for all the words of `[2^63 - u/2, 2^63 + u/2)`: there `v = 0`, which becomes `B` for the
    /// words above `2^63`. `v` is converted to `f64` exactly, as the bits of `2^52` plus `v`, minus
    /// `2^52`.
    ///
    /// [`SignedDecomposer`]: crate::core_crypto::commons::math::decomposition::SignedDecomposer
    fn digits(
        self,
        rotated: [u64; LANES],
        original: [u64; LANES],
        negation: u64,
        decomposition: OneLevelDecomposition,
    ) -> Self::F64s;

    /// 8 points `(re + i im) (w_re + i w_im)`, with the operations of
    /// [`FftView::forward_as_integer`]'s conversion.
    #[inline(always)]
    fn twist(
        self,
        re: Self::F64s,
        im: Self::F64s,
        w_re: [f64; LANES],
        w_im: [f64; LANES],
    ) -> [c64; LANES] {
        let (w_re, w_im) = (self.load(w_re), self.load(w_im));
        let out_re = self.mul_sub(re, w_re, self.mul(im, w_im));
        let out_im = self.mul_add(re, w_im, self.mul(im, w_re));
        self.interleave(out_re, out_im)
    }
}

impl Lanes for V3 {
    type F64s = [__m256d; 2];

    #[inline(always)]
    fn vectorize<Op: NullaryFnOnce>(self, op: Op) -> Op::Output {
        Self::vectorize(self, op)
    }

    #[inline(always)]
    fn mul(self, a: Self::F64s, b: Self::F64s) -> Self::F64s {
        let avx = self.avx;
        [avx._mm256_mul_pd(a[0], b[0]), avx._mm256_mul_pd(a[1], b[1])]
    }

    #[inline(always)]
    fn mul_add(self, a: Self::F64s, b: Self::F64s, c: Self::F64s) -> Self::F64s {
        let fma = self.fma;
        [
            fma._mm256_fmadd_pd(a[0], b[0], c[0]),
            fma._mm256_fmadd_pd(a[1], b[1], c[1]),
        ]
    }

    #[inline(always)]
    fn mul_sub(self, a: Self::F64s, b: Self::F64s, c: Self::F64s) -> Self::F64s {
        let fma = self.fma;
        [
            fma._mm256_fmsub_pd(a[0], b[0], c[0]),
            fma._mm256_fmsub_pd(a[1], b[1], c[1]),
        ]
    }

    #[inline(always)]
    fn interleave(self, re: Self::F64s, im: Self::F64s) -> [c64; LANES] {
        let avx = self.avx;
        // re0 im0 re2 im2, then re1 im1 re3 im3
        let lo0 = avx._mm256_unpacklo_pd(re[0], im[0]);
        let hi0 = avx._mm256_unpackhi_pd(re[0], im[0]);
        let lo1 = avx._mm256_unpacklo_pd(re[1], im[1]);
        let hi1 = avx._mm256_unpackhi_pd(re[1], im[1]);
        pulp::cast([
            avx._mm256_permute2f128_pd::<0b0010_0000>(lo0, hi0),
            avx._mm256_permute2f128_pd::<0b0011_0001>(lo0, hi0),
            avx._mm256_permute2f128_pd::<0b0010_0000>(lo1, hi1),
            avx._mm256_permute2f128_pd::<0b0011_0001>(lo1, hi1),
        ])
    }

    #[inline(always)]
    fn split(self, points: [c64; LANES]) -> (Self::F64s, Self::F64s) {
        let avx = self.avx;
        let [p0, p1, p2, p3]: [__m256d; 4] = pulp::cast(points);
        // re0 re2 re1 re3 and im0 im2 im1 im3, then the same for points 4 to 7
        (
            [
                avx._mm256_unpacklo_pd(p0, p1),
                avx._mm256_unpacklo_pd(p2, p3),
            ],
            [
                avx._mm256_unpackhi_pd(p0, p1),
                avx._mm256_unpackhi_pd(p2, p3),
            ],
        )
    }

    #[inline(always)]
    fn join(self, re: Self::F64s, im: Self::F64s) -> [c64; LANES] {
        let avx = self.avx;
        pulp::cast([
            avx._mm256_unpacklo_pd(re[0], im[0]),
            avx._mm256_unpackhi_pd(re[0], im[0]),
            avx._mm256_unpacklo_pd(re[1], im[1]),
            avx._mm256_unpackhi_pd(re[1], im[1]),
        ])
    }

    #[inline(always)]
    fn digits(
        self,
        rotated: [u64; LANES],
        original: [u64; LANES],
        negation: u64,
        decomposition: OneLevelDecomposition,
    ) -> Self::F64s {
        let rotated: [__m256i; 2] = pulp::cast(rotated);
        let original: [__m256i; 2] = pulp::cast(original);
        [
            digits_v3(self, rotated[0], original[0], negation, decomposition),
            digits_v3(self, rotated[1], original[1], negation, decomposition),
        ]
    }
}

/// [`Lanes::digits`] on 4 words.
#[inline(always)]
fn digits_v3(
    simd: V3,
    rotated: __m256i,
    original: __m256i,
    negation: u64,
    decomposition: OneLevelDecomposition,
) -> __m256d {
    let (avx, avx2) = (simd.avx, simd.avx2);
    let negation = avx._mm256_set1_epi64x(negation as i64);
    let rotated = avx2._mm256_sub_epi64(avx2._mm256_xor_si256(rotated, negation), negation);
    let x = avx2._mm256_sub_epi64(rotated, original);
    let shifted = avx2._mm256_add_epi64(x, avx._mm256_set1_epi64x(decomposition.offset as i64));
    let v = avx2._mm256_srl_epi64(
        shifted,
        simd.sse2._mm_cvtsi32_si128(decomposition.shift as i32),
    );
    let zero = avx._mm256_setzero_si256();
    // all ones where the digit is B/2 rather than -B/2
    let positive_half = avx2._mm256_and_si256(
        avx2._mm256_cmpeq_epi64(v, zero),
        avx2._mm256_cmpgt_epi64(zero, x),
    );
    let v = avx2._mm256_or_si256(
        v,
        avx2._mm256_and_si256(
            positive_half,
            avx._mm256_set1_epi64x(decomposition.base as i64),
        ),
    );
    let biased = avx2._mm256_add_epi64(v, avx._mm256_set1_epi64x(TWO_POW_52_BITS));
    avx._mm256_sub_pd(
        avx._mm256_castsi256_pd(biased),
        avx._mm256_set1_pd(decomposition.bias),
    )
}

#[cfg(feature = "avx512")]
impl Lanes for V4 {
    type F64s = __m512d;

    #[inline(always)]
    fn vectorize<Op: NullaryFnOnce>(self, op: Op) -> Op::Output {
        Self::vectorize(self, op)
    }

    #[inline(always)]
    fn mul(self, a: Self::F64s, b: Self::F64s) -> Self::F64s {
        self.avx512f._mm512_mul_pd(a, b)
    }

    #[inline(always)]
    fn mul_add(self, a: Self::F64s, b: Self::F64s, c: Self::F64s) -> Self::F64s {
        self.avx512f._mm512_fmadd_pd(a, b, c)
    }

    #[inline(always)]
    fn mul_sub(self, a: Self::F64s, b: Self::F64s, c: Self::F64s) -> Self::F64s {
        self.avx512f._mm512_fmsub_pd(a, b, c)
    }

    #[inline(always)]
    fn interleave(self, re: Self::F64s, im: Self::F64s) -> [c64; LANES] {
        let avx = self.avx512f;
        // an index's bit 3 takes from `im`
        let idx0 = avx._mm512_setr_epi64(
            0b0000, 0b1000, 0b0001, 0b1001, 0b0010, 0b1010, 0b0011, 0b1011,
        );
        let idx1 = avx._mm512_setr_epi64(
            0b0100, 0b1100, 0b0101, 0b1101, 0b0110, 0b1110, 0b0111, 0b1111,
        );
        pulp::cast([
            avx._mm512_permutex2var_pd(re, idx0, im),
            avx._mm512_permutex2var_pd(re, idx1, im),
        ])
    }

    #[inline(always)]
    fn split(self, points: [c64; LANES]) -> (Self::F64s, Self::F64s) {
        let avx = self.avx512f;
        let [a, b]: [__m512d; 2] = pulp::cast(points);
        // re0 re4 re1 re5 re2 re6 re3 re7 and im0 im4 im1 im5 im2 im6 im3 im7
        (avx._mm512_unpacklo_pd(a, b), avx._mm512_unpackhi_pd(a, b))
    }

    #[inline(always)]
    fn join(self, re: Self::F64s, im: Self::F64s) -> [c64; LANES] {
        let avx = self.avx512f;
        pulp::cast([
            avx._mm512_unpacklo_pd(re, im),
            avx._mm512_unpackhi_pd(re, im),
        ])
    }

    #[inline(always)]
    fn digits(
        self,
        rotated: [u64; LANES],
        original: [u64; LANES],
        negation: u64,
        decomposition: OneLevelDecomposition,
    ) -> Self::F64s {
        let avx = self.avx512f;
        let rotated: __m512i = pulp::cast(rotated);
        let original: __m512i = pulp::cast(original);
        let negation = avx._mm512_set1_epi64(negation as i64);
        let rotated = avx._mm512_sub_epi64(avx._mm512_xor_si512(rotated, negation), negation);
        let x = avx._mm512_sub_epi64(rotated, original);
        let shifted = avx._mm512_add_epi64(x, avx._mm512_set1_epi64(decomposition.offset as i64));
        let v = avx._mm512_srl_epi64(
            shifted,
            self.sse2._mm_cvtsi32_si128(decomposition.shift as i32),
        );
        // the lanes where the digit is B/2 rather than -B/2
        let positive_half = avx._mm512_mask_cmpeq_epi64_mask(
            self.avx512dq._mm512_movepi64_mask(x),
            v,
            avx._mm512_setzero_si512(),
        );
        let v = avx._mm512_mask_mov_epi64(
            v,
            positive_half,
            avx._mm512_set1_epi64(decomposition.base as i64),
        );
        let biased = avx._mm512_add_epi64(v, avx._mm512_set1_epi64(TWO_POW_52_BITS));
        avx._mm512_sub_pd(
            avx._mm512_castsi512_pd(biased),
            avx._mm512_set1_pd(decomposition.bias),
        )
    }
}

/// Pass 1: the input of the forward FFT of the digits of `X^degree P - P`, as
/// [`FftView::forward_as_integer`] makes it from the decomposition of `X^degree P - P`: point `j`
/// is the digit of coefficient `j` plus `i` times the digit of coefficient `j + N/2`, times the
/// twisting factor `j`.
#[inline(always)]
fn convert_forward_rotated_digits<S: Lanes>(
    simd: S,
    fourier: &mut [c64],
    polynomial: &[u64],
    rotation: Rotation,
    decomposition: OneLevelDecomposition,
    twisties: TwistiesView<'_>,
) {
    let points = fourier.len();
    let polynomial_size = polynomial.len();
    debug_assert_eq!(polynomial_size, 2 * points);
    debug_assert!(points.is_multiple_of(LANES));

    let fourier = pulp::as_arrays_mut::<LANES, _>(fourier).0;
    let (low, high) = polynomial.split_at(points);
    let low = pulp::as_arrays::<LANES, _>(low).0;
    let high = pulp::as_arrays::<LANES, _>(high).0;
    let w_re = pulp::as_arrays::<LANES, _>(twisties.re()).0;
    let w_im = pulp::as_arrays::<LANES, _>(twisties.im()).0;
    let chunks = fourier.len();

    // Point j takes the coefficients j and j + N/2 of X^degree P. Over the points, one of the two
    // crosses from the coefficients that X^degree wraps around to the others, at
    // j = shift mod N/2: the 8 points around that crossing take their coefficients one at a time,
    // those before and after read both halves as runs of consecutive coefficients.
    let edge = rotation.shift % points;
    let edge_chunk = edge / LANES;
    let after_edge = if edge.is_multiple_of(LANES) {
        edge_chunk
    } else {
        let start = edge_chunk * LANES;
        let mut low_rotated = [0u64; LANES];
        let mut high_rotated = [0u64; LANES];
        for l in 0..LANES {
            low_rotated[l] = rotation.coefficient(polynomial, start + l);
            high_rotated[l] = rotation.coefficient(polynomial, start + l + points);
        }
        let re = simd.digits(low_rotated, low[edge_chunk], 0, decomposition);
        let im = simd.digits(high_rotated, high[edge_chunk], 0, decomposition);
        fourier[edge_chunk] = simd.twist(re, im, w_re[edge_chunk], w_im[edge_chunk]);
        edge_chunk + 1
    };

    for (first, last) in [(0, edge_chunk), (after_edge, chunks)] {
        if first == last {
            continue;
        }
        let len = (last - first) * LANES;
        let (low_index, low_negation) = rotation.source(first * LANES, polynomial_size);
        let (high_index, high_negation) = rotation.source(first * LANES + points, polynomial_size);
        let low_rotated = pulp::as_arrays::<LANES, _>(&polynomial[low_index..][..len]).0;
        let high_rotated = pulp::as_arrays::<LANES, _>(&polynomial[high_index..][..len]).0;
        for (out, low_rotated, low, high_rotated, high, w_re, w_im) in izip_eq!(
            &mut fourier[first..last],
            low_rotated,
            &low[first..last],
            high_rotated,
            &high[first..last],
            &w_re[first..last],
            &w_im[first..last],
        ) {
            let re = simd.digits(*low_rotated, *low, low_negation, decomposition);
            let im = simd.digits(*high_rotated, *high, high_negation, decomposition);
            *out = simd.twist(re, im, *w_re, *w_im);
        }
    }
}

/// Pass 2: the vector-matrix product of the `G` Fourier polynomials in `fourier` and the GGSW
/// level matrix `ggsw` (row `r`, the one input `r` multiplies, then polynomial `c`, the output it
/// adds to), in place.
///
/// Each point of output `c` is computed as [`update_with_fmadd`] does over the rows: the
/// product of row `0`, polynomial `c` and input `0`, then the products with the next rows added
/// in turn, each complex operation the same as in [`pulp::Simd::mul_c64s`] and
/// [`pulp::Simd::mul_add_c64s`].
///
/// [`update_with_fmadd`]: super::super::ggsw::update_with_fmadd
#[inline(always)]
fn vector_matrix_product<S: Lanes, const G: usize>(simd: S, fourier: &mut [c64], ggsw: &[c64]) {
    let fourier = pulp::as_arrays_mut::<LANES, _>(fourier).0;
    let ggsw = pulp::as_arrays::<LANES, _>(ggsw).0;
    let chunks = fourier.len() / G;
    debug_assert_eq!(fourier.len(), G * chunks);
    debug_assert_eq!(ggsw.len(), G * G * chunks);

    for q in 0..chunks {
        // (plain loops on the hot path, the closures of core::array::from_fn may not be
        // inlined with the SIMD features)
        let mut inputs = [simd.split(fourier[q]); G];
        for (r, input) in inputs.iter_mut().enumerate().skip(1) {
            *input = simd.split(fourier[r * chunks + q]);
        }
        for c in 0..G {
            let (in_re, in_im) = inputs[0];
            let (key_re, key_im) = simd.split(ggsw[c * chunks + q]);
            let mut re = simd.mul_sub(key_re, in_re, simd.mul(key_im, in_im));
            let mut im = simd.mul_add(key_re, in_im, simd.mul(key_im, in_re));
            for (r, &(in_re, in_im)) in inputs.iter().enumerate().skip(1) {
                let (key_re, key_im) = simd.split(ggsw[(r * G + c) * chunks + q]);
                re = simd.mul_sub(key_re, in_re, simd.mul_sub(key_im, in_im, re));
                im = simd.mul_add(key_re, in_im, simd.mul_add(key_im, in_re, im));
            }
            fourier[c * chunks + q] = simd.join(re, im);
        }
    }
}

/// Pass 1 for the external product alone: the input of the forward FFT of the digits of `P`, as
/// [`FftView::forward_as_integer`] makes it from the decomposition of `P`.
#[inline(always)]
fn convert_forward_digits<S: Lanes>(
    simd: S,
    fourier: &mut [c64],
    polynomial: &[u64],
    decomposition: OneLevelDecomposition,
    twisties: TwistiesView<'_>,
) {
    let points = fourier.len();
    debug_assert_eq!(polynomial.len(), 2 * points);
    debug_assert!(points.is_multiple_of(LANES));

    let fourier = pulp::as_arrays_mut::<LANES, _>(fourier).0;
    let (low, high) = polynomial.split_at(points);
    let low = pulp::as_arrays::<LANES, _>(low).0;
    let high = pulp::as_arrays::<LANES, _>(high).0;
    let w_re = pulp::as_arrays::<LANES, _>(twisties.re()).0;
    let w_im = pulp::as_arrays::<LANES, _>(twisties.im()).0;
    for (out, low, high, w_re, w_im) in izip_eq!(fourier, low, high, w_re, w_im) {
        let re = simd.digits(*low, [0; LANES], 0, decomposition);
        let im = simd.digits(*high, [0; LANES], 0, decomposition);
        *out = simd.twist(re, im, *w_re, *w_im);
    }
}

/// The three passes of an external product into an output of `G` polynomials.
#[inline(always)]
fn external_product_sized<S: Lanes, const G: usize>(
    simd: S,
    decomposition: OneLevelDecomposition,
    out: &mut [u64],
    input: Input<'_>,
    ggsw: &[c64],
    fft: FftView<'_>,
    stack: &mut PodStack,
) {
    let polynomial_size = fft.polynomial_size().0;
    let points = polynomial_size / 2;
    let (fourier, stack) = stack.make_aligned_raw::<c64>(G * points, CACHELINE_ALIGN);

    for (index, (polynomial, fourier)) in izip_eq!(
        out.chunks_exact(polynomial_size),
        fourier.chunks_exact_mut(points)
    )
    .enumerate()
    {
        match input {
            Input::RotatedDifference(rotation) => convert_forward_rotated_digits(
                simd,
                fourier,
                polynomial,
                rotation,
                decomposition,
                fft.twisties(),
            ),
            Input::Glwe(glwe) => convert_forward_digits(
                simd,
                fourier,
                &glwe[index * polynomial_size..][..polynomial_size],
                decomposition,
                fft.twisties(),
            ),
        }
        fft.plan().fwd(fourier, stack);
    }

    vector_matrix_product::<S, G>(simd, fourier, ggsw);

    for (polynomial, fourier) in izip_eq!(
        out.chunks_exact_mut(polynomial_size),
        fourier.chunks_exact_mut(points)
    ) {
        fft.add_backward_in_place_as_torus(
            Polynomial::from_container(polynomial),
            FourierPolynomialMutView { data: fourier },
            stack,
        );
    }
}

struct ExternalProduct<'a, S> {
    simd: S,
    fused_cmux: FusedCmux,
    out: &'a mut [u64],
    input: Input<'a>,
    ggsw: &'a [c64],
    fft: FftView<'a>,
    stack: &'a mut PodStack,
}

impl<S: Lanes> NullaryFnOnce for ExternalProduct<'_, S> {
    type Output = ();

    #[inline(always)]
    fn call(self) -> Self::Output {
        let Self {
            simd,
            fused_cmux,
            out,
            input,
            ggsw,
            fft,
            stack,
        } = self;
        let decomposition = fused_cmux.decomposition;
        match fused_cmux.glwe_size.0 {
            2 => external_product_sized::<S, 2>(simd, decomposition, out, input, ggsw, fft, stack),
            3 => external_product_sized::<S, 3>(simd, decomposition, out, input, ggsw, fft, stack),
            _ => unreachable!("the fused CMux takes GLWE sizes 2 and 3"),
        }
    }
}

/// The three passes of `fused_cmux` with the instructions of `S`: `out += ggsw ⊡ input`.
pub(super) fn external_product<S: Lanes>(
    simd: S,
    fused_cmux: FusedCmux,
    out: &mut [u64],
    input: Input<'_>,
    ggsw: &[c64],
    fft: FftView<'_>,
    stack: &mut PodStack,
) {
    simd.vectorize(ExternalProduct {
        simd,
        fused_cmux,
        out,
        input,
        ggsw,
        fft,
        stack,
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_crypto::commons::math::decomposition::SignedDecomposer;
    use crate::core_crypto::commons::parameters::{DecompositionBaseLog, DecompositionLevelCount};
    use crate::core_crypto::fft_impl::fft64::crypto::fused_cmux::MAX_BASE_LOG;
    use rand::Rng;

    /// The words to decompose for a base log: around the multiples of the unit and the half
    /// units, where the digit changes, and around `2^63`, where its sign does; then random words.
    fn words(base_log: usize, rng: &mut impl Rng) -> Vec<u64> {
        let unit = 1u64 << (64 - base_log);
        let half = unit / 2;
        let mut words = Vec::new();
        for center in [0, half, unit, 1 << 63] {
            for around in [center.wrapping_sub(half), center, center.wrapping_add(half)] {
                for delta in [-2i64, -1, 0, 1, 2] {
                    words.push(around.wrapping_add(delta as u64));
                }
            }
        }
        words.extend((0..64 * LANES).map(|_| rng.gen::<u64>()));
        words.resize(words.len().next_multiple_of(LANES), 0);
        words
    }

    fn digits_match_the_signed_decomposer<S: Lanes>(simd: S) {
        let mut rng = rand::thread_rng();
        for base_log in 1..=MAX_BASE_LOG {
            let decomposer = SignedDecomposer::<u64>::new(
                DecompositionBaseLog(base_log),
                DecompositionLevelCount(1),
            );
            let decomposition = OneLevelDecomposition::new(DecompositionBaseLog(base_log));
            for differences in words(base_log, &mut rng).as_chunks::<LANES>().0 {
                let mut original = [0u64; LANES];
                let mut rotated = [0u64; LANES];
                let mut negated = [0u64; LANES];
                for l in 0..LANES {
                    original[l] = rng.gen();
                    rotated[l] = differences[l].wrapping_add(original[l]);
                    negated[l] = rotated[l].wrapping_neg();
                }
                for (rotated, negation) in [(rotated, 0), (negated, u64::MAX)] {
                    let digits =
                        simd.vectorize(|| simd.digits(rotated, original, negation, decomposition));
                    let digits: [f64; LANES] = pulp::cast(digits);
                    for (&difference, &digit) in differences.iter().zip(&digits) {
                        let expected = decomposer.decompose(difference).next().unwrap().value();
                        assert_eq!(
                            digit, expected as i64 as f64,
                            "base log {base_log}, word {difference:#018x}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_fused_cmux_digits_v3() {
        if let Some(simd) = V3::try_new() {
            digits_match_the_signed_decomposer(simd);
        }
    }

    #[cfg(feature = "avx512")]
    #[test]
    fn test_fused_cmux_digits_v4() {
        if let Some(simd) = V4::try_new() {
            digits_match_the_signed_decomposer(simd);
        }
    }
}
