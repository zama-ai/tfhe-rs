//! The CMux of the blind rotation in three passes around the FFT, for bootstrapping keys of one
//! decomposition level.
//!
//! A CMux of the blind rotation replaces the accumulator `ACC` by `ACC + GGSW ⊡ (X^a ACC - ACC)`.
//! Written as [`polynomial_wrapping_monic_monomial_mul_and_subtract`] followed by
//! [`add_external_product_assign`], it goes over the `k + 1` polynomials of `ACC` many times
//! around its `2 (k + 1)` FFTs: the rotation and the subtraction, the rounding of the
//! decomposition, its digits, their conversion to `f64` with the twist, then for each of the
//! `(k + 1)^2` products with the GGSW a pass over three polynomials, and the way back. With one
//! decomposition level, the same FFTs need only three passes:
//!
//! 1. from each polynomial `P` of `ACC` to its Fourier buffer: the digits of `X^a P - P`, converted
//!    to `f64` and twisted, coefficients `j` and `j + N/2` making point `j`; then the forward FFT;
//! 2. one pass over the `k + 1` Fourier buffers for the whole vector-matrix product with the GGSW,
//!    in place: each point of the outputs is computed from the same point of the inputs, which is
//!    read once;
//! 3. from each buffer back to `ACC`: the inverse FFT, then the inverse twist, the conversion to
//!    the torus and the addition, as [`add_external_product_assign`] does.
//!
//! Each floating point operation is one that [`add_external_product_assign`] performs, in the same
//! order: the twist uses the same factors and fused multiply-adds, the FFTs are the same plan, and
//! each point of an output accumulates the products with the rows of the GGSW in the same order,
//! with the same roundings. The digits are those of [`SignedDecomposer`], computed exactly. The
//! output is therefore the same, bit for bit.
//!
//! Without the rotation, the same passes make the external product alone, `OUT += GGSW ⊡ GLWE`,
//! pass 1 taking the digits of the polynomials of `GLWE`. The multi-bit blind rotation uses it
//! with the GGSW it makes for each group of mask elements, in place of
//! [`add_external_product_assign`].
//!
//! The passes handle 8 points at a time (one AVX-512 register, or two AVX2 registers): they need
//! AVX2 and FMA, which are detected at runtime. On other CPUs the blind rotation keeps the
//! generic path.
//!
//! [`polynomial_wrapping_monic_monomial_mul_and_subtract`]:
//! crate::core_crypto::algorithms::polynomial_algorithms::polynomial_wrapping_monic_monomial_mul_and_subtract
//! [`SignedDecomposer`]: crate::core_crypto::commons::math::decomposition::SignedDecomposer

// The passes exist on x86-64 only: elsewhere `FusedCmux::new` returns `None`.
#![cfg_attr(
    not(target_arch = "x86_64"),
    allow(dead_code, unused_mut, unused_variables)
)]

use super::super::math::fft::{id, id_mut, FftView};
use super::ggsw::{add_external_product_assign, FourierGgswCiphertextView};
use crate::core_crypto::commons::math::torus::UnsignedTorus;
use crate::core_crypto::commons::parameters::{
    DecompositionBaseLog, DecompositionLevelCount, GlweSize, MonomialDegree, PolynomialSize,
};
use crate::core_crypto::entities::{GlweCiphertextMutView, GlweCiphertextView};
use dyn_stack::PodStack;
use std::any::TypeId;

#[cfg(target_arch = "x86_64")]
mod x86;

/// The number of Fourier points the passes handle at a time.
const LANES: usize = 8;

/// The largest decomposition base log of the fused CMux: its digits and the base are exact in an
/// `f64`.
const MAX_BASE_LOG: usize = f64::MANTISSA_DIGITS as usize - 1;

/// The instruction set the passes run with, detected at runtime.
#[derive(Clone, Copy, Debug)]
enum Isa {
    #[cfg(all(target_arch = "x86_64", feature = "avx512"))]
    V4(pulp::x86::V4),
    #[cfg(target_arch = "x86_64")]
    V3(pulp::x86::V3),
}

impl Isa {
    /// The widest instruction set of this CPU that the passes support.
    fn detect() -> Option<Self> {
        #[cfg(all(target_arch = "x86_64", feature = "avx512"))]
        if let Some(simd) = pulp::x86::V4::try_new() {
            return Some(Self::V4(simd));
        }
        #[cfg(target_arch = "x86_64")]
        if let Some(simd) = pulp::x86::V3::try_new() {
            return Some(Self::V3(simd));
        }
        None
    }
}

/// The constants of the one-level signed decomposition, as the passes compute it.
#[derive(Clone, Copy, Debug)]
struct OneLevelDecomposition {
    /// `2^63 + 2^(63 - base_log)`: half the unit `2^(64 - base_log)` of the digits, to round to
    /// the closest multiple, plus `2^63`, to make the digit plus `B/2` nonnegative.
    offset: u64,
    /// `64 - base_log`: the shift that leaves the digit plus `B/2`.
    shift: u32,
    /// `B = 2^base_log`.
    base: u64,
    /// `2^52 + B/2`: what to subtract from the bits `2^52 + digit + B/2`, read as an `f64`.
    bias: f64,
}

impl OneLevelDecomposition {
    fn new(base_log: DecompositionBaseLog) -> Self {
        let base_log = base_log.0;
        debug_assert!((1..=MAX_BASE_LOG).contains(&base_log));
        Self {
            offset: (1 << 63) + (1 << (63 - base_log)),
            shift: (u64::BITS as usize - base_log) as u32,
            base: 1 << base_log,
            bias: (1u64 << 52) as f64 + (1u64 << (base_log - 1)) as f64,
        }
    }
}

/// The multiplication by `X^degree` modulo `X^N + 1`: coefficient `i` of `X^degree P` is
/// `P[i - shift]` for `i >= shift` and `-P[i + N - shift]` below, all of them negated when
/// `negate` (`X^N = -1`).
#[derive(Clone, Copy, Debug)]
struct Rotation {
    shift: usize,
    negate: bool,
}

impl Rotation {
    fn new(degree: MonomialDegree, polynomial_size: PolynomialSize) -> Self {
        let polynomial_size = polynomial_size.0;
        Self {
            shift: degree.0 % polynomial_size,
            negate: (degree.0 / polynomial_size) % 2 == 1,
        }
    }

    /// The index in `P` of coefficient `i` of `X^degree P`, and whether it is negated there, as a
    /// mask: all ones to negate, zero otherwise.
    fn source(self, i: usize, polynomial_size: usize) -> (usize, u64) {
        let (index, wrapped) = if i >= self.shift {
            (i - self.shift, false)
        } else {
            (i + polynomial_size - self.shift, true)
        };
        let negation = if wrapped == self.negate { 0 } else { u64::MAX };
        (index, negation)
    }

    /// Coefficient `i` of `X^degree P`.
    fn coefficient(self, polynomial: &[u64], i: usize) -> u64 {
        let (index, negation) = self.source(i, polynomial.len());
        (polynomial[index] ^ negation).wrapping_sub(negation)
    }
}

/// What pass 1 decomposes, for each polynomial of the output.
#[derive(Clone, Copy, Debug)]
enum Input<'a> {
    /// `X^degree P - P`, `P` the polynomial of the output: the CMux of the blind rotation.
    RotatedDifference(Rotation),
    /// The polynomial of the same index in a GLWE ciphertext: the external product alone.
    Glwe(&'a [u64]),
}

/// The CMux of the blind rotation in three passes around the FFT (see the [module
/// documentation](self)), for the bootstrapping keys and the CPUs it supports.
#[derive(Clone, Copy, Debug)]
pub(crate) struct FusedCmux {
    isa: Isa,
    glwe_size: GlweSize,
    decomposition: OneLevelDecomposition,
}

impl FusedCmux {
    /// The fused CMux for accumulators of `Scalar` and a bootstrapping key of these parameters,
    /// if it supports them on this CPU: 64-bit accumulators, one decomposition level of base log
    /// at most 52, a GLWE size of 2 or 3, a polynomial size of at least 16, and AVX2 and FMA.
    pub(crate) fn new<Scalar: UnsignedTorus>(
        glwe_size: GlweSize,
        polynomial_size: PolynomialSize,
        decomposition_base_log: DecompositionBaseLog,
        decomposition_level_count: DecompositionLevelCount,
    ) -> Option<Self> {
        let supported = TypeId::of::<Scalar>() == TypeId::of::<u64>()
            && decomposition_level_count.0 == 1
            && (1..=MAX_BASE_LOG).contains(&decomposition_base_log.0)
            && (2..=3).contains(&glwe_size.0)
            && polynomial_size.0.is_power_of_two()
            && polynomial_size.to_fourier_polynomial_size().0 >= LANES;
        if !supported {
            return None;
        }
        Some(Self {
            isa: Isa::detect()?,
            glwe_size,
            decomposition: OneLevelDecomposition::new(decomposition_base_log),
        })
    }

    /// One CMux of the blind rotation: `acc += ggsw ⊡ (X^degree acc - acc)`, the same as
    /// [`polynomial_wrapping_monic_monomial_mul_and_subtract`] followed by
    /// [`add_external_product_assign`], bit for bit.
    ///
    /// `ggsw` must have the parameters this fused CMux was made for, and `fft` the polynomial
    /// size of `acc` and `ggsw`. `stack` must hold [`add_external_product_assign_scratch`].
    ///
    /// [`polynomial_wrapping_monic_monomial_mul_and_subtract`]:
    /// crate::core_crypto::algorithms::polynomial_algorithms::polynomial_wrapping_monic_monomial_mul_and_subtract
    /// [`add_external_product_assign_scratch`]: super::ggsw::add_external_product_assign_scratch
    pub(crate) fn cmux<Scalar: UnsignedTorus>(
        self,
        acc: GlweCiphertextMutView<'_, Scalar>,
        ggsw: FourierGgswCiphertextView<'_>,
        degree: MonomialDegree,
        fft: FftView<'_>,
        stack: &mut PodStack,
    ) {
        let rotation = Rotation::new(degree, acc.polynomial_size());
        self.external_product(acc, Input::RotatedDifference(rotation), ggsw, fft, stack);
    }

    /// The external product alone: `out += ggsw ⊡ glwe`, the same as
    /// [`add_external_product_assign`], bit for bit.
    ///
    /// `ggsw` must have the parameters this fused CMux was made for, `glwe` those of `out`, and
    /// `fft` their polynomial size. `stack` must hold [`add_external_product_assign_scratch`].
    ///
    /// [`add_external_product_assign_scratch`]: super::ggsw::add_external_product_assign_scratch
    pub(crate) fn add_external_product<Scalar: UnsignedTorus>(
        self,
        out: GlweCiphertextMutView<'_, Scalar>,
        ggsw: FourierGgswCiphertextView<'_>,
        glwe: GlweCiphertextView<'_, Scalar>,
        fft: FftView<'_>,
        stack: &mut PodStack,
    ) {
        debug_assert_eq!(glwe.glwe_size(), out.glwe_size());
        debug_assert_eq!(glwe.polynomial_size(), out.polynomial_size());
        let glwe = id::<Scalar, u64>(glwe.into_container());
        self.external_product(out, Input::Glwe(glwe), ggsw, fft, stack);
    }

    /// The three passes: `out += ggsw ⊡ input`.
    fn external_product<Scalar: UnsignedTorus>(
        self,
        out: GlweCiphertextMutView<'_, Scalar>,
        input: Input<'_>,
        ggsw: FourierGgswCiphertextView<'_>,
        fft: FftView<'_>,
        stack: &mut PodStack,
    ) {
        let polynomial_size = out.polynomial_size();
        debug_assert_eq!(out.glwe_size(), self.glwe_size);
        debug_assert_eq!(ggsw.glwe_size(), self.glwe_size);
        debug_assert_eq!(ggsw.polynomial_size(), polynomial_size);
        debug_assert_eq!(fft.polynomial_size(), polynomial_size);
        debug_assert_eq!(ggsw.decomposition_level_count().0, 1);

        let out = id_mut::<Scalar, u64>(out.into_container());
        let ggsw = ggsw.data();

        match self.isa {
            #[cfg(all(target_arch = "x86_64", feature = "avx512"))]
            Isa::V4(simd) => x86::external_product(simd, self, out, input, ggsw, fft, stack),
            #[cfg(target_arch = "x86_64")]
            Isa::V3(simd) => x86::external_product(simd, self, out, input, ggsw, fft, stack),
        }
    }
}

/// `out += ggsw ⊡ glwe`: [`FusedCmux::add_external_product`] when there is a `fused_cmux`,
/// [`add_external_product_assign`] otherwise.
pub(crate) fn add_external_product_assign_with<Scalar: UnsignedTorus>(
    fused_cmux: Option<FusedCmux>,
    out: GlweCiphertextMutView<'_, Scalar>,
    ggsw: FourierGgswCiphertextView<'_>,
    glwe: GlweCiphertextView<'_, Scalar>,
    fft: FftView<'_>,
    stack: &mut PodStack,
) {
    match fused_cmux {
        Some(fused_cmux) => fused_cmux.add_external_product(out, ggsw, glwe, fft, stack),
        None => add_external_product_assign(out, ggsw, glwe, fft, stack),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_crypto::algorithms::polynomial_algorithms::polynomial_wrapping_monic_monomial_mul_and_subtract;
    use crate::core_crypto::commons::computation_buffers::ComputationBuffers;
    use crate::core_crypto::commons::parameters::{CiphertextModulus, GlweDimension};
    use crate::core_crypto::commons::traits::{
        ContiguousEntityContainer, ContiguousEntityContainerMut,
    };
    use crate::core_crypto::commons::utils::izip_eq;
    use crate::core_crypto::entities::{GgswCiphertext, GlweCiphertext, GlweCiphertextOwned};
    use crate::core_crypto::fft_impl::fft64::crypto::ggsw::{
        add_external_product_assign_scratch, fill_with_forward_fourier_scratch,
        FourierGgswCiphertext,
    };
    use crate::core_crypto::fft_impl::fft64::math::fft::Fft;
    use rand::Rng;

    impl Isa {
        /// Every instruction set of this CPU that the passes support.
        fn available() -> Vec<Self> {
            let mut available = Vec::new();
            #[cfg(all(target_arch = "x86_64", feature = "avx512"))]
            if let Some(simd) = pulp::x86::V4::try_new() {
                available.push(Self::V4(simd));
            }
            #[cfg(target_arch = "x86_64")]
            if let Some(simd) = pulp::x86::V3::try_new() {
                available.push(Self::V3(simd));
            }
            available
        }
    }

    /// The degrees of `X^degree` to test: around the multiples of 8 (the points the passes
    /// handle at a time), of `N/2` and of `N`, in both turns, and random ones.
    fn degrees(polynomial_size: usize, rng: &mut impl Rng) -> Vec<usize> {
        let mut degrees = vec![0, 1, 2 * polynomial_size - 1];
        for center in [
            8,
            polynomial_size / 2,
            polynomial_size,
            3 * polynomial_size / 2,
        ] {
            for delta in [-9, -8, -7, -1, 0, 1, 7, 8, 9] {
                let degree = center as i64 + delta;
                if (0..2 * polynomial_size as i64).contains(&degree) {
                    degrees.push(degree as usize);
                }
            }
        }
        degrees.extend((0..8).map(|_| rng.gen_range(0..2 * polynomial_size)));
        degrees
    }

    /// The words of an accumulator whose differences fall on the ties of the digits: the half
    /// units, and `2^63` give or take half a unit, in both signs.
    fn tie_words(base_log: usize) -> [u64; 8] {
        let half = 1u64 << (63 - base_log);
        [
            0,
            half,
            half.wrapping_neg(),
            1 << 63,
            (1u64 << 63) - half,
            (1u64 << 63) + half,
            (1u64 << 63) - half - 1,
            (1u64 << 63) + half - 1,
        ]
    }

    /// A GLWE ciphertext of random words, or of words drawn from `ties`.
    fn random_glwe(
        glwe_size: GlweSize,
        polynomial_size: PolynomialSize,
        ties: Option<&[u64]>,
        rng: &mut impl Rng,
    ) -> GlweCiphertextOwned<u64> {
        let mut glwe = GlweCiphertext::new(
            0u64,
            glwe_size,
            polynomial_size,
            CiphertextModulus::new_native(),
        );
        glwe.as_mut().iter_mut().for_each(|x| {
            *x = match ties {
                None => rng.gen(),
                Some(ties) => ties[rng.gen_range(0..ties.len())],
            }
        });
        glwe
    }

    #[test]
    fn test_fused_cmux_matches_generic() {
        let isas = Isa::available();
        if isas.is_empty() {
            return;
        }
        let mut rng = rand::thread_rng();
        let ciphertext_modulus = CiphertextModulus::<u64>::new_native();
        for (glwe_dimension, polynomial_size) in [(1, 16), (2, 16), (1, 64), (1, 2048), (2, 2048)] {
            let glwe_size = GlweDimension(glwe_dimension).to_glwe_size();
            let polynomial_size = PolynomialSize(polynomial_size);
            let fft = Fft::new(polynomial_size);
            let fft = fft.as_view();
            let mut buffers = ComputationBuffers::new();
            buffers.resize(
                add_external_product_assign_scratch::<u64>(glwe_size, polynomial_size, fft)
                    .or(fill_with_forward_fourier_scratch(fft))
                    .unaligned_bytes_required(),
            );
            let stack = buffers.stack();

            for base_log in [1, 2, 15, 22, 23, 31, 32, 52] {
                let base_log = DecompositionBaseLog(base_log);
                let level_count = DecompositionLevelCount(1);
                let mut ggsw = GgswCiphertext::new(
                    0u64,
                    glwe_size,
                    polynomial_size,
                    base_log,
                    level_count,
                    ciphertext_modulus,
                );
                ggsw.as_mut().iter_mut().for_each(|x| *x = rng.gen());
                let mut fourier_ggsw =
                    FourierGgswCiphertext::new(glwe_size, polynomial_size, base_log, level_count);
                fourier_ggsw
                    .as_mut_view()
                    .fill_with_forward_fourier(ggsw.as_view(), fft, stack);

                let fused_cmuxes: Vec<_> = isas
                    .iter()
                    .map(|&isa| {
                        let mut fused_cmux = FusedCmux::new::<u64>(
                            glwe_size,
                            polynomial_size,
                            base_log,
                            level_count,
                        )
                        .unwrap();
                        fused_cmux.isa = isa;
                        fused_cmux
                    })
                    .collect();

                let ties = tie_words(base_log.0);
                for degree in degrees(polynomial_size.0, &mut rng) {
                    for ties in [None, Some(&ties[..])] {
                        let acc = random_glwe(glwe_size, polynomial_size, ties, &mut rng);
                        let mut expected = acc.clone();
                        let mut difference = acc.clone();
                        for (mut difference, acc) in izip_eq!(
                            difference.as_mut_polynomial_list().iter_mut(),
                            acc.as_polynomial_list().iter()
                        ) {
                            polynomial_wrapping_monic_monomial_mul_and_subtract(
                                &mut difference,
                                &acc,
                                MonomialDegree(degree),
                            );
                        }
                        add_external_product_assign(
                            expected.as_mut_view(),
                            fourier_ggsw.as_view(),
                            difference.as_view(),
                            fft,
                            stack,
                        );

                        for fused_cmux in &fused_cmuxes {
                            let mut fused = acc.clone();
                            fused_cmux.cmux(
                                fused.as_mut_view(),
                                fourier_ggsw.as_view(),
                                MonomialDegree(degree),
                                fft,
                                stack,
                            );
                            assert_eq!(
                                fused, expected,
                                "{:?}, GLWE size {glwe_size:?}, {polynomial_size:?}, \
                                 {base_log:?}, degree {degree}",
                                fused_cmux.isa
                            );
                        }
                    }
                }

                // the external product alone, onto an output that already holds words
                for ties in [None, Some(&ties[..])] {
                    let glwe = random_glwe(glwe_size, polynomial_size, ties, &mut rng);
                    let out = random_glwe(glwe_size, polynomial_size, None, &mut rng);
                    let mut expected = out.clone();
                    add_external_product_assign(
                        expected.as_mut_view(),
                        fourier_ggsw.as_view(),
                        glwe.as_view(),
                        fft,
                        stack,
                    );
                    for fused_cmux in &fused_cmuxes {
                        let mut fused = out.clone();
                        fused_cmux.add_external_product(
                            fused.as_mut_view(),
                            fourier_ggsw.as_view(),
                            glwe.as_view(),
                            fft,
                            stack,
                        );
                        assert_eq!(
                            fused, expected,
                            "{:?}, GLWE size {glwe_size:?}, {polynomial_size:?}, {base_log:?}",
                            fused_cmux.isa
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn test_fused_cmux_supported_parameters() {
        let is_supported = |glwe_size, polynomial_size, base_log, level_count| {
            FusedCmux::new::<u64>(
                GlweSize(glwe_size),
                PolynomialSize(polynomial_size),
                DecompositionBaseLog(base_log),
                DecompositionLevelCount(level_count),
            )
            .is_some()
        };
        let cpu_is_supported = Isa::detect().is_some();
        for (glwe_size, polynomial_size, base_log) in
            [(2, 2048, 23), (3, 2048, 23), (2, 16, 52), (3, 1024, 1)]
        {
            assert_eq!(
                is_supported(glwe_size, polynomial_size, base_log, 1),
                cpu_is_supported,
                "{glwe_size} {polynomial_size} {base_log}"
            );
        }
        for (glwe_size, polynomial_size, base_log, level_count) in [
            (2, 2048, 15, 2),
            (1, 2048, 23, 1),
            (4, 2048, 23, 1),
            (2, 8, 23, 1),
            (2, 2048, 0, 1),
            (2, 2048, 53, 1),
        ] {
            assert!(
                !is_supported(glwe_size, polynomial_size, base_log, level_count),
                "{glwe_size} {polynomial_size} {base_log} {level_count}"
            );
        }
        assert!(FusedCmux::new::<u32>(
            GlweSize(2),
            PolynomialSize(2048),
            DecompositionBaseLog(23),
            DecompositionLevelCount(1),
        )
        .is_none());
    }
}
