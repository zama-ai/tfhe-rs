#ifndef CUDA_PBS_HOST_DRIVEN_TBC_128_CUH
#define CUDA_PBS_HOST_DRIVEN_TBC_128_CUH

#ifdef __CDT_PARSER__
#undef __CUDA_RUNTIME_H__
#include <cuda_runtime.h>
#endif

#include "crypto/gadget.cuh"
#include "crypto/torus.cuh"
#include "device.h"
#include "fft128/fft128.cuh"
#include "pbs/bootstrapping_key.cuh"
#include "pbs/pbs_utilities.h"
#include "pbs/programmable_bootstrap.h"
#include "polynomial/parameters.cuh"
#include "polynomial/polynomial_math.cuh"
#include "programmable_bootstrap.cuh"
#include "types/complex/operations.cuh"

// Launch bounds for the host-driven TBC 128 kernel: (., 2) keeps two blocks
// per SM so the three published Fourier buffers fit in 96 KB of shared memory.
// Dropped in debug builds (extra registers break the occupancy constraint) and
// under TFHE_CUDA_FUZZING (synthetic small polynomial sizes fall outside what
// the hint was tuned for and would otherwise fail to launch).
#if defined(__CUDACC_DEBUG__) || defined(TFHE_CUDA_FUZZING)
#define HOST_DRIVEN_TBC_128_LAUNCH_BOUNDS
#else
#define HOST_DRIVEN_TBC_128_LAUNCH_BOUNDS                                      \
  __launch_bounds__(params::degree / params::opt, 2)
#endif

// The noise-squashing shape the host-driven TBC flavor is compiled for. The
// dispatcher never selects the flavor for another shape and the host entry
// point panics on one.
constexpr uint32_t PBS128_SNS_POLYNOMIAL_SIZE = 2048;
constexpr uint32_t PBS128_SNS_GLWE_DIMENSION = 2;
constexpr uint32_t PBS128_SNS_LEVEL_COUNT = 3;
constexpr uint32_t PBS128_SNS_BASE_LOG = 24;

// The FFT macros below mirror the ones in fft128/fft128.cuh. They are redefined
// here (and #undef'd at the end) because that file #undef's them at its own
// end; the relaxed transforms that used to live alongside them now live here.
#define HDT_NEG_TWID(i)                                                        \
  f128x2(                                                                      \
      f128(__ldg(&neg_twiddles_re_hi[(i)]), __ldg(&neg_twiddles_re_lo[(i)])),  \
      f128(__ldg(&neg_twiddles_im_hi[(i)]), __ldg(&neg_twiddles_im_lo[(i)])))

#define HDT_F64x4_TO_F128x2(f128x2_reg, ind)                                   \
  f128x2_reg.re.hi = dt_re_hi[ind];                                            \
  f128x2_reg.re.lo = dt_re_lo[ind];                                            \
  f128x2_reg.im.hi = dt_im_hi[ind];                                            \
  f128x2_reg.im.lo = dt_im_lo[ind]

#define HDT_F128x2_TO_F64x4(f128x2_reg, ind)                                   \
  dt_re_hi[ind] = f128x2_reg.re.hi;                                            \
  dt_re_lo[ind] = f128x2_reg.re.lo;                                            \
  dt_im_hi[ind] = f128x2_reg.im.hi;                                            \
  dt_im_lo[ind] = f128x2_reg.im.lo

// The relaxed transforms enter and leave in the paired layout, where thread t
// owns the adjacent coefficients 2t and 2t + 1. Writing that as eight 8-byte
// accesses puts thread t at byte 16t, which is a 4-way shared-memory bank
// conflict; the two coefficients are adjacent, so each plane becomes one
// 16-byte access instead. Same bytes, same values, half the instructions,
// conflict free.
#define HDT_F128x2_PAIR_TO_F64x4(lo_reg, hi_reg, pair_ind)                     \
  *(double2 *)&dt_re_hi[pair_ind] = make_double2(lo_reg.re.hi, hi_reg.re.hi);  \
  *(double2 *)&dt_re_lo[pair_ind] = make_double2(lo_reg.re.lo, hi_reg.re.lo);  \
  *(double2 *)&dt_im_hi[pair_ind] = make_double2(lo_reg.im.hi, hi_reg.im.hi);  \
  *(double2 *)&dt_im_lo[pair_ind] = make_double2(lo_reg.im.lo, hi_reg.im.lo)

// ----------------------------------------------------------------------------
// The transforms the host-driven TBC flavor uses.
//
// Same radix-2 structure and the same 5/6 shuffle/shared split as
// negacyclic_{forward,backward}_fft_f128_tbc, with two differences:
//   * the butterfly is fused (f128::cplx_f128_relaxed_{i,}butterfly_assign)
//     instead of a
//     multiply followed by an add and a sub, and it leaves its four outputs
//     un-normalized -- 64 operations against 82;
//   * entry and exit use the paired 16-byte accesses above.
// Both change results bit-for-bit, which is why these are separate functions
// rather than a switch inside the existing ones.
// ----------------------------------------------------------------------------

// No entry barrier: callers transform several buffers back to back and sync
// once before the first call and once after the last. `buffer` holds the four
// planes re_hi, re_lo, im_hi, im_lo, each params::degree doubles, in place.
template <class params>
__device__ void negacyclic_forward_fft_f128_relaxed(double *buffer) {
  constexpr Index BUTTERFLY_DEPTH = params::opt >> 1;
  constexpr Index LOG2_DEGREE = params::log2_degree;
  constexpr Index HALF_DEGREE = params::degree >> 1;
  constexpr Index STRIDE = params::degree / params::opt;
  double *dt_re_hi = buffer + 0 * params::degree;
  double *dt_re_lo = buffer + 1 * params::degree;
  double *dt_im_hi = buffer + 2 * params::degree;
  double *dt_im_lo = buffer + 3 * params::degree;

  f128x2 u[BUTTERFLY_DEPTH], v[BUTTERFLY_DEPTH], w;

  Index tid = threadIdx.x;

  // load into registers
#pragma unroll
  for (Index i = 0; i < BUTTERFLY_DEPTH; ++i) {
    HDT_F64x4_TO_F128x2(u[i], tid);
    HDT_F64x4_TO_F128x2(v[i], tid + HALF_DEGREE);
    tid += STRIDE;
  }

  // level 1
  // we don't make actual complex multiplication on level1 since we have only
  // one twiddle, it's real and image parts are equal, so we can multiply
  // it with simpler operations
#pragma unroll
  for (Index i = 0; i < BUTTERFLY_DEPTH; ++i) {
    w = HDT_NEG_TWID(1);
    f128::cplx_f128_relaxed_butterfly_assign(u[i].re, u[i].im, v[i].re, v[i].im,
                                             w.re, w.im);
  }

  Index twiddle_shift = 1;
  // Part 1: Levels LOG2_DEGREE-1 down to 5 using shared memory and
  // __syncthreads()
  // The shared-memory exchange is only needed once a level's partner leaves the
  // warp. lane_mask is 1 << (l - 1), so level 5 pairs tid with tid ^ 16, still
  // inside the same 32 lanes - and (tid ^ 16) % 32 == (tid % 32) ^ 16, so a
  // shuffle reaches exactly the same partner without shared memory or a
  // block-wide barrier. Level 6's mask of 32 does cross warps, so 5/6 is the
  // right split rather than 4/5. This converts one level per transform, four
  // per blind-rotation iteration in the host-driven TBC kernel. Barrier
  // stalls are 17.7% of issue cycles at saturation, second only to the FP64
  // pipe.
  for (Index l = LOG2_DEGREE - 1; l >= 6; --l) {
    Index lane_mask = 1 << (l - 1);
    Index thread_mask = (1 << l) - 1;
    twiddle_shift <<= 1;

    tid = threadIdx.x;
    __syncthreads();
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; i++) {
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      if (u_stays_in_register) {
        HDT_F128x2_TO_F64x4(v[i], tid);
      } else {
        HDT_F128x2_TO_F64x4(u[i], tid);
      }
      tid = tid + STRIDE;
    }
    __syncthreads();

    tid = threadIdx.x;
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; i++) {
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      HDT_F64x4_TO_F128x2(w, tid ^ lane_mask);
      if (u_stays_in_register) {
        v[i] = w;
      } else {
        u[i] = w;
      }
      w = HDT_NEG_TWID(tid / lane_mask + twiddle_shift);
      f128::cplx_f128_relaxed_butterfly_assign(u[i].re, u[i].im, v[i].re,
                                               v[i].im, w.re, w.im);
      tid = tid + STRIDE;
    }
  }

  // Part 2: Levels 4 down to 1 using warp shuffles and __syncwarp()
  for (Index l = 5; l >= 1; --l) {
    Index lane_mask = 1 << (l - 1);
    Index thread_mask = (1 << l) - 1;
    twiddle_shift <<= 1;

    tid = threadIdx.x;
    __syncwarp();
    f128x2 reg_A[BUTTERFLY_DEPTH];
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; i++) {
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      if (u_stays_in_register) {
        reg_A[i] = v[i];
      } else {
        reg_A[i] = u[i];
      }
      tid = tid + STRIDE;
    }
    __syncwarp();

    tid = threadIdx.x;
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; i++) {
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      w = shfl_xor_f128x2(reg_A[i], 1 << (l - 1), 0xFFFFFFFF);
      if (u_stays_in_register) {
        v[i] = w;
      } else {
        u[i] = w;
      }
      w = HDT_NEG_TWID(tid / lane_mask + twiddle_shift);
      f128::cplx_f128_relaxed_butterfly_assign(u[i].re, u[i].im, v[i].re,
                                               v[i].im, w.re, w.im);
      tid = tid + STRIDE;
    }
  }

  // Level 6 reads slot t ^ 32 from another warp and the paired store below
  // writes slots 2t, 2t + 1; Part 2 only syncs within a warp, so a block-wide
  // barrier is needed before overwriting.
  __syncthreads();

  //   store registers in SM
  tid = threadIdx.x;
#pragma unroll
  for (Index i = 0; i < BUTTERFLY_DEPTH; i++) {
    HDT_F128x2_PAIR_TO_F64x4(u[i], v[i], tid * 2);
    tid = tid + STRIDE;
  }
}

// Takes its input in registers rather than from the buffer: the caller's
// accumulator already holds the pair this thread would have read back, so the
// store-and-reload and the entry barrier both disappear.
//
// Levels 1..5 touch no shared memory, so the cluster barrier that frees the
// buffers is taken in the MIDDLE of the transform, once those levels are done
// and just before the shared stages overwrite them. The peers' reads overlap
// the register levels instead of stalling ahead of them.
//
// The caller must not write any level before this returns -- the barrier that
// makes them free to overwrite lives inside. `buffer` receives the four planes
// re_hi, re_lo, im_hi, im_lo, each params::degree doubles.
template <typename G, class params>
__device__ void
negacyclic_backward_fft_f128_relaxed(double *buffer, double2 acc_re_hi,
                                     double2 acc_re_lo, double2 acc_im_hi,
                                     double2 acc_im_lo, G &group) {
  constexpr Index BUTTERFLY_DEPTH = params::opt >> 1;
  constexpr Index LOG2_DEGREE = params::log2_degree;
  constexpr Index DEGREE = params::degree;
  constexpr Index HALF_DEGREE = params::degree >> 1;
  constexpr Index STRIDE = params::degree / params::opt;
  double *dt_re_hi = buffer + 0 * DEGREE;
  double *dt_re_lo = buffer + 1 * DEGREE;
  double *dt_im_hi = buffer + 2 * DEGREE;
  double *dt_im_lo = buffer + 3 * DEGREE;
  static_assert(params::opt == 2,
                "one complex pair per thread: the accumulator holds exactly "
                "u[0] and v[0]");

  size_t tid = threadIdx.x;
  f128x2 u[BUTTERFLY_DEPTH], v[BUTTERFLY_DEPTH], w;

  // The pair at 2*threadIdx.x, straight from the caller's accumulator.
  u[0].re.hi = acc_re_hi.x;
  v[0].re.hi = acc_re_hi.y;
  u[0].re.lo = acc_re_lo.x;
  v[0].re.lo = acc_re_lo.y;
  u[0].im.hi = acc_im_hi.x;
  v[0].im.hi = acc_im_hi.y;
  u[0].im.lo = acc_im_lo.x;
  v[0].im.lo = acc_im_lo.y;

  Index twiddle_shift = DEGREE;
  // Part 1: Levels 1 to 4 using warp shuffles and __syncwarp()
  // The shared-memory exchange is only needed once a level's partner leaves the
  // warp. lane_mask is 1 << (l - 1), so level 5 pairs tid with tid ^ 16, still
  // inside the same 32 lanes - and (tid ^ 16) % 32 == (tid % 32) ^ 16, so a
  // shuffle reaches exactly the same partner without shared memory or a
  // block-wide barrier. Level 6's mask of 32 does cross warps, so 5/6 is the
  // right split rather than 4/5. This converts one level per transform, four
  // per blind-rotation iteration in the host-driven TBC kernel. Barrier
  // stalls are 17.7% of issue cycles at saturation, second only to the FP64
  // pipe.
  for (Index l = 1; l <= 5; ++l) {
    Index lane_mask = 1 << (l - 1);
    Index thread_mask = (1 << l) - 1;
    tid = threadIdx.x;
    twiddle_shift >>= 1;

    // at this point registers are ready for the butterfly
    tid = threadIdx.x;
    __syncwarp();
    f128x2 reg_A[BUTTERFLY_DEPTH];
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; ++i) {
      w = HDT_NEG_TWID(tid / lane_mask + twiddle_shift).conjugate();
      f128::cplx_f128_relaxed_ibutterfly_assign(u[i].re, u[i].im, v[i].re,
                                                v[i].im, w.re, w.im);

      // keep one of the register for next iteration and store another one in
      // register
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      if (u_stays_in_register) {
        reg_A[i] = v[i];
      } else {
        reg_A[i] = u[i];
      }

      tid = tid + STRIDE;
    }
    __syncwarp();

    // prepare registers for next butterfly iteration
    tid = threadIdx.x;
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; ++i) {
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      w = shfl_xor_f128x2(reg_A[i], 1 << (l - 1), 0xFFFFFFFF);

      if (u_stays_in_register) {
        v[i] = w;
      } else {
        u[i] = w;
      }

      tid = tid + STRIDE;
    }
  }

  // Every peer has finished reading the published levels; the buffers are free
  // to overwrite from here on. Taken now rather than before the transform so
  // the register levels above run while the peers are still reading.
  group.sync();

  // Part 2: Levels 5 to LOG2_DEGREE-1 using shared memory and __syncthreads()
  for (Index l = 6; l <= LOG2_DEGREE - 1; ++l) {
    Index lane_mask = 1 << (l - 1);
    Index thread_mask = (1 << l) - 1;
    tid = threadIdx.x;
    twiddle_shift >>= 1;

    // at this point registers are ready for the  butterfly
    tid = threadIdx.x;
    __syncthreads();
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; ++i) {
      w = HDT_NEG_TWID(tid / lane_mask + twiddle_shift).conjugate();
      f128::cplx_f128_relaxed_ibutterfly_assign(u[i].re, u[i].im, v[i].re,
                                                v[i].im, w.re, w.im);

      // keep one of the register for next iteration and store another one in sm
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      if (u_stays_in_register) {
        HDT_F128x2_TO_F64x4(v[i], tid);
      } else {
        HDT_F128x2_TO_F64x4(u[i], tid);
      }

      tid = tid + STRIDE;
    }
    __syncthreads();

    // prepare registers for next butterfly iteration
    tid = threadIdx.x;
#pragma unroll
    for (Index i = 0; i < BUTTERFLY_DEPTH; ++i) {
      Index rank = tid & thread_mask;
      bool u_stays_in_register = rank < lane_mask;
      HDT_F64x4_TO_F128x2(w, tid ^ lane_mask);

      if (u_stays_in_register) {
        v[i] = w;
      } else {
        u[i] = w;
      }

      tid = tid + STRIDE;
    }
  }

  // last iteration
  for (Index i = 0; i < BUTTERFLY_DEPTH; ++i) {
    w = HDT_NEG_TWID(1).conjugate();
    f128::cplx_f128_relaxed_ibutterfly_assign(u[i].re, u[i].im, v[i].re,
                                              v[i].im, w.re, w.im);
  }
  __syncthreads();
  // store registers in SM
  tid = threadIdx.x;
#pragma unroll
  for (Index i = 0; i < BUTTERFLY_DEPTH; i++) {
    HDT_F128x2_TO_F64x4(u[i], tid);
    HDT_F128x2_TO_F64x4(v[i], tid + HALF_DEGREE);

    tid = tid + STRIDE;
  }
  __syncthreads();
}

// Counterpart of mul_ggsw_glwe_in_fourier_domain_128_tbc for the
// host-driven TBC flavor, where every block owns all level_count levels
// instead of one.
//
// Each block published its levels to shared memory, so the products are read
// straight from the peers' buffers and no join buffer is needed. The running
// sum stays in registers and is written back to level 0 only once every peer
// has finished reading.
//
// The products are split around the cluster barrier: the ones reading this
// block's own levels do not need it, so they run first and their global
// bootstrapping-key loads overlap the wait for the peers.
//
// MEASURED: feeding those own-block products straight from the transform's
// output registers, to skip re-reading shared memory, costs more than it saves.
// It keeps the accumulator live across the transforms, and at the REG:64
// ceiling this kernel runs under that puts 32 B/thread of spill on the hot
// instantiation where there was none -- +1.0% latency.
//
// `fft` points at level 0.
template <typename G, class params, uint32_t level_count,
          uint32_t glwe_dimension>
__device__ void mul_ggsw_glwe_in_fourier_domain_128_host_driven_tbc(
    double2 &acc_re_hi, double2 &acc_re_lo, double2 &acc_im_hi,
    double2 &acc_im_lo, double *fft,
    const double *__restrict__ bootstrapping_key, int iteration, G &group,
    int this_block_rank) {
  constexpr int half_degree = params::degree / 2;
  constexpr int fourier_poly_size = half_degree * 4;

  acc_re_hi = make_double2(0.0, 0.0);
  acc_re_lo = make_double2(0.0, 0.0);
  acc_im_hi = make_double2(0.0, 0.0);
  acc_im_lo = make_double2(0.0, 0.0);

  // Phase 1 -- the products that read this block's OWN levels. j == 0 maps to
  // idx == this_block_rank at every level, so these depend only on the block's
  // own levels being published, which is the caller's __syncthreads(), not the
  // cluster barrier. Running them first puts their bootstrapping-key loads in
  // flight while the peers are still finishing their transforms.
  //
  // The first opens the accumulator lanes: with dst_hi == dst_lo == 0 the
  // running-sum TwoSum provably computes zero, so the opening form is 4
  // operations instead of 13, bit-for-bit identically.
  {
    auto bsk_slice = get_ith_mask_kth_block_128(
        bootstrapping_key, iteration, this_block_rank, 0, params::degree,
        glwe_dimension, level_count);
    auto bsk_poly = bsk_slice + (ptrdiff_t)this_block_rank * fourier_poly_size;
    polynomial_product_accumulate_in_fourier_domain_128_pairs_relaxed<
        params, /*opening=*/true>(acc_re_hi, acc_re_lo, acc_im_hi, acc_im_lo,
                                  fft, bsk_poly);
  }
  // Rolled: with the register accumulator live, unrolling costs more in
  // register pressure than it returns.
#pragma unroll 1
  for (uint32_t l = 1; l < level_count; l++) {
    auto bsk_slice = get_ith_mask_kth_block_128(
        bootstrapping_key, iteration, this_block_rank, l, params::degree,
        glwe_dimension, level_count);
    auto bsk_poly = bsk_slice + (ptrdiff_t)this_block_rank * fourier_poly_size;
    polynomial_product_accumulate_in_fourier_domain_128_pairs_relaxed<
        params, /*opening=*/false>(acc_re_hi, acc_re_lo, acc_im_hi, acc_im_lo,
                                   fft + (ptrdiff_t)l * fourier_poly_size,
                                   bsk_poly);
  }

  // Every block has published all its levels; the peers' buffers are readable.
  group.sync();

  // Phase 2 -- the remaining products, reading the peers' shared memory.
#pragma unroll 1
  for (uint32_t l = 0; l < level_count; l++) {
#pragma unroll 1
    for (uint32_t j = 1; j < glwe_dimension + 1; j++) {
      // Start from the row after our own so the blocks do not all hit the same
      // peer at once.
      const uint32_t idx = (j + this_block_rank) % (glwe_dimension + 1);
      const double *peer =
          group.map_shared_rank(fft + (ptrdiff_t)l * fourier_poly_size, idx);
      auto bsk_slice = get_ith_mask_kth_block_128(bootstrapping_key, iteration,
                                                  idx, l, params::degree,
                                                  glwe_dimension, level_count);
      auto bsk_poly =
          bsk_slice + (ptrdiff_t)this_block_rank * fourier_poly_size;
      polynomial_product_accumulate_in_fourier_domain_128_pairs_relaxed<
          params, /*opening=*/false>(acc_re_hi, acc_re_lo, acc_im_hi, acc_im_lo,
                                     peer, bsk_poly);
    }
  }
  finalize_relaxed_fp128_pair(acc_re_hi, acc_re_lo);
  finalize_relaxed_fp128_pair(acc_im_hi, acc_im_lo);

  // The result stays in the caller's registers: the inverse transform consumes
  // it directly, and takes the barrier that frees the buffers itself.
}

#if CUDA_ARCH >= 900
// Host-driven TBC flavor. Differs from
// device_programmable_bootstrap_tbc_128
// in three ways:
//   * the blind-rotation loop runs on the host, one launch per iteration, so
//     concurrent squashes interleave instead of each pinning a slice of the GPU
//     for a whole rotation;
//   * a cluster is (glwe_dimension + 1) blocks with no level dimension: every
//     block decomposes all level_count levels and publishes them, so the GGSW
//     terms come from the peers' shared memory and two cluster barriers
//     suffice;
//   * the accumulator stays in registers, which is what lets the three
//     published buffers fit in 96 KB at two blocks per SM.

template <typename InputTorus, class params, bool is_first_iter,
          bool is_last_iter, uint32_t base_log, uint32_t level_count,
          uint32_t glwe_dimension>
__global__ void HOST_DRIVEN_TBC_128_LAUNCH_BOUNDS
device_programmable_bootstrap_host_driven_tbc_128(
    __uint128_t *lwe_array_out, const __uint128_t *__restrict__ lut_vector,
    const InputTorus *__restrict__ lwe_array_in,
    const double *__restrict__ bootstrapping_key,
    __uint128_t *global_accumulator, uint32_t lwe_iteration,
    uint32_t lwe_dimension, PBS_MS_REDUCTION_T noise_reduction_type) {
  constexpr int half_degree = params::degree / 2;
  constexpr int fourier_poly_size = half_degree * 4;
  constexpr int stride = params::degree / params::opt;
  constexpr auto log_modulus = params::log2_degree + 1;

  cluster_group cluster = this_cluster();
  const int this_block_rank = cluster.block_index().y;

  // level_count Fourier buffers followed by the modulus-switch scratch. Level 0
  // doubles as the torus accumulator: the rotation reads it before any level
  // overwrites it.
  extern __shared__ int8_t sharedmem[];
  double *accumulator_fft = (double *)sharedmem;
  __uint128_t *accumulator = (__uint128_t *)sharedmem;
  InputTorus *ms_scratch =
      (InputTorus *)(sharedmem + (ptrdiff_t)level_count * fourier_poly_size *
                                     sizeof(double));

  const InputTorus *block_lwe_array_in =
      &lwe_array_in[blockIdx.x * (lwe_dimension + 1)];
  __uint128_t *global_slice =
      global_accumulator +
      (blockIdx.y + blockIdx.x * (glwe_dimension + 1)) * params::degree;

  // Put "a" in [0, 2N[
  InputTorus a_hat = 0;
  modulus_switch<InputTorus>(block_lwe_array_in[lwe_iteration], a_hat,
                             log_modulus);

  if constexpr (is_first_iter) {
    // Put "b" in [0, 2N[ and rotate the LUT into the accumulator.
    InputTorus b_hat = 0;
    InputTorus correction = 0;
    if (noise_reduction_type == PBS_MS_REDUCTION_T::CENTERED) {
      correction =
          centered_binary_modulus_switch_body_correction_to_add_cooperative<
              InputTorus, stride / 32>(block_lwe_array_in, lwe_dimension,
                                       log_modulus, ms_scratch);
    }
    modulus_switch(block_lwe_array_in[lwe_dimension] + correction, b_hat,
                   log_modulus);
    divide_by_monomial_negacyclic_inplace<__uint128_t, params::opt, stride>(
        accumulator, &lut_vector[blockIdx.y * params::degree], b_hat, false);
    // The decompositions overwrite this buffer; the next launch reads it back.
    copy_polynomial_rolled<__uint128_t, params::opt, stride>(accumulator,
                                                             global_slice);
  } else {
    copy_polynomial_rolled<__uint128_t, params::opt, stride>(global_slice,
                                                             accumulator);
  }
  __syncthreads();

  // Perform ACC * (X^a_hat - 1), round, and decompose every level.
  rotate_and_decompose_all_levels_128<__uint128_t, params, base_log,
                                      level_count>(accumulator_fft, accumulator,
                                                   (uint32_t)a_hat);

  // The relaxed forward fft has no entry barrier, so the levels are bracketed
  // once here and once after the loop.
  __syncthreads();
#pragma unroll 1
  for (uint32_t l = 0; l < level_count; l++) {
    negacyclic_forward_fft_f128_relaxed<HalfDegree<params>>(
        get_current_fft_level<params>(accumulator_fft, l));
  }
  __syncthreads();

  // Perform G^-1(ACC) * GGSW -> GLWE, reading the peers' published levels. The
  // result comes back in registers.
  double2 acc_re_hi, acc_re_lo, acc_im_hi, acc_im_lo;
  mul_ggsw_glwe_in_fourier_domain_128_host_driven_tbc<
      cluster_group, params, level_count, glwe_dimension>(
      acc_re_hi, acc_re_lo, acc_im_hi, acc_im_lo, accumulator_fft,
      bootstrapping_key, lwe_iteration, cluster, this_block_rank);

  // Consumes the accumulator straight from registers and takes the barrier that
  // frees the published levels partway through, once its register-only levels
  // are done.
  // The relaxed ifft does a cluster sync before using the shared mem. Level 0
  // receives the result.
  negacyclic_backward_fft_f128_relaxed<cluster_group, HalfDegree<params>>(
      accumulator_fft, acc_re_hi, acc_re_lo, acc_im_hi, acc_im_lo, cluster);

  // Level 1 is only free after that barrier, so the torus accumulator is loaded
  // here rather than alongside the transform.
  __uint128_t *torus =
      (__uint128_t *)get_current_fft_level<params>(accumulator_fft, 1);
  // No barrier needed: the copy and add_to_torus_128 touch the same four
  // positions in the same thread.
  copy_polynomial_rolled<__uint128_t, params::opt, stride>(global_slice, torus);
  // Level 0's four planes are half_degree apart.
  add_to_torus_128<__uint128_t, params>(
      accumulator_fft + 0 * half_degree, accumulator_fft + 1 * half_degree,
      accumulator_fft + 2 * half_degree, accumulator_fft + 3 * half_degree,
      torus);

  if constexpr (is_last_iter) {
    auto block_lwe_array_out =
        &lwe_array_out[blockIdx.x * (glwe_dimension * params::degree + 1) +
                       blockIdx.y * params::degree];
    // Perform a sample extract
    if (blockIdx.y < glwe_dimension) {
      sample_extract_mask<__uint128_t, params>(block_lwe_array_out, torus);
    } else if (blockIdx.y == glwe_dimension) {
      __syncthreads();
      sample_extract_body<__uint128_t, params>(block_lwe_array_out, torus, 0);
    }
  } else {
    copy_polynomial<__uint128_t, params::opt, stride>(torus, global_slice);
  }
}

template <class params, typename InputTorus, uint32_t level_count>
constexpr uint64_t get_buffer_size_host_driven_tbc_128() {
  // One Fourier polynomial per published decomposition level plus two words per
  // warp of scratch for the block-cooperative centered correction.
  // 96 KB at the noise-squashing shape, which holds two blocks per SM AND stays
  // under the ~99.3 KB shared-carveout cliff: the carveout is quantized, and
  // crossing it drops L1 below the twiddle table's footprint, measured as a 20%
  // throughput loss with occupancy unchanged.
  return (uint64_t)level_count * (uint64_t)(params::degree / 2 * 4) *
             sizeof(double) +
         2ul * (params::degree / params::opt / 32) * sizeof(InputTorus);
}

// Raises the shared-memory limit on one (is_first_iter, is_last_iter)
// instantiation.
template <typename InputTorus, class params, bool is_first_iter,
          bool is_last_iter, uint32_t base_log, uint32_t level_count,
          uint32_t glwe_dimension>
__host__ void configure_one_host_driven_tbc_128() {
  check_cuda_error(cudaFuncSetAttribute(
      device_programmable_bootstrap_host_driven_tbc_128<
          InputTorus, params, is_first_iter, is_last_iter, base_log,
          level_count, glwe_dimension>,
      cudaFuncAttributeMaxDynamicSharedMemorySize,
      get_buffer_size_host_driven_tbc_128<params, InputTorus, level_count>()));
}

template <typename InputTorus, class params, uint32_t base_log,
          uint32_t level_count, uint32_t glwe_dimension>
__host__ void configure_host_driven_tbc_128() {
  configure_one_host_driven_tbc_128<InputTorus, params, true, false, base_log,
                                    level_count, glwe_dimension>();
  configure_one_host_driven_tbc_128<InputTorus, params, false, false, base_log,
                                    level_count, glwe_dimension>();
  configure_one_host_driven_tbc_128<InputTorus, params, false, true, base_log,
                                    level_count, glwe_dimension>();
  configure_one_host_driven_tbc_128<InputTorus, params, true, true, base_log,
                                    level_count, glwe_dimension>();
}

template <typename InputTorus, class params, bool is_first_iter,
          bool is_last_iter, uint32_t base_log, uint32_t level_count,
          uint32_t glwe_dimension>
__host__ void execute_host_driven_tbc_128(
    cudaStream_t stream, uint32_t gpu_index, __uint128_t *lwe_array_out,
    __uint128_t const *lut_vector, InputTorus const *lwe_array_in,
    double const *bootstrapping_key, __uint128_t *global_accumulator,
    uint32_t input_lwe_ciphertext_count,
    const CudaLweBootstrapKeyParamsFFI &bsk_params, uint32_t lwe_iteration,
    PBS_MS_REDUCTION_T noise_reduction_type) {

  auto kernel = device_programmable_bootstrap_host_driven_tbc_128<
      InputTorus, params, is_first_iter, is_last_iter, base_log, level_count,
      glwe_dimension>;
  constexpr uint64_t full_sm =
      get_buffer_size_host_driven_tbc_128<params, InputTorus, level_count>();

  cudaLaunchConfig_t config = {0};
  config.gridDim = dim3(input_lwe_ciphertext_count, glwe_dimension + 1, 1);
  config.blockDim = params::degree / params::opt;
  config.stream = stream;
  config.dynamicSmemBytes = full_sm;

  cudaLaunchAttribute attribute[2];
  attribute[0].id = cudaLaunchAttributeClusterDimension;
  attribute[0].val.clusterDim.x = 1;
  attribute[0].val.clusterDim.y = glwe_dimension + 1;
  attribute[0].val.clusterDim.z = 1;
  attribute[1].id = cudaLaunchAttributeClusterSchedulingPolicyPreference;
  attribute[1].val.clusterSchedulingPolicyPreference =
      cudaClusterSchedulingPolicyLoadBalancing;
  config.attrs = attribute;
  config.numAttrs = 2;

  check_cuda_error(cudaLaunchKernelEx(
      &config, kernel, lwe_array_out, lut_vector, lwe_array_in,
      bootstrapping_key, global_accumulator, lwe_iteration,
      bsk_params.input_lwe_dimension, noise_reduction_type));
}

// One launch per blind-rotation iteration. Short launches let the concurrent
// squashes of a throughput workload interleave freely instead of each pinning a
// fixed slice of the GPU for the whole rotation; a single whole-rotation kernel
// measured 1.4% better on latency and 4.0% worse on throughput.
// Allocates the host-driven TBC flavor's buffer and raises the
// shared-memory limit on
// all four (is_first_iter, is_last_iter) instantiations. Mirrors
// scratch_programmable_bootstrap_tbc_128.
template <typename InputTorus, typename params>
__host__ uint64_t scratch_programmable_bootstrap_host_driven_tbc_128(
    cudaStream_t stream, uint32_t gpu_index,
    pbs_buffer<__uint128_t, PBS_TYPE::CLASSICAL> **buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count, bool allocate_gpu_memory) {

  cuda_set_device(gpu_index);
  configure_host_driven_tbc_128<InputTorus, params, PBS128_SNS_BASE_LOG,
                                PBS128_SNS_LEVEL_COUNT,
                                PBS128_SNS_GLWE_DIMENSION>();

  uint64_t size_tracker = 0;
  *buffer = new pbs_buffer<__uint128_t, PBS_TYPE::CLASSICAL>(
      stream, gpu_index, bsk_params, input_lwe_ciphertext_count,
      pbs_variant_tag<PBS_VARIANT::TBC_HOST_DRIVEN>{}, allocate_gpu_memory,
      size_tracker);
  return size_tracker;
}

template <typename InputTorus, class params>
__host__ void host_programmable_bootstrap_host_driven_tbc_128(
    cudaStream_t stream, uint32_t gpu_index, __uint128_t *lwe_array_out,
    __uint128_t const *lut_vector, InputTorus const *lwe_array_in,
    double const *bootstrapping_key,
    pbs_buffer<__uint128_t, PBS_TYPE::CLASSICAL> *buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count) {

  // The flavor is compiled for exactly the noise-squashing shape: the GGSW
  // product, the decomposition and the cluster geometry are all compile-time
  // constants, and the three published Fourier buffers only fit in 96 KB at
  // N = 2048.
  constexpr uint32_t base_log = PBS128_SNS_BASE_LOG;
  constexpr uint32_t level_count = PBS128_SNS_LEVEL_COUNT;
  constexpr uint32_t glwe_dimension_ct = PBS128_SNS_GLWE_DIMENSION;
  static_assert(params::degree == PBS128_SNS_POLYNOMIAL_SIZE,
                "the host-driven TBC flavor is only compiled for the "
                "noise-squashing polynomial size");
  PANIC_IF_FALSE(bsk_params.polynomial_size == PBS128_SNS_POLYNOMIAL_SIZE &&
                     bsk_params.base_log == base_log &&
                     bsk_params.level_count == level_count &&
                     bsk_params.glwe_dimension == glwe_dimension_ct &&
                     cuda_check_support_thread_block_clusters(),
                 "Cuda error: the host-driven TBC implementation of the "
                 "128-bit programmable bootstrap only supports the "
                 "noise-squashing parameters (N=%u, k=%u, l=%u, Bg=2^%u) on a "
                 "GPU with distributed shared memory.",
                 PBS128_SNS_POLYNOMIAL_SIZE, PBS128_SNS_GLWE_DIMENSION,
                 PBS128_SNS_LEVEL_COUNT, PBS128_SNS_BASE_LOG);

  cuda_set_device(gpu_index);
  auto noise_reduction_type = buffer->noise_reduction_type;
  auto *global_accumulator = buffer->global_accumulator;
  // The scratch function already raised the shared-memory limit.

  for (uint32_t i = 0; i < bsk_params.input_lwe_dimension; i++) {
    const bool is_first = (i == 0);
    const bool is_last = (i == bsk_params.input_lwe_dimension - 1);
    if (is_first && is_last)
      execute_host_driven_tbc_128<InputTorus, params, true, true, base_log,
                                  level_count, glwe_dimension_ct>(
          stream, gpu_index, lwe_array_out, lut_vector, lwe_array_in,
          bootstrapping_key, global_accumulator, input_lwe_ciphertext_count,
          bsk_params, i, noise_reduction_type);
    else if (is_first)
      execute_host_driven_tbc_128<InputTorus, params, true, false, base_log,
                                  level_count, glwe_dimension_ct>(
          stream, gpu_index, lwe_array_out, lut_vector, lwe_array_in,
          bootstrapping_key, global_accumulator, input_lwe_ciphertext_count,
          bsk_params, i, noise_reduction_type);
    else if (is_last)
      execute_host_driven_tbc_128<InputTorus, params, false, true, base_log,
                                  level_count, glwe_dimension_ct>(
          stream, gpu_index, lwe_array_out, lut_vector, lwe_array_in,
          bootstrapping_key, global_accumulator, input_lwe_ciphertext_count,
          bsk_params, i, noise_reduction_type);
    else
      execute_host_driven_tbc_128<InputTorus, params, false, false, base_log,
                                  level_count, glwe_dimension_ct>(
          stream, gpu_index, lwe_array_out, lut_vector, lwe_array_in,
          bootstrapping_key, global_accumulator, input_lwe_ciphertext_count,
          bsk_params, i, noise_reduction_type);
  }
}

// The host-driven TBC flavor is compiled for exactly the noise-squashing
// shape, and its three published Fourier buffers only fit two blocks per SM at
// N = 2048. The cluster is (glwe_dimension + 1) = 3 blocks, inside the portable
// limit of 8, so unlike the tbc flavor it needs no non-portable cluster-size
// opt-in.
template <typename InputTorus, class params>
__host__ bool has_support_to_cuda_programmable_bootstrap_host_driven_tbc_128(
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t max_shared_memory) {
  if (bsk_params.polynomial_size != PBS128_SNS_POLYNOMIAL_SIZE ||
      bsk_params.glwe_dimension != PBS128_SNS_GLWE_DIMENSION ||
      bsk_params.level_count != PBS128_SNS_LEVEL_COUNT)
    return false;
  if (!cuda_check_support_thread_block_clusters())
    return false;
  return max_shared_memory >=
         get_buffer_size_host_driven_tbc_128<params, InputTorus,
                                             PBS128_SNS_LEVEL_COUNT>();
}
#else
// Distributed shared memory is an sm_90 feature; without it the
// host-driven TBC flavor is not compiled and can never be selected.
template <typename InputTorus, class params>
__host__ bool has_support_to_cuda_programmable_bootstrap_host_driven_tbc_128(
    const CudaLweBootstrapKeyParamsFFI &, uint32_t) {
  return false;
}
#endif

#undef HDT_NEG_TWID
#undef HDT_F64x4_TO_F128x2
#undef HDT_F128x2_TO_F64x4
#undef HDT_F128x2_PAIR_TO_F64x4

#endif // CUDA_PBS_HOST_DRIVEN_TBC_128_CUH
