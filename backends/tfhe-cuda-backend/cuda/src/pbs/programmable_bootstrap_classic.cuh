#ifndef CUDA_PBS_CUH
#define CUDA_PBS_CUH

#ifdef __CDT_PARSER__
#undef __CUDA_RUNTIME_H__
#include <cuda_runtime.h>
#endif

#include "crypto/gadget.cuh"
#include "crypto/torus.cuh"
#include "device.h"
#include "fft/bnsmfft.cuh"
#include "fft/fft16x16x4.cuh"
#include "fft/twiddles.cuh"
#include "pbs/pbs_utilities.h"
#include "pbs/programmable_bootstrap.cuh"
#include "pbs/programmable_bootstrap.h"
#include "pbs/programmable_bootstrap_specialized_4096.cuh"
#include "polynomial/functions.cuh"
#include "polynomial/parameters.cuh"
#include "polynomial/polynomial_math.cuh"
#include "types/complex/operations.cuh"

// This macro is needed because in debug mode the compiler doesn't apply all
// optimizations and the register count is higher, which can lead to launch
// bounds conflicts.
#ifdef __CUDACC_DEBUG__
#define SPECIALIZED_2_2_PARAMS_LAUNCH_BOUNDS
#else
// Each FFT16x16x4 group uses 64 threads, and we have 2 y-groups (mask/body)
// per block. So we need a total of 128 threads per block, and we can to impose
// that two blocks can be resident on the same SM, so we set the max blocks per
// SM to 2.
#define SPECIALIZED_2_2_PARAMS_LAUNCH_BOUNDS __launch_bounds__(128, 2)
#endif

// ─────────────────────────────────────────────────────────────────────────────
// SMEM layout for the FFT16x16x4-based mixprecision 2_2 specialized kernel
//
//   [0 .. TW_SMEM_DOUBLES-1]                twist-folded tw_1024 (1920 doubles)
//   [SMEM_XPOSE0_OFFSET_DOUBLES ..]          xpose0 / final_acc0
//   [SMEM_XPOSE1_OFFSET_DOUBLES ..]          xpose1 / final_acc1
//   [SMEM_XPOSE0_PONG_OFFSET_DOUBLES ..]     xpose0_pong
//   [SMEM_XPOSE1_PONG_OFFSET_DOUBLES ..]     xpose1_pong
//   [SMEM_ACC_OFFSET_DOUBLES ..]             uint32 running acc (2 × 2048 →
//                                            2048 doubles)
//   [SMEM_PRECALC_OFFSET_DOUBLES ..]         sign table (12 doubles)
//   [SMEM_AHAT_OFFSET_DOUBLES ..]            uint16 a_hat table
//
// The twiddle table and the four transpose regions are the FFT16x16x4 dual
// layout (fft16x16x4.cuh). Per iteration, group y writes xpose_y
// and xpose_pong_y in the forward transform (the pong region is then read by
// both groups); in the inverse transform both groups scatter into xpose_0 and
// xpose_1, each reads its own back and finishes in xpose_pong_y. The barriers
// inside the transforms plus the top-of-loop group barrier order every reuse,
// so no ping/pong role swap is needed between iterations. On the last
// iteration xpose_y also hosts the final uint64 accumulator (2048 × 8 bytes,
// exactly one region), read by sample_extract_{mask,body}.
//
// Only what the loop reads lives in shared memory: the negacyclic twist is
// folded into the twiddle rows, and its row 0 and the W64 roots are read from
// constant memory into registers at startup. This is what brings the kernel
// under the 100 KB of the sm_86/sm_89 parts (see SMEM_LIMIT_BYTES below).
// ─────────────────────────────────────────────────────────────────────────────
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_XPOSE0_OFFSET_DOUBLES =
    FFT16x16x4_DUAL_XPOSE0_OFFSET;
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_XPOSE1_OFFSET_DOUBLES =
    FFT16x16x4_DUAL_XPOSE1_OFFSET;
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_XPOSE0_PONG_OFFSET_DOUBLES =
    FFT16x16x4_DUAL_XPOSE0_PONG_OFFSET;
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_XPOSE1_PONG_OFFSET_DOUBLES =
    FFT16x16x4_DUAL_XPOSE1_PONG_OFFSET;
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_ACC_OFFSET_DOUBLES =
    FFT16x16x4_DUAL_SMEM_DOUBLES;
// 2 y-groups × 2048 uint32 elements = 2048 doubles.
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_ACC_DOUBLES = 2048;
// Precalc-coefs sign table for the rotation step. Compact layout: one
// int8_t per `block_size`-position chunk, since the band sign is constant
// within each band (-1, +1, -1) and the band width equals `params::degree`,
// an exact multiple of `block_size`. With block_size = 64 and degree = 2048,
// each band collapses from 2048 entries to 32 entries.
//   3 × 32 bytes = 96 bytes = 12 doubles.
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_PRECALC_OFFSET_DOUBLES =
    SPECIALIZED_2_2_PARAMS_SMEM_ACC_OFFSET_DOUBLES +
    SPECIALIZED_2_2_PARAMS_SMEM_ACC_DOUBLES;
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_PRECALC_DOUBLES = 12;
// Precomputed modswitched a_hat table (uint16 per LWE coefficient: the switch
// to 2N = 4096 fits). The actual size depends on lwe_dimension and is appended
// at the end of the smem allocation; the offset is fixed at compile time.
static constexpr int SPECIALIZED_2_2_PARAMS_SMEM_AHAT_OFFSET_DOUBLES =
    SPECIALIZED_2_2_PARAMS_SMEM_PRECALC_OFFSET_DOUBLES +
    SPECIALIZED_2_2_PARAMS_SMEM_PRECALC_DOUBLES;
// Fixed-region smem (everything except the a_hat table).
static constexpr size_t SPECIALIZED_2_2_PARAMS_SMEM_FIXED_BYTES =
    static_cast<size_t>(SPECIALIZED_2_2_PARAMS_SMEM_AHAT_OFFSET_DOUBLES) *
    sizeof(double);

// Largest LWE dimension the 2_2 specialized kernel accepts. The 2_2 parameter
// set it is specialized for uses 918, and decompression with the classic 2_2
// compression parameters bootstraps from the packing key, 4 x 256 = 1024. 1312
// is the largest value that keeps the kernel within SMEM_LIMIT_BYTES below: the
// a_hat region is sized from this bound. Bootstraps above it are rejected by
// the gate (supports_2_2_specialized_pbs), so the generic default (split
// step-one/step-two) kernels run instead.
static constexpr uint32_t SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION = 1312;

// a_hat table: one uint16 per LWE coefficient, padded to 8 bytes to keep the
// region double-aligned. Sized from the maximum dimension and not from the one
// in use, so this kernel's dynamic shared memory is a compile-time constant:
// the opt-in is per-function state shared by every thread of the context, so a
// size that followed lwe_dimension let two concurrent bootstraps of different
// parameter sets race on it. a_hat is the last region, so over-allocating it
// moves nothing.
static constexpr uint64_t SPECIALIZED_2_2_PARAMS_SMEM_AHAT_BYTES =
    (static_cast<uint64_t>(SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION) *
         sizeof(uint16_t) +
     7ull) &
    ~static_cast<uint64_t>(7);

// The one size this kernel is launched with and opts in to.
static constexpr uint64_t SPECIALIZED_2_2_PARAMS_SMEM_BYTES =
    SPECIALIZED_2_2_PARAMS_SMEM_FIXED_BYTES +
    SPECIALIZED_2_2_PARAMS_SMEM_AHAT_BYTES;

// Fits the 100 KB parts (sm_86, sm_89) at one block per SM and keeps two
// blocks per SM on Hopper: 2 x (SMEM_BYTES + 1 KiB reserved) within 228 KiB.
static constexpr uint64_t SPECIALIZED_2_2_PARAMS_SMEM_LIMIT_BYTES = 100000ull;
static_assert(SPECIALIZED_2_2_PARAMS_SMEM_BYTES <=
                  SPECIALIZED_2_2_PARAMS_SMEM_LIMIT_BYTES,
              "the 2_2 specialized kernel would not fit one block/SM "
              "on 100 KB parts: lower "
              "SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION");
static_assert(2 * (SPECIALIZED_2_2_PARAMS_SMEM_BYTES + 1024) <= 228u * 1024u,
              "the 2_2 specialized kernel would drop to 1 block/SM on Hopper");

// Reports which step of the 2_2 specialized launch failed and with what
// configuration. check_cuda_error cannot: every call of the launch macro
// expands to the single line the macro is invoked from. `grid`/`block` are zero
// when the failure happens while configuring, before a launch exists.
__host__ inline void
check_2_2_specialized_error(cudaError_t err, const char *step,
                            const CudaLweBootstrapKeyParamsFFI &bsk_params,
                            dim3 grid, dim3 block, uint64_t smem,
                            const char *file, int line) {
  if (err != cudaSuccess) {
    PANIC("Cuda error (2_2 specialized PBS): %s failed with "
          "\"%s\" at %s:%d\n"
          "  base_log=%u lwe_dimension=%u grid=(%u,%u,%u) block=(%u,%u,%u)\n"
          "  dynamic shared memory=%lu B (fixed size %lu B, max lwe "
          "dimension %u)",
          step, cudaGetErrorString(err), file, line, bsk_params.base_log,
          bsk_params.input_lwe_dimension, grid.x, grid.y, grid.z, block.x,
          block.y, block.z, static_cast<unsigned long>(smem),
          static_cast<unsigned long>(SPECIALIZED_2_2_PARAMS_SMEM_BYTES),
          SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION);
  }
}

// The 2_2 specialized kernel is instantiated for this base_log range only;
// parameter sets outside it take the DEFAULT variant.
constexpr uint32_t SPECIALIZED_2_2_PARAMS_MIN_BASE_LOG = 21;
constexpr uint32_t SPECIALIZED_2_2_PARAMS_MAX_BASE_LOG = 25;
// Same for the multi-level kernel at level 2 (two digits and the rounding bit
// must fit its 32-bit accumulator: base_log <= 15).
constexpr uint32_t SPECIALIZED_2_2_PARAMS_LEVEL_2_MIN_BASE_LOG = 12;
constexpr uint32_t SPECIALIZED_2_2_PARAMS_LEVEL_2_MAX_BASE_LOG = 15;

// True when a 2_2 specialized kernel is instantiated for this level count and
// base_log: the level-1 kernel, or the multi-level kernel at level 2.
__host__ inline bool pbs_2_2_specialized_supports_levels(uint32_t level_count,
                                                         uint32_t base_log) {
  if (level_count == 1)
    return base_log >= SPECIALIZED_2_2_PARAMS_MIN_BASE_LOG &&
           base_log <= SPECIALIZED_2_2_PARAMS_MAX_BASE_LOG;
  if (level_count == 2)
    return base_log >= SPECIALIZED_2_2_PARAMS_LEVEL_2_MIN_BASE_LOG &&
           base_log <= SPECIALIZED_2_2_PARAMS_LEVEL_2_MAX_BASE_LOG;
  return false;
}

// Hard constraints of the 2_2 specialized kernels (parameters, lwe_dimension
// bound, base_log range, shared memory). Every 2_2 specialized launch must pass
// it. N=4096 (k=1, l=1) has its own kernel, on thread block clusters
// (programmable_bootstrap_specialized_4096.cuh).
template <typename Torus>
__host__ bool pbs_2_2_specialized_params_checker(
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t max_shared_memory) {
  if (bsk_params.polynomial_size == SPECIALIZED_4096_POLYNOMIAL_SIZE)
    return pbs_specialized_4096_params_checker<Torus>(bsk_params,
                                                      max_shared_memory);
  return bsk_params.polynomial_size == 2048 && bsk_params.glwe_dimension == 1 &&
         pbs_2_2_specialized_supports_levels(bsk_params.level_count,
                                             bsk_params.base_log) &&
         bsk_params.input_lwe_dimension <=
             SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION &&
         SPECIALIZED_2_2_PARAMS_SMEM_BYTES <=
             static_cast<uint64_t>(max_shared_memory);
}

// Selection gate between the two classical 64-bit PBS flavors: true means the
// SPECIALIZED_2_2 variant (the throughput-oriented 2_2 kernel) runs, false
// means the generic DEFAULT (split step-one/step-two) variant runs. The scratch
// function, the launch path and the bootstrapping key conversion all decide
// through this gate, so the key layout and the kernel reading it always agree.
// Reads the compute capability of the current device, which the callers select
// with cuda_set_device(gpu_index) before deciding.
template <typename Torus>
__host__ bool
supports_2_2_specialized_pbs(const CudaLweBootstrapKeyParamsFFI &bsk_params,
                             uint32_t max_shared_memory) {
  int device = 0;
  int major = 0;
  check_cuda_error(cudaGetDevice(&device));
  check_cuda_error(cudaDeviceGetAttribute(
      &major, cudaDevAttrComputeCapabilityMajor, device));
  if (major < 7) {
    return false;
  }
  return pbs_2_2_specialized_params_checker<Torus>(bsk_params,
                                                   max_shared_memory);
}

// ─────────────────────────────────────────────────────────────────────────────
//  2_2 specialized classical PBS kernel: FFT16x16x4-based, throughput-oriented,
//  tuned for the 2_2 parameters (N=2048, k=1, l=1)
//
//  Block: (64, 2, 1) — threadIdx.y selects mask (0) / body (1). Each y-group
//  feeds its component through the paired 1024-point FFT16x16x4
//  (fft16x16x4.cuh): the forward transform ends with every thread holding the
//  same eight frequencies of both components, so the 2x2 GGSW product is done
//  in registers with no spectrum exchange through shared memory, and the
//  inverse transform hands each group its own component back. The running PBS
//  accumulator is kept in uint32 (registers + shared) and only upcast to
//  uint64 on the very last loop iteration, when the result is consumed by
//  sample_extract_{mask,body}.
//
//  Layout assumption: this kernel REQUIRES the bsk to have been produced by
//  batch_FFT16x16x4_classical_2_2_specialized so that bsk[tid + i*64] holds the
//  bit-reversed frequency Â_bsk[bitreversal16(i)*64 + tid], which is the
//  frequency the paired transform leaves in register i - 8*threadIdx.y of
//  thread tid.
//
//  Per iteration the block synchronises three times on 64-thread named
//  barriers (top of loop, one transpose in each transform), once with
//  __syncthreads() (the forward transpose that pairs the components) and once
//  on a split-phase 128-thread named barrier (the inverse transpose that
//  un-pairs them). It runs one block per SM on parts with 100 KB of shared
//  memory and on the A100, two on Hopper.
// ─────────────────────────────────────────────────────────────────────────────
template <typename Torus, class params, uint32_t base_log>
__global__ SPECIALIZED_2_2_PARAMS_LAUNCH_BOUNDS void
device_programmable_bootstrap_2_2_specialized(
    Torus *lwe_array_out, const Torus *__restrict__ lwe_output_indexes,
    const Torus *__restrict__ lut_vector,
    const Torus *__restrict__ lut_vector_indexes,
    const Torus *__restrict__ lwe_array_in,
    const Torus *__restrict__ lwe_input_indexes,
    const double2 *__restrict__ bootstrapping_key, uint32_t lwe_dimension,
    uint32_t num_many_lut, uint32_t lut_stride,
    PBS_MS_REDUCTION_T noise_reduction_type) {

  constexpr uint32_t level_count = 1;
  constexpr uint32_t polynomial_size = 2048;
  constexpr uint32_t glwe_dimension = 1;
  const int fft_id = threadIdx.y;

  extern __shared__ int8_t sharedmem[];
  double *smem = reinterpret_cast<double *>(sharedmem);

  // Twist-folded twiddle table, shared by both groups.
  const double2 *tw_shared = reinterpret_cast<const double2 *>(smem);

  // The four transpose regions. The paired transforms address both groups'
  // regions, so all four are named: xpose_y is group y's first-transpose
  // region and xpose_pong_y its second-transpose region.
  double *smem_xpose0 =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE0_OFFSET_DOUBLES;
  double *smem_xpose1 =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE1_OFFSET_DOUBLES;
  double *smem_xpose0_pong =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE0_PONG_OFFSET_DOUBLES;
  double *smem_xpose1_pong =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE1_PONG_OFFSET_DOUBLES;
  double *smem_xpose = (fft_id == 0) ? smem_xpose0 : smem_xpose1;
  double *smem_xpose_other = (fft_id == 0) ? smem_xpose1 : smem_xpose0;
  double *smem_xpose_pong = (fft_id == 0) ? smem_xpose0_pong : smem_xpose1_pong;

  // Fixed home for the final uint64 accumulator: this group's first-transpose
  // region, free once the last inverse transform has read it back, so the
  // result deterministically lands in xpose0/xpose1 and sample_extract reads
  // it back from the same place.
  Torus *final_accumulator = reinterpret_cast<Torus *>(smem_xpose);

  // Per-y uint32 accumulator slice (2048 elements per y-group)
  uint32_t *shared_accumulator_all = reinterpret_cast<uint32_t *>(
      smem + SPECIALIZED_2_2_PARAMS_SMEM_ACC_OFFSET_DOUBLES);
  uint32_t *shared_accumulator =
      shared_accumulator_all + fft_id * polynomial_size;

  // Precalc-coefs sign table (compact): 3 bands of 32 int8_t = [-1, +1, -1],
  // one entry per 64-position chunk. Filled once cooperatively below and
  // indexed per iteration with `precalc_coefs + base_chunk`, where
  // `base_chunk = (jump + threadIdx.x) >> 6`. Because the band width (=
  // params::degree = 2048) is a multiple of block_size (= 64), the band of
  // every position in a 64-chunk is the same as the band of the chunk's
  // start, so the per-position resolution of the old 6144-byte table is
  // unnecessary.
  int8_t *precalc_coefs = reinterpret_cast<int8_t *>(
      smem + SPECIALIZED_2_2_PARAMS_SMEM_PRECALC_OFFSET_DOUBLES);

  // Precomputed modswitched a_hat table — one uint16 per LWE coefficient.
  // Filled cooperatively below; read once per PBS iteration as a broadcast
  // load. Replaces the per-iter warp-aligned conditional modswitch + shfl_sync
  // pattern of the legacy classic kernel, freeing the compiler from the
  // per-iter dependency on temp_a_hat.
  static_assert(params::log2_degree + 1 <= 16,
                "the a_hat table stores the modulus switch to 2N in 16 bits");
  uint16_t *a_hat_table = reinterpret_cast<uint16_t *>(
      smem + SPECIALIZED_2_2_PARAMS_SMEM_AHAT_OFFSET_DOUBLES);

  // Cooperative twiddle load (128-thread loader).
  fft16x16x4_load_shared_twiddles_folded_128t(smem);
  // Block-wide startup sync (all 4 warps). Per-group FFT syncs use named ids
  // 1/2 (see sync_coupled_warps), which need no initialization.
  __syncthreads();

  // The six W64 roots of the paired radix-4 stage, read once from constant
  // memory into per-thread registers.
  double2 small_w[6];
  fft16x16x4_load_small_twiddles(small_w);

  // Per-block input & LUT slices
  const Torus *block_lwe_array_in =
      &lwe_array_in[lwe_input_indexes[blockIdx.x] * (lwe_dimension + 1)];
  const Torus *block_lut_vector =
      &lut_vector[lut_vector_indexes[blockIdx.x] * params::degree *
                  (glwe_dimension + 1)];

  constexpr auto log_modulus = params::log2_degree + 1;
  Torus b_hat = 0;
  Torus correction = 0;
  if (noise_reduction_type == PBS_MS_REDUCTION_T::CENTERED) {
    // Block-cooperative reduction. We borrow the head of
    // shared_accumulator_all as a 2 * num_warps * sizeof(Torus) = 64-byte
    // scratch: it is 8-byte aligned (the doubles offset is a multiple of 8)
    // and is not written until after this call returns.
    Torus *ms_scratch = reinterpret_cast<Torus *>(shared_accumulator_all);
    correction =
        centered_binary_modulus_switch_body_correction_to_add_cooperative<
            Torus, /*num_warps=*/4>(block_lwe_array_in, lwe_dimension,
                                    log_modulus, ms_scratch);
  }
  modulus_switch(block_lwe_array_in[lwe_dimension] + correction, b_hat,
                 log_modulus);

  uint32_t reg_acc_running[params::opt];
  // The difference with previous functions is that this stores the accumulator
  //  in 32-bit.
  divide_by_monomial_negacyclic_2_2_params_throughput<
      Torus, uint32_t, params::opt, params::degree / params::opt>(
      reg_acc_running, &block_lut_vector[threadIdx.y * params::degree], b_hat);

#pragma unroll
  for (int i = 0; i < params::opt; i++) {
    shared_accumulator[threadIdx.x + i * (params::degree / params::opt)] =
        reg_acc_running[i];
  }

  // Because our thread block is 2D, we need to use linear_tid to make a
  // cooperative calculation of modswitch and the precalc coefs. Keep in mind
  // that both glwe use the same rotation so modswitch is reusable. The same
  // block also initialises precalc_coefs: 3 concatenated bands of 32 int8_t
  // with values [-1, +1, -1] (one entry per 64-position chunk). Used by the
  // compact precalc rotation helper to read the negacyclic sign each PBS
  // iteration.
  {
    const int linear_tid = threadIdx.x + threadIdx.y * blockDim.x;
    for (int idx = linear_tid; idx < static_cast<int>(lwe_dimension);
         idx += 128) {
      Torus a_hat_full = 0;
      modulus_switch(block_lwe_array_in[idx], a_hat_full, log_modulus);
      a_hat_table[idx] = static_cast<uint16_t>(a_hat_full);
    }
    // 96-byte sign table: lanes < 32 of the block write one byte per band.
    if (linear_tid < 32) {
      precalc_coefs[linear_tid + 0] = -1;
      precalc_coefs[linear_tid + 32] = 1;
      precalc_coefs[linear_tid + 64] = -1;
    }
  }
  // We need to sync to make sure all writes to shared memory happened before
  // starting the loop
  __syncthreads();

  // We preload some of the twiddles to registers to squeeze all possible
  // performance on the fft. Experimentally 4 rows was the best balance to
  // avoid the register growth affects the optimizations in other regions.
  // Row 0 of the folded table is conj(psi^tid), the pre-twist the transform
  // folds into it; it replaces the twist table and lives in a register too.
  const double2 tw_cache_r0 = conjugate(twisting_twiddles[threadIdx.x]);
  const double2 tw_cache_r7 = tw_shared[7 * 64 + threadIdx.x];
  const double2 tw_cache_r3 = tw_shared[3 * 64 + threadIdx.x];
  const double2 tw_cache_r11 = tw_shared[11 * 64 + threadIdx.x];
  const double2 tw_cache_r1 = tw_shared[1 * 64 + threadIdx.x];

  // Key prefetch registers: first quartets of the current iteration's slice,
  // loaded one iteration ahead (SPECIALIZED_2_2_PARAMS_KEY_PREFETCH_QUARTETS).
  double2 key_pre[4 * (SPECIALIZED_2_2_PARAMS_KEY_PREFETCH_QUARTETS > 0
                           ? SPECIALIZED_2_2_PARAMS_KEY_PREFETCH_QUARTETS
                           : 1)];
  prefetch_ggsw_2_2_params_paired<polynomial_size, glwe_dimension, level_count>(
      key_pre, bootstrapping_key, 0);

  // ── Main PBS loop ──────────────────────────────────────────────────────────
  for (int i = 0; i < lwe_dimension; i++) {
    // Syncs only the warps participating on each fft (threads with the same
    // threadIdx.y, so groups of 64 threads): protects this group's shared
    // accumulator and the regions its own threads read at the end of the
    // previous iteration.
    sync_coupled_warps();
    // Broadcast load: all 128 threads read the same slot of the precomputed
    // table — single smem transaction, no warp shuffle, no conditional.
    uint32_t a_hat = a_hat_table[i];

    // Monomial mul using a compact precalculated table as in keybundle
    const uint32_t full_cycles = a_hat >> params::log2_degree;
    const uint32_t remainder = a_hat & (params::degree - 1);
    const uint32_t jump =
        full_cycles * params::degree + params::degree - remainder;
    constexpr uint32_t log2_block_size =
        params::log2_degree - log2_int(params::opt);
    const uint32_t base_chunk = (jump + threadIdx.x) >> log2_block_size;
    uint32_t reg_rotated[params::opt];
    multiply_by_monomial_negacyclic_and_sub_polynomial_both_in_regs_precalc_compact<
        uint32_t, params::opt, params::degree / params::opt>(
        shared_accumulator, reg_acc_running, reg_rotated,
        precalc_coefs + base_chunk, a_hat);

    // Quantize the rotated value to baselog balanced form for the gadget.
    init_decomposer_state_inplace_2_2_params<uint32_t, params::opt,
                                             params::degree / params::opt,
                                             base_log, level_count>(
        reg_rotated);

    // In 2_2 params we can make a simplified decomposition, since the
    // init decomposition already does generates the final version.
    double2 fft_out_regs[params::opt / 2];
    decompose_balanced_simplified<params>(fft_out_regs, reg_rotated);

    // Forward: ends with the paired layout (both components per thread).
    FFT16x16x4_fwd_paired_for_pbs(fft_out_regs, tw_shared, tw_cache_r0,
                                  smem_xpose, smem_xpose_pong, smem_xpose0_pong,
                                  smem_xpose1_pong, small_w, tw_cache_r7,
                                  tw_cache_r3, tw_cache_r11, tw_cache_r1);

    // Both GGSW outputs in registers: no exchange, no block barrier here.
    double2 buffer_regs[params::opt / 2];
    mul_ggsw_glwe_in_fourier_domain_2_2_params_paired<
        polynomial_size, glwe_dimension, level_count>(
        fft_out_regs, buffer_regs, key_pre, bootstrapping_key, i);

    // Issue the next iteration's key loads now; the index is clamped so the
    // last iteration re-reads its own slice instead of running past the key.
    prefetch_ggsw_2_2_params_paired<polynomial_size, glwe_dimension,
                                    level_count>(
        key_pre, bootstrapping_key,
        min(i + 1, static_cast<int>(lwe_dimension) - 1));

    // Inverse: returns this group's component in the time register
    // convention (register j holds position bitreversal16(j)*64 + tid).
    FFT16x16x4_inv_paired_for_pbs(buffer_regs, tw_shared, tw_cache_r0,
                                  smem_xpose, smem_xpose_other, smem_xpose_pong,
                                  small_w, tw_cache_r7, tw_cache_r3,
                                  tw_cache_r11, tw_cache_r1);

    // Last iteration requires the final accumulation in 64-bit precision.
    bool is_last_iter = (i + 1 >= lwe_dimension);

    if (is_last_iter) {
      // final_accumulator aliases this group's first-transpose region, last
      // read by both groups' inverse transforms: wait for all of them.
      __syncthreads();
      constexpr int upshift = sizeof(Torus) * 8 - 32;
#pragma unroll
      for (int j = 0; j < params::opt / 2; j++) {
        Torus torus_real = 0, torus_imag = 0;
        typecast_double_round_to_torus<Torus>(buffer_regs[j].x, torus_real);
        typecast_double_round_to_torus<Torus>(buffer_regs[j].y, torus_imag);
        int k = bitreversal16(j);
        Torus prev_real_high = static_cast<Torus>(reg_acc_running[k])
                               << upshift;
        Torus prev_imag_high =
            static_cast<Torus>(reg_acc_running[k + params::opt / 2]) << upshift;
        int pos_real = threadIdx.x + k * (params::degree / params::opt);
        int pos_imag = pos_real + params::degree / 2;
        final_accumulator[pos_real] = prev_real_high + torus_real;
        final_accumulator[pos_imag] = prev_imag_high + torus_imag;
      }
    } else {
      // For all intermediate steps we round the accumulator to uint32_t
      // With 2_2 params we only need base_log bits + round
      // and baselog + round is < 32
#pragma unroll
      for (int j = 0; j < params::opt / 2; j++) {
        uint32_t torus_real = 0, torus_imag = 0;
        typecast_double_round_to_torus<uint32_t>(buffer_regs[j].x, torus_real);
        typecast_double_round_to_torus<uint32_t>(buffer_regs[j].y, torus_imag);
        int k = bitreversal16(j);
        reg_acc_running[k] += torus_real;
        reg_acc_running[k + params::opt / 2] += torus_imag;
      }
#pragma unroll
      for (int k = 0; k < params::opt; k++) {
        shared_accumulator[threadIdx.x + k * (params::degree / params::opt)] =
            reg_acc_running[k];
      }
    }
  }

  // Sample extraction follows the same logic than other pbs. The mask
  // (threadIdx.y < glwe_dimension) and body threads take different paths
  // below, so the block is synchronized once here for all of them
  __syncthreads();
  if (blockIdx.z == 0) {
    auto block_lwe_array_out =
        &lwe_array_out[lwe_output_indexes[blockIdx.x] *
                           (glwe_dimension * polynomial_size + 1) +
                       threadIdx.y * polynomial_size];

    if (threadIdx.y < glwe_dimension) {
      sample_extract_mask<Torus, params, false>(block_lwe_array_out,
                                                final_accumulator);

      if (num_many_lut > 1) {
        for (int n = 1; n < num_many_lut; n++) {
          auto next_lwe_array_out =
              lwe_array_out +
              (n * gridDim.x * (glwe_dimension * polynomial_size + 1));
          auto next_block_lwe_array_out =
              &next_lwe_array_out[lwe_output_indexes[blockIdx.x] *
                                      (glwe_dimension * polynomial_size + 1) +
                                  threadIdx.y * polynomial_size];
          sample_extract_mask<Torus, params, false>(
              next_block_lwe_array_out, final_accumulator, 1, n * lut_stride);
        }
      }
    } else if (threadIdx.y == glwe_dimension) {
      sample_extract_body<Torus, params>(block_lwe_array_out, final_accumulator,
                                         0);

      if (num_many_lut > 1) {
        for (int n = 1; n < num_many_lut; n++) {
          auto next_lwe_array_out =
              lwe_array_out +
              (n * gridDim.x * (glwe_dimension * polynomial_size + 1));
          auto next_block_lwe_array_out =
              &next_lwe_array_out[lwe_output_indexes[blockIdx.x] *
                                      (glwe_dimension * polynomial_size + 1) +
                                  threadIdx.y * polynomial_size];
          sample_extract_body<Torus, params>(
              next_block_lwe_array_out, final_accumulator, 0, n * lut_stride);
        }
      }
    }
  }
}

// ─────────────────────────────────────────────────────────────────────────────
//  Multi-level 2_2 specialized kernel: the kernel above extended to two
//  decomposition levels (N=2048, k=1, l=2), for the parameter sets that trade
//  a second level for a smaller base_log (12 to 15).
//
//  Same block (64, 2, 1), same shared-memory layout and size, same key layout
//  (batch_FFT16x16x4_classical_2_2_specialized, the levels of an iteration
//  stored one after the other, the level of the least significant digit
//  first), same uint32 running accumulator: 2 * base_log + 1 <= 32 bits are
//  read by the decomposition. What changes is the forward transform and the
//  product (fft16x16x4.cuh, "Multi-level variants"):
//    - both digits go through the first two stages of the paired transform
//      together, the first through the group's first region, the second
//      through its pong region, in the private-slot layout, so that the two
//      forward transforms cost the barriers of one;
//    - after the pairing barrier, the radix-4 stage and the GGSW product go
//      one quartet of frequencies and one digit at a time, which keeps the
//      kernel at 255 registers with no spill (the eight frequencies of a digit
//      at once measured 10% slower, both digits of a frequency together 8%);
//    - the two digits come from decompose_two_levels_fast.
//  Five barriers per iteration, as at level 1.
//
//  level_count is a template parameter (1 or 2); the automatic dispatch only
//  runs level 2 through this kernel.
// ─────────────────────────────────────────────────────────────────────────────

// The four key polynomials of one GGSW level at this thread's first slot, for
// the external product after the paired forward transform: K[row][column], the
// column being the output component. Frequency j of a thread sits at slot
// tid + 64*(j + 8*threadIdx.y) of each of them, so a warp reads 512
// contiguous bytes per load.
struct specialized_2_2_ggsw_level_slices {
  const double2 *k00, *k01, *k10, *k11;
};

// level_slot 0 is the level stored first, the one of the least significant
// digit.
template <uint32_t level_count>
__device__ __forceinline__ specialized_2_2_ggsw_level_slices
specialized_2_2_ggsw_level(const double2 *__restrict__ bootstrapping_key,
                           int iteration, int level_slot) {
  constexpr int half_degree = 1024;
  const double2 *level =
      bootstrapping_key +
      static_cast<size_t>(iteration) * (4 * level_count * half_degree) +
      level_slot * (4 * half_degree);
  const int own_col = threadIdx.y ? half_degree : 0;
  const int other_col = half_degree - own_col;
  const int slot = threadIdx.x + 64 * 8 * threadIdx.y;
  const double2 *row0 = level + slot;
  const double2 *row1 = row0 + 2 * half_degree;
  return {row0 + own_col, row0 + other_col, row1 + own_col, row1 + other_col};
}

// Product of one digit with one GGSW level over the frequencies [first, last)
// of a thread:
//   out_own   (+)= mask * K[0][own]   + body * K[1][own]
//   out_other (+)= body * K[1][other] + mask * K[0][other]
// x_mask[j - first] and x_body[j - first] hold frequency j; out[j] is this
// group's output component, out[j + 8] the other group's.
template <bool accumulate, int first, int last>
__device__ __forceinline__ void
specialized_2_2_ggsw_level_product(const double2 *x_mask, const double2 *x_body,
                                   double2 *out,
                                   const specialized_2_2_ggsw_level_slices &k) {
  auto mul = [](double2 a, double2 b) {
    return make_double2(__fma_rn(a.x, b.x, -a.y * b.y),
                        __fma_rn(a.x, b.y, a.y * b.x));
  };
  auto mul_add = [](double2 acc, double2 a, double2 b) {
    double real = __fma_rn(a.x, b.x, acc.x);
    real = __fma_rn(-a.y, b.y, real);
    double imag = __fma_rn(a.x, b.y, acc.y);
    imag = __fma_rn(a.y, b.x, imag);
    return make_double2(real, imag);
  };
#pragma unroll
  for (int j = first; j < last; j++) {
    const int at = 64 * j;
    const double2 mask = x_mask[j - first];
    const double2 body = x_body[j - first];
    if constexpr (accumulate) {
      out[j] = mul_add(mul_add(out[j], mask, k.k00[at]), body, k.k10[at]);
      out[j + 8] =
          mul_add(mul_add(out[j + 8], body, k.k11[at]), mask, k.k01[at]);
    } else {
      out[j] = mul_add(mul(mask, k.k00[at]), body, k.k10[at]);
      out[j + 8] = mul_add(mul(body, k.k11[at]), mask, k.k01[at]);
    }
  }
}

template <typename Torus, class params, uint32_t base_log, uint32_t level_count>
__global__ SPECIALIZED_2_2_PARAMS_LAUNCH_BOUNDS void
device_programmable_bootstrap_2_2_specialized_multi_level(
    Torus *lwe_array_out, const Torus *__restrict__ lwe_output_indexes,
    const Torus *__restrict__ lut_vector,
    const Torus *__restrict__ lut_vector_indexes,
    const Torus *__restrict__ lwe_array_in,
    const Torus *__restrict__ lwe_input_indexes,
    const double2 *__restrict__ bootstrapping_key, uint32_t lwe_dimension,
    uint32_t num_many_lut, uint32_t lut_stride,
    PBS_MS_REDUCTION_T noise_reduction_type) {

  static_assert(level_count == 1 || level_count == 2,
                "the multi-level 2_2 specialized kernel supports 1 or 2 "
                "levels");
  constexpr uint32_t polynomial_size = 2048;
  constexpr uint32_t glwe_dimension = 1;
  const int fft_id = threadIdx.y;

  extern __shared__ int8_t sharedmem[];
  double *smem = reinterpret_cast<double *>(sharedmem);

  // Twist-folded twiddle table, shared by both groups.
  const double2 *tw_shared = reinterpret_cast<const double2 *>(smem);

  // The four transpose regions: xpose_y takes the first digit of group y and
  // the inverse, xpose_pong_y its second digit.
  double *smem_xpose0 =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE0_OFFSET_DOUBLES;
  double *smem_xpose1 =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE1_OFFSET_DOUBLES;
  double *smem_xpose0_pong =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE0_PONG_OFFSET_DOUBLES;
  double *smem_xpose1_pong =
      smem + SPECIALIZED_2_2_PARAMS_SMEM_XPOSE1_PONG_OFFSET_DOUBLES;
  double *smem_xpose = (fft_id == 0) ? smem_xpose0 : smem_xpose1;
  double *smem_xpose_other = (fft_id == 0) ? smem_xpose1 : smem_xpose0;
  double *smem_xpose_pong = (fft_id == 0) ? smem_xpose0_pong : smem_xpose1_pong;

  // Fixed home of the final uint64 accumulator: this group's first region,
  // free once the last inverse transform has read it back.
  Torus *final_accumulator = reinterpret_cast<Torus *>(smem_xpose);

  // Per-y uint32 accumulator slice (2048 elements per y-group)
  uint32_t *shared_accumulator_all = reinterpret_cast<uint32_t *>(
      smem + SPECIALIZED_2_2_PARAMS_SMEM_ACC_OFFSET_DOUBLES);
  uint32_t *shared_accumulator =
      shared_accumulator_all + fft_id * polynomial_size;

  // Sign table of the rotation: 3 bands of 32 int8_t = [-1, +1, -1], one entry
  // per 64-position chunk.
  int8_t *precalc_coefs = reinterpret_cast<int8_t *>(
      smem + SPECIALIZED_2_2_PARAMS_SMEM_PRECALC_OFFSET_DOUBLES);

  // Modswitched a_hat table, one uint16 per LWE coefficient (a_hat < 2N).
  static_assert(params::log2_degree + 1 <= 16,
                "the a_hat table stores the modulus switch to 2N in 16 bits");
  uint16_t *a_hat_table = reinterpret_cast<uint16_t *>(
      smem + SPECIALIZED_2_2_PARAMS_SMEM_AHAT_OFFSET_DOUBLES);

  // Cooperative twiddle load (128-thread loader), then a block-wide sync. The
  // per-group syncs use named ids 1/2 and the un-pairing ids 3/4, which need
  // no initialization.
  fft16x16x4_load_shared_twiddles_folded_128t(smem);
  __syncthreads();

  // The six W64 roots of the paired radix-4 stage, in registers.
  double2 small_w[6];
  fft16x16x4_load_small_twiddles(small_w);

  // Per-block input & LUT slices
  const Torus *block_lwe_array_in =
      &lwe_array_in[lwe_input_indexes[blockIdx.x] * (lwe_dimension + 1)];
  const Torus *block_lut_vector =
      &lut_vector[lut_vector_indexes[blockIdx.x] * params::degree *
                  (glwe_dimension + 1)];

  constexpr auto log_modulus = params::log2_degree + 1;
  Torus b_hat = 0;
  Torus correction = 0;
  if (noise_reduction_type == PBS_MS_REDUCTION_T::CENTERED) {
    // Block-cooperative reduction; the head of the accumulator region is the
    // scratch, it is not written until after this call returns.
    Torus *ms_scratch = reinterpret_cast<Torus *>(shared_accumulator_all);
    correction =
        centered_binary_modulus_switch_body_correction_to_add_cooperative<
            Torus, /*num_warps=*/4>(block_lwe_array_in, lwe_dimension,
                                    log_modulus, ms_scratch);
  }
  modulus_switch(block_lwe_array_in[lwe_dimension] + correction, b_hat,
                 log_modulus);

  uint32_t reg_acc_running[params::opt];
  divide_by_monomial_negacyclic_2_2_params_throughput<
      Torus, uint32_t, params::opt, params::degree / params::opt>(
      reg_acc_running, &block_lut_vector[threadIdx.y * params::degree], b_hat);

#pragma unroll
  for (int i = 0; i < params::opt; i++) {
    shared_accumulator[threadIdx.x + i * (params::degree / params::opt)] =
        reg_acc_running[i];
  }

  // Cooperative modulus switch of the mask (both components rotate alike) and
  // the sign table.
  {
    const int linear_tid = threadIdx.x + threadIdx.y * blockDim.x;
    for (int idx = linear_tid; idx < static_cast<int>(lwe_dimension);
         idx += 128) {
      Torus a_hat_full = 0;
      modulus_switch(block_lwe_array_in[idx], a_hat_full, log_modulus);
      a_hat_table[idx] = static_cast<uint16_t>(a_hat_full);
    }
    if (linear_tid < 32) {
      precalc_coefs[linear_tid + 0] = -1;
      precalc_coefs[linear_tid + 32] = 1;
      precalc_coefs[linear_tid + 64] = -1;
    }
  }
  __syncthreads();

  // Row 0 of the folded twiddle table, conj(psi^tid), lives in a register.
  const double2 tw_cache_r0 = conjugate(twisting_twiddles[threadIdx.x]);

  // Slots of the private-slot layout (fft16x16x4.cuh).
  double2 *region_p = reinterpret_cast<double2 *>(smem_xpose);
  double2 *region_p_other = reinterpret_cast<double2 *>(smem_xpose_other);
  double2 *region_q = reinterpret_cast<double2 *>(smem_xpose_pong);
  const double2 *region_p0 = reinterpret_cast<const double2 *>(smem_xpose0);
  const double2 *region_p1 = reinterpret_cast<const double2 *>(smem_xpose1);
  const double2 *region_q0 =
      reinterpret_cast<const double2 *>(smem_xpose0_pong);
  const double2 *region_q1 =
      reinterpret_cast<const double2 *>(smem_xpose1_pong);
  int own_even, own_odd, quartet[2], member[4];
  fft16x16x4_ml_own_bases(threadIdx.x, own_even, own_odd);
  fft16x16x4_ml_paired_bases(threadIdx.x, threadIdx.y, quartet, member);

  // ── Main PBS loop ──────────────────────────────────────────────────────────
  for (int i = 0; i < lwe_dimension; i++) {
    // Group barrier: protects this group's shared accumulator and the regions
    // its own threads read at the end of the previous iteration.
    sync_coupled_warps();
    uint32_t a_hat = a_hat_table[i];

    // Monomial mul using a compact precalculated table as in keybundle
    const uint32_t full_cycles = a_hat >> params::log2_degree;
    const uint32_t remainder = a_hat & (params::degree - 1);
    const uint32_t jump =
        full_cycles * params::degree + params::degree - remainder;
    constexpr uint32_t log2_block_size =
        params::log2_degree - log2_int(params::opt);
    const uint32_t base_chunk = (jump + threadIdx.x) >> log2_block_size;
    uint32_t reg_rotated[params::opt];
    multiply_by_monomial_negacyclic_and_sub_polynomial_both_in_regs_precalc_compact<
        uint32_t, params::opt, params::degree / params::opt>(
        shared_accumulator, reg_acc_running, reg_rotated,
        precalc_coefs + base_chunk, a_hat);

    // Key of this iteration, the first digit's level first (at level 1 both
    // name the one level).
    const specialized_2_2_ggsw_level_slices key_first =
        specialized_2_2_ggsw_level<level_count>(bootstrapping_key, i, 0);
    const specialized_2_2_ggsw_level_slices key_second =
        specialized_2_2_ggsw_level<level_count>(bootstrapping_key, i,
                                                level_count - 1);

    // Digits of the decomposition, fft_first the least significant.
    double2 fft_first[params::opt / 2];
    double2 fft_second[params::opt / 2];
    if constexpr (level_count == 2) {
      decompose_two_levels_fast<params, base_log>(fft_first, fft_second,
                                                  reg_rotated);
    } else {
      init_decomposer_state_inplace_2_2_params<uint32_t, params::opt,
                                               params::degree / params::opt,
                                               base_log, level_count>(
          reg_rotated);
      decompose_balanced_simplified<params>(fft_first, reg_rotated);
    }

    // First two stages of the digits: the first through this group's xpose
    // region, the second through its pong region.
    fft16x16x4_ml_fwd_stage1<level_count>(fft_first, fft_second, tw_shared,
                                          tw_cache_r0, region_p, region_q);
    sync_coupled_warps();
    fft16x16x4_ml_fwd_stage2<level_count>(fft_first, fft_second, region_p,
                                          region_q, own_even, own_odd);
    // The pairing: both groups read both components.
    __syncthreads();

    // Radix-4 stage and product, one quartet of frequencies and one digit at
    // a time. Both outputs of the external product: [0..7] this group's
    // component, [8..15] the other group's.
    double2 buffer_regs[params::opt / 2];
#define SPECIALIZED_2_2_MULTI_LEVEL_QUARTET(H)                                 \
  {                                                                            \
    double2 q[8];                                                              \
    fft16x16x4_ml_paired_quartet(q, region_p0, region_p1, quartet, member,     \
                                 small_w, H);                                  \
    specialized_2_2_ggsw_level_product<false, 4 * H, 4 * H + 4>(               \
        q, q + 4, buffer_regs, key_first);                                     \
    if constexpr (level_count == 2) {                                          \
      fft16x16x4_ml_paired_quartet(q, region_q0, region_q1, quartet, member,   \
                                   small_w, H);                                \
      specialized_2_2_ggsw_level_product<true, 4 * H, 4 * H + 4>(              \
          q, q + 4, buffer_regs, key_second);                                  \
    }                                                                          \
  }
    SPECIALIZED_2_2_MULTI_LEVEL_QUARTET(0)
    SPECIALIZED_2_2_MULTI_LEVEL_QUARTET(1)
#undef SPECIALIZED_2_2_MULTI_LEVEL_QUARTET

    fft16x16x4_ml_inv_unpair(buffer_regs, region_p, region_p_other, small_w,
                             quartet, member);
    fft16x16x4_ml_inv_tail(buffer_regs, tw_shared, tw_cache_r0, region_p,
                           own_even, own_odd);

    // Last iteration requires the final accumulation in 64-bit precision.
    bool is_last_iter = (i + 1 >= lwe_dimension);

    if (is_last_iter) {
      // final_accumulator aliases this group's first region, last read by
      // both groups' inverse transforms: wait for all of them.
      __syncthreads();
      constexpr int upshift = sizeof(Torus) * 8 - 32;
#pragma unroll
      for (int j = 0; j < params::opt / 2; j++) {
        Torus torus_real = 0, torus_imag = 0;
        typecast_double_round_to_torus<Torus>(buffer_regs[j].x, torus_real);
        typecast_double_round_to_torus<Torus>(buffer_regs[j].y, torus_imag);
        int k = bitreversal16(j);
        Torus prev_real_high = static_cast<Torus>(reg_acc_running[k])
                               << upshift;
        Torus prev_imag_high =
            static_cast<Torus>(reg_acc_running[k + params::opt / 2]) << upshift;
        int pos_real = threadIdx.x + k * (params::degree / params::opt);
        int pos_imag = pos_real + params::degree / 2;
        final_accumulator[pos_real] = prev_real_high + torus_real;
        final_accumulator[pos_imag] = prev_imag_high + torus_imag;
      }
    } else {
      // Intermediate steps round the accumulator to uint32: the decomposition
      // reads level_count * base_log bits + round, at most 31.
#pragma unroll
      for (int j = 0; j < params::opt / 2; j++) {
        uint32_t torus_real = 0, torus_imag = 0;
        typecast_double_round_to_torus<uint32_t>(buffer_regs[j].x, torus_real);
        typecast_double_round_to_torus<uint32_t>(buffer_regs[j].y, torus_imag);
        int k = bitreversal16(j);
        reg_acc_running[k] += torus_real;
        reg_acc_running[k + params::opt / 2] += torus_imag;
      }
#pragma unroll
      for (int k = 0; k < params::opt; k++) {
        shared_accumulator[threadIdx.x + k * (params::degree / params::opt)] =
            reg_acc_running[k];
      }
    }
  }

  // Sample extraction as in the level-1 kernel. The mask and body threads take
  // different paths below, so the block is synchronized once here for all.
  __syncthreads();
  if (blockIdx.z == 0) {
    auto block_lwe_array_out =
        &lwe_array_out[lwe_output_indexes[blockIdx.x] *
                           (glwe_dimension * polynomial_size + 1) +
                       threadIdx.y * polynomial_size];

    if (threadIdx.y < glwe_dimension) {
      sample_extract_mask<Torus, params, false>(block_lwe_array_out,
                                                final_accumulator);

      if (num_many_lut > 1) {
        for (int n = 1; n < num_many_lut; n++) {
          auto next_lwe_array_out =
              lwe_array_out +
              (n * gridDim.x * (glwe_dimension * polynomial_size + 1));
          auto next_block_lwe_array_out =
              &next_lwe_array_out[lwe_output_indexes[blockIdx.x] *
                                      (glwe_dimension * polynomial_size + 1) +
                                  threadIdx.y * polynomial_size];
          sample_extract_mask<Torus, params, false>(
              next_block_lwe_array_out, final_accumulator, 1, n * lut_stride);
        }
      }
    } else if (threadIdx.y == glwe_dimension) {
      sample_extract_body<Torus, params>(block_lwe_array_out, final_accumulator,
                                         0);

      if (num_many_lut > 1) {
        for (int n = 1; n < num_many_lut; n++) {
          auto next_lwe_array_out =
              lwe_array_out +
              (n * gridDim.x * (glwe_dimension * polynomial_size + 1));
          auto next_block_lwe_array_out =
              &next_lwe_array_out[lwe_output_indexes[blockIdx.x] *
                                      (glwe_dimension * polynomial_size + 1) +
                                  threadIdx.y * polynomial_size];
          sample_extract_body<Torus, params>(
              next_block_lwe_array_out, final_accumulator, 0, n * lut_stride);
        }
      }
    }
  }
}

// Applies the kernel's fixed attributes, reporting a failure the same way the
// launch path does. The attributes are compile-time constants, so this runs
// once at scratch time (see configure_2_2_specialized_kernel_for_base_log),
// never on the launch hot path.
template <typename Torus, class params, uint32_t base_log,
          uint32_t level_count = 1>
__host__ void
configure_2_2_specialized_kernel(const CudaLweBootstrapKeyParamsFFI &bsk_params,
                                 const char *file, int line) {
  // Last line of defence for the bound the selection predicate
  // (pbs_2_2_specialized_params_checker) already enforces: the a_hat
  // region is sized from MAX_LWE_DIMENSION, so a larger dimension reaching
  // here would have the kernel write past it instead of falling back.
  PANIC_IF_FALSE(bsk_params.input_lwe_dimension <=
                     SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION,
                 "Cuda error (2_2 specialized PBS): lwe_dimension=%u "
                 "exceeds SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION=%u; this "
                 "launch path must not be selected for it",
                 bsk_params.input_lwe_dimension,
                 SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION);

  // Level 1 runs the level-1 kernel, level 2 the multi-level one; both take
  // the same arguments and shared memory.
  auto kernel = [] {
    if constexpr (level_count == 1)
      return device_programmable_bootstrap_2_2_specialized<Torus, params,
                                                           base_log>;
    else
      return device_programmable_bootstrap_2_2_specialized_multi_level<
          Torus, params, base_log, level_count>;
  }();
  auto check_configure_error = [&](cudaError_t err, const char *step) {
    check_2_2_specialized_error(err, step, bsk_params, dim3(0, 0, 0),
                                dim3(0, 0, 0),
                                SPECIALIZED_2_2_PARAMS_SMEM_BYTES, file, line);
  };

  check_configure_error(
      cudaFuncSetAttribute(kernel, cudaFuncAttributeMaxDynamicSharedMemorySize,
                           static_cast<int>(SPECIALIZED_2_2_PARAMS_SMEM_BYTES)),
      "cudaFuncSetAttribute(MaxDynamicSharedMemorySize)");
  check_configure_error(
      cudaFuncSetAttribute(kernel,
                           cudaFuncAttributePreferredSharedMemoryCarveout,
                           cudaSharedmemCarveoutMaxShared),
      "cudaFuncSetAttribute(PreferredSharedMemoryCarveout)");
  check_configure_error(
      cudaFuncSetCacheConfig(kernel, cudaFuncCachePreferShared),
      "cudaFuncSetCacheConfig");
}

// Scratch-time dispatch of the configuration above over the supported base_log
// instantiations, on the current device.
template <typename Torus>
__host__ void configure_2_2_specialized_kernel_for_base_log(
    const CudaLweBootstrapKeyParamsFFI &bsk_params, const char *file,
    int line) {
  if (bsk_params.polynomial_size == SPECIALIZED_4096_POLYNOMIAL_SIZE) {
    configure_specialized_4096_kernel_for_base_log<Torus>(bsk_params);
    return;
  }
  using mp_params = AccumulatorDegree<2048>;
  if (bsk_params.level_count == 2) {
    switch (bsk_params.base_log) {
    case 12:
      configure_2_2_specialized_kernel<Torus, mp_params, 12, 2>(bsk_params,
                                                                file, line);
      break;
    case 13:
      configure_2_2_specialized_kernel<Torus, mp_params, 13, 2>(bsk_params,
                                                                file, line);
      break;
    case 14:
      configure_2_2_specialized_kernel<Torus, mp_params, 14, 2>(bsk_params,
                                                                file, line);
      break;
    case 15:
      configure_2_2_specialized_kernel<Torus, mp_params, 15, 2>(bsk_params,
                                                                file, line);
      break;
    default:
      PANIC("Unsupported base_log value for the level-2 2_2 specialized "
            "kernel");
    }
    return;
  }
  switch (bsk_params.base_log) {
  case 21:
    configure_2_2_specialized_kernel<Torus, mp_params, 21>(bsk_params, file,
                                                           line);
    break;
  case 22:
    configure_2_2_specialized_kernel<Torus, mp_params, 22>(bsk_params, file,
                                                           line);
    break;
  case 23:
    configure_2_2_specialized_kernel<Torus, mp_params, 23>(bsk_params, file,
                                                           line);
    break;
  case 24:
    configure_2_2_specialized_kernel<Torus, mp_params, 24>(bsk_params, file,
                                                           line);
    break;
  case 25:
    configure_2_2_specialized_kernel<Torus, mp_params, 25>(bsk_params, file,
                                                           line);
    break;
  default:
    PANIC("Unsupported base_log value for the 2_2 specialized kernel");
  }
}

template <typename Torus, class params, sharedMemDegree SMD, bool first_iter>
__global__ void __launch_bounds__(params::degree / params::opt)
    device_programmable_bootstrap_step_one(
        const Torus *__restrict__ lut_vector,
        const Torus *__restrict__ lut_vector_indexes,
        const Torus *__restrict__ lwe_array_in,
        const Torus *__restrict__ lwe_input_indexes, Torus *global_accumulator,
        double2 *global_join_buffer, uint32_t lwe_iteration,
        uint32_t lwe_dimension, uint32_t polynomial_size, uint32_t base_log,
        uint32_t level_count, int8_t *device_mem,
        uint64_t device_memory_size_per_block,
        PBS_MS_REDUCTION_T noise_reduction_type) {

  // We use shared memory for the polynomials that are used often during the
  // bootstrap, since shared memory is kept in L1 cache and accessing it is
  // much faster than global memory
  extern __shared__ int8_t sharedmem[];
  int8_t *selected_memory;
  uint32_t glwe_dimension = gridDim.y - 1;

  if constexpr (SMD == FULLSM) {
    selected_memory = sharedmem;
  } else {
    int block_index = blockIdx.z + blockIdx.y * gridDim.z +
                      blockIdx.x * gridDim.z * gridDim.y;
    selected_memory = &device_mem[block_index * device_memory_size_per_block];
  }

  Torus *accumulator = (Torus *)selected_memory;
  double2 *accumulator_fft =
      (double2 *)accumulator +
      (ptrdiff_t)(sizeof(Torus) * polynomial_size / sizeof(double2));

  if constexpr (SMD == PARTIALSM)
    accumulator_fft = (double2 *)sharedmem;

  // The third dimension of the block is used to determine on which ciphertext
  // this block is operating, in the case of batch bootstraps
  const Torus *block_lwe_array_in =
      &lwe_array_in[lwe_input_indexes[blockIdx.x] * (lwe_dimension + 1)];

  const Torus *block_lut_vector =
      &lut_vector[lut_vector_indexes[blockIdx.x] * params::degree *
                  (glwe_dimension + 1)];

  Torus *global_slice =
      global_accumulator +
      (blockIdx.y + blockIdx.x * (glwe_dimension + 1)) * params::degree;

  double2 *global_fft_slice =
      global_join_buffer + (blockIdx.y + blockIdx.z * (glwe_dimension + 1) +
                            blockIdx.x * level_count * (glwe_dimension + 1)) *
                               (polynomial_size / 2);

  if constexpr (first_iter) {
    // First iteration
    // Put "b" in [0, 2N[
    constexpr auto log_modulus = params::log2_degree + 1;
    Torus b_hat = 0;
    Torus correction = 0;
    if (noise_reduction_type == PBS_MS_REDUCTION_T::CENTERED) {
      correction = centered_binary_modulus_switch_body_correction_to_add(
          block_lwe_array_in, lwe_dimension, log_modulus);
    }
    modulus_switch(block_lwe_array_in[lwe_dimension] + correction, b_hat,
                   log_modulus);

    // The y-dimension is used to select the element of the GLWE this block will
    // compute
    divide_by_monomial_negacyclic_inplace<Torus, params::opt,
                                          params::degree / params::opt>(
        accumulator, &block_lut_vector[blockIdx.y * params::degree], b_hat,
        false);

    // Persist
    copy_polynomial<Torus, params::opt, params::degree / params::opt>(
        accumulator, global_slice);
  }

  // Put "a" in [0, 2N[
  Torus a_hat = 0;
  modulus_switch(block_lwe_array_in[lwe_iteration], a_hat,
                 params::log2_degree + 1); // 2 * params::log2_degree + 1);

  __syncthreads();

  // Perform ACC * (X^ä - 1)
  multiply_by_monomial_negacyclic_and_sub_polynomial<
      Torus, params::opt, params::degree / params::opt>(global_slice,
                                                        accumulator, a_hat);

  // Perform a rounding to increase the accuracy of the
  // bootstrapped ciphertext
  init_decomposer_state_inplace<Torus, params::opt,
                                params::degree / params::opt>(
      accumulator, base_log, level_count);

  __syncthreads();

  // Decompose the accumulator. Each block gets one level of the
  // decomposition, for the mask and the body (so block 0 will have the
  // accumulator decomposed at level 0, 1 at 1, etc.)
  GadgetMatrix<Torus, params> gadget_acc(base_log, level_count, accumulator);
  gadget_acc.decompose_and_compress_level(accumulator_fft, blockIdx.z);

  // We are using the same memory space for accumulator_fft and
  // accumulator_rotated, so we need to synchronize here to make sure they
  // don't modify the same memory space at the same time
  // Switch to the FFT space
  NSMFFT_direct<HalfDegree<params>>(accumulator_fft);

  copy_polynomial<double2, params::opt / 2, params::degree / params::opt>(
      accumulator_fft, global_fft_slice);
}

template <typename Torus, class params, sharedMemDegree SMD, bool last_iter>
__global__ void __launch_bounds__(params::degree / params::opt)
    device_programmable_bootstrap_step_two(
        Torus *lwe_array_out, const Torus *__restrict__ lwe_output_indexes,
        const Torus *__restrict__ lut_vector,
        const Torus *__restrict__ lut_vector_indexes,
        const double2 *__restrict__ bootstrapping_key,
        Torus *global_accumulator, double2 *global_join_buffer,
        uint32_t lwe_iteration, uint32_t lwe_dimension,
        uint32_t polynomial_size, uint32_t base_log, uint32_t level_count,
        int8_t *device_mem, uint64_t device_memory_size_per_block,
        uint32_t num_many_lut, uint32_t lut_stride) {

  // We use shared memory for the polynomials that are used often during the
  // bootstrap, since shared memory is kept in L1 cache and accessing it is
  // much faster than global memory
  extern __shared__ int8_t sharedmem[];
  int8_t *selected_memory;
  uint32_t glwe_dimension = gridDim.y - 1;

  if constexpr (SMD == FULLSM) {
    selected_memory = sharedmem;
  } else {
    int block_index = blockIdx.x + blockIdx.y * gridDim.x +
                      blockIdx.z * gridDim.x * gridDim.y;
    selected_memory = &device_mem[block_index * device_memory_size_per_block];
  }

  // We always compute the pointer with most restrictive alignment to avoid
  // alignment issues
  Torus *accumulator = (Torus *)selected_memory;
  double2 *accumulator_fft =
      (double2 *)accumulator +
      (ptrdiff_t)(sizeof(Torus) * params::degree / sizeof(double2));

  if constexpr (SMD == PARTIALSM)
    accumulator_fft = (double2 *)sharedmem;

  for (int level = 0; level < level_count; level++) {
    double2 *global_fft_slice =
        global_join_buffer + (level + blockIdx.x * level_count) *
                                 (glwe_dimension + 1) * (params::degree / 2);

    for (int j = 0; j < (glwe_dimension + 1); j++) {
      double2 *fft = global_fft_slice + j * params::degree / 2;

      // Get the bootstrapping key piece necessary for the multiplication
      // It is already in the Fourier domain
      auto bsk_slice =
          get_ith_mask_kth_block(bootstrapping_key, lwe_iteration, j, level,
                                 polynomial_size, glwe_dimension, level_count);
      auto bsk_poly = bsk_slice + blockIdx.y * params::degree / 2;

      polynomial_product_accumulate_in_fourier_domain<params, double2>(
          accumulator_fft, fft, bsk_poly, !level && !j);
    }
  }

  Torus *global_slice =
      global_accumulator +
      (blockIdx.y + blockIdx.x * (glwe_dimension + 1)) * params::degree;

  // Load the persisted accumulator
  copy_polynomial<Torus, params::opt, params::degree / params::opt>(
      global_slice, accumulator);

  // Perform the inverse FFT on the result of the GGSW x GLWE and add to the
  // accumulator
  NSMFFT_inverse<HalfDegree<params>>(accumulator_fft);
  add_to_torus<Torus, params>(accumulator_fft, accumulator);

  if constexpr (last_iter) {
    // Last iteration
    auto block_lwe_array_out =
        &lwe_array_out[lwe_output_indexes[blockIdx.x] *
                           (glwe_dimension * polynomial_size + 1) +
                       blockIdx.y * polynomial_size];

    if (blockIdx.y < glwe_dimension) {
      // Perform a sample extract. At this point, all blocks have the result,
      // but we do the computation at block 0 to avoid waiting for extra blocks,
      // in case they're not synchronized
      sample_extract_mask<Torus, params>(block_lwe_array_out, accumulator);
      if (num_many_lut > 1) {
        for (int i = 1; i < num_many_lut; i++) {
          auto next_lwe_array_out =
              lwe_array_out +
              (i * gridDim.x * (glwe_dimension * polynomial_size + 1));
          auto next_block_lwe_array_out =
              &next_lwe_array_out[lwe_output_indexes[blockIdx.x] *
                                      (glwe_dimension * polynomial_size + 1) +
                                  blockIdx.y * polynomial_size];

          sample_extract_mask<Torus, params>(next_block_lwe_array_out,
                                             accumulator, 1, i * lut_stride);
        }
      }
    } else if (blockIdx.y == glwe_dimension) {
      __syncthreads();
      sample_extract_body<Torus, params>(block_lwe_array_out, accumulator, 0);
      if (num_many_lut > 1) {
        for (int i = 1; i < num_many_lut; i++) {

          auto next_lwe_array_out =
              lwe_array_out +
              (i * gridDim.x * (glwe_dimension * polynomial_size + 1));
          auto next_block_lwe_array_out =
              &next_lwe_array_out[lwe_output_indexes[blockIdx.x] *
                                      (glwe_dimension * polynomial_size + 1) +
                                  blockIdx.y * polynomial_size];

          // No need to sync, it is already synchronized before the first
          // sample_extract_body call
          sample_extract_body<Torus, params>(next_block_lwe_array_out,
                                             accumulator, 0, i * lut_stride);
        }
      }
    }
  } else {
    // Persist the updated accumulator. No __syncthreads() here: this copy
    // reads `accumulator` at exactly the same per-thread indices that
    // `add_to_torus` used to write it.
    copy_polynomial<Torus, params::opt, params::degree / params::opt>(
        accumulator, global_slice);
  }
}

template <typename Torus, typename params>
__host__ uint64_t scratch_programmable_bootstrap(
    cudaStream_t stream, uint32_t gpu_index,
    pbs_buffer<Torus, CLASSICAL> **buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count, bool allocate_gpu_memory) {

  cuda_set_device(gpu_index);

  uint64_t full_sm_step_one =
      get_buffer_size_full_sm_programmable_bootstrap_step_one<Torus>(
          bsk_params.polynomial_size);
  uint64_t full_sm_step_two =
      get_buffer_size_full_sm_programmable_bootstrap_step_two<Torus>(
          bsk_params.polynomial_size);
  uint64_t partial_sm =
      get_buffer_size_partial_sm_programmable_bootstrap<Torus>(
          bsk_params.polynomial_size);

  auto max_shared_memory = cuda_get_max_shared_memory(gpu_index);

  // Configure step one
  if (max_shared_memory >= partial_sm && max_shared_memory < full_sm_step_one) {
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_one<Torus, params, PARTIALSM, true>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, partial_sm));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_one<Torus, params, PARTIALSM, true>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_one<Torus, params, PARTIALSM, false>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, partial_sm));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_one<Torus, params, PARTIALSM, false>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaGetLastError());
  } else if (max_shared_memory >= partial_sm) {
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_one<Torus, params, FULLSM, true>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, full_sm_step_one));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_one<Torus, params, FULLSM, true>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_one<Torus, params, FULLSM, false>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, full_sm_step_one));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_one<Torus, params, FULLSM, false>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaGetLastError());
  }

  // Configure step two
  if (max_shared_memory >= partial_sm && max_shared_memory < full_sm_step_two) {
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_two<Torus, params, PARTIALSM, true>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, partial_sm));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_two<Torus, params, PARTIALSM, true>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_two<Torus, params, PARTIALSM, false>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, partial_sm));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_two<Torus, params, PARTIALSM, false>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaGetLastError());
  } else if (max_shared_memory >= partial_sm) {
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_two<Torus, params, FULLSM, true>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, full_sm_step_two));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_two<Torus, params, FULLSM, true>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaFuncSetAttribute(
        device_programmable_bootstrap_step_two<Torus, params, FULLSM, false>,
        cudaFuncAttributeMaxDynamicSharedMemorySize, full_sm_step_two));
    check_cuda_error(cudaFuncSetCacheConfig(
        device_programmable_bootstrap_step_two<Torus, params, FULLSM, false>,
        cudaFuncCachePreferShared));
    check_cuda_error(cudaGetLastError());
  }

  uint64_t size_tracker = 0;
  *buffer = new pbs_buffer<Torus, CLASSICAL>(
      stream, gpu_index, bsk_params, input_lwe_ciphertext_count,
      pbs_variant_tag<PBS_VARIANT::DEFAULT>{}, allocate_gpu_memory,
      size_tracker);
  return size_tracker;
}

template <typename Torus, class params, bool first_iter>
__host__ void
execute_step_one(cudaStream_t stream, uint32_t gpu_index,
                 Torus const *lut_vector, Torus const *lut_vector_indexes,
                 Torus const *lwe_array_in, Torus const *lwe_input_indexes,
                 double2 const *bootstrapping_key, Torus *global_accumulator,
                 double2 *global_join_buffer,
                 uint32_t input_lwe_ciphertext_count,
                 const CudaLweBootstrapKeyParamsFFI &bsk_params, int8_t *d_mem,
                 int lwe_iteration, uint64_t partial_sm, uint64_t partial_dm,
                 uint64_t full_sm, uint64_t full_dm,
                 PBS_MS_REDUCTION_T noise_reduction_type) {
  PANIC_IF_FALSE(sizeof(Torus) == 8,
                 "Error: Programmable bootstrap step one only supports 64-bit "
                 "Torus type.");
  auto max_shared_memory = cuda_get_max_shared_memory(gpu_index);
  cuda_set_device(gpu_index);
  int thds = bsk_params.polynomial_size / params::opt;
  dim3 grid(input_lwe_ciphertext_count, bsk_params.glwe_dimension + 1,
            bsk_params.level_count);

  if (max_shared_memory < partial_sm) {
    device_programmable_bootstrap_step_one<Torus, params, NOSM, first_iter>
        <<<grid, thds, 0, stream>>>(
            lut_vector, lut_vector_indexes, lwe_array_in, lwe_input_indexes,
            global_accumulator, global_join_buffer, lwe_iteration,
            bsk_params.input_lwe_dimension, bsk_params.polynomial_size,
            bsk_params.base_log, bsk_params.level_count, d_mem, full_dm,
            noise_reduction_type);
  } else if (max_shared_memory < full_sm) {
    device_programmable_bootstrap_step_one<Torus, params, PARTIALSM, first_iter>
        <<<grid, thds, partial_sm, stream>>>(
            lut_vector, lut_vector_indexes, lwe_array_in, lwe_input_indexes,
            global_accumulator, global_join_buffer, lwe_iteration,
            bsk_params.input_lwe_dimension, bsk_params.polynomial_size,
            bsk_params.base_log, bsk_params.level_count, d_mem, partial_dm,
            noise_reduction_type);
  } else {
    device_programmable_bootstrap_step_one<Torus, params, FULLSM, first_iter>
        <<<grid, thds, full_sm, stream>>>(
            lut_vector, lut_vector_indexes, lwe_array_in, lwe_input_indexes,
            global_accumulator, global_join_buffer, lwe_iteration,
            bsk_params.input_lwe_dimension, bsk_params.polynomial_size,
            bsk_params.base_log, bsk_params.level_count, d_mem, 0,
            noise_reduction_type);
  }
  check_cuda_error(cudaGetLastError());
}

template <typename Torus, class params, bool last_iter>
__host__ void
execute_step_two(cudaStream_t stream, uint32_t gpu_index, Torus *lwe_array_out,
                 Torus const *lwe_output_indexes, Torus const *lut_vector,
                 Torus const *lut_vector_indexes,
                 double2 const *bootstrapping_key, Torus *global_accumulator,
                 double2 *global_join_buffer,
                 uint32_t input_lwe_ciphertext_count,
                 const CudaLweBootstrapKeyParamsFFI &bsk_params, int8_t *d_mem,
                 int lwe_iteration, uint64_t partial_sm, uint64_t partial_dm,
                 uint64_t full_sm, uint64_t full_dm, uint32_t num_many_lut,
                 uint32_t lut_stride) {
  PANIC_IF_FALSE(sizeof(Torus) == 8,
                 "Error: Programmable bootstrap step two only supports 64-bit "
                 "Torus type.");
  auto max_shared_memory = cuda_get_max_shared_memory(gpu_index);
  cuda_set_device(gpu_index);
  int thds = bsk_params.polynomial_size / params::opt;
  dim3 grid(input_lwe_ciphertext_count, bsk_params.glwe_dimension + 1);

  if (max_shared_memory < partial_sm) {
    device_programmable_bootstrap_step_two<Torus, params, NOSM, last_iter>
        <<<grid, thds, 0, stream>>>(
            lwe_array_out, lwe_output_indexes, lut_vector, lut_vector_indexes,
            bootstrapping_key, global_accumulator, global_join_buffer,
            lwe_iteration, bsk_params.input_lwe_dimension,
            bsk_params.polynomial_size, bsk_params.base_log,
            bsk_params.level_count, d_mem, full_dm, num_many_lut, lut_stride);
  } else if (max_shared_memory < full_sm) {
    device_programmable_bootstrap_step_two<Torus, params, PARTIALSM, last_iter>
        <<<grid, thds, partial_sm, stream>>>(
            lwe_array_out, lwe_output_indexes, lut_vector, lut_vector_indexes,
            bootstrapping_key, global_accumulator, global_join_buffer,
            lwe_iteration, bsk_params.input_lwe_dimension,
            bsk_params.polynomial_size, bsk_params.base_log,
            bsk_params.level_count, d_mem, partial_dm, num_many_lut,
            lut_stride);
  } else {
    device_programmable_bootstrap_step_two<Torus, params, FULLSM, last_iter>
        <<<grid, thds, full_sm, stream>>>(
            lwe_array_out, lwe_output_indexes, lut_vector, lut_vector_indexes,
            bootstrapping_key, global_accumulator, global_join_buffer,
            lwe_iteration, bsk_params.input_lwe_dimension,
            bsk_params.polynomial_size, bsk_params.base_log,
            bsk_params.level_count, d_mem, 0, num_many_lut, lut_stride);
  }
  check_cuda_error(cudaGetLastError());
}

// Launches the 2_2 specialized (throughput-oriented) classical PBS kernel.
// The caller guarantees pbs_2_2_specialized_params_checker holds for these
// parameters and that the bootstrapping key was converted to the FFT16x16x4
// 2_2 specialized layout.
template <typename Torus>
__host__ void host_programmable_bootstrap_2_2_specialized(
    cudaStream_t stream, uint32_t gpu_index, Torus *lwe_array_out,
    Torus const *lwe_output_indexes, Torus const *lut_vector,
    Torus const *lut_vector_indexes, Torus const *lwe_array_in,
    Torus const *lwe_input_indexes, double2 const *bootstrapping_key,
    pbs_buffer<Torus, CLASSICAL> *pbs_buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count, uint32_t num_many_lut,
    uint32_t lut_stride) {
  cuda_set_device(gpu_index);

  // The buffer caches the device's max shared memory at scratch time, so this
  // defence costs no device query on the launch path.
  PANIC_IF_FALSE(
      pbs_2_2_specialized_params_checker<Torus>(bsk_params,
                                                pbs_buffer->max_shared_memory),
      "Cuda error (classical PBS): the 2_2 specialized variant requires "
      "(N=2048, glwe_dimension=1, lwe_dimension <= %u, level_count=1 with "
      "base_log in [%u, %u] or level_count=2 with base_log in [%u, %u], "
      "sufficient shared memory) or (N=4096, glwe_dimension=1, "
      "level_count=1, thread block clusters).",
      SPECIALIZED_2_2_PARAMS_MAX_LWE_DIMENSION,
      SPECIALIZED_2_2_PARAMS_MIN_BASE_LOG, SPECIALIZED_2_2_PARAMS_MAX_BASE_LOG,
      SPECIALIZED_2_2_PARAMS_LEVEL_2_MIN_BASE_LOG,
      SPECIALIZED_2_2_PARAMS_LEVEL_2_MAX_BASE_LOG);

  auto noise_reduction_type = pbs_buffer->noise_reduction_type;

  if (bsk_params.polynomial_size == SPECIALIZED_4096_POLYNOMIAL_SIZE) {
    host_programmable_bootstrap_specialized_4096<Torus>(
        stream, gpu_index, lwe_array_out, lwe_output_indexes, lut_vector,
        lut_vector_indexes, lwe_array_in, lwe_input_indexes, bootstrapping_key,
        noise_reduction_type, bsk_params, input_lwe_ciphertext_count,
        num_many_lut, lut_stride);
    return;
  }

  using mp_params = AccumulatorDegree<2048>;
  int mp_thds = bsk_params.polynomial_size / mp_params::opt; // 64
  // The level dimension is inside the block: the multi-level kernel handles
  // both levels of a bootstrap.
  dim3 mp_grid(input_lwe_ciphertext_count, 1, 1);
  dim3 mp_block(mp_thds, bsk_params.glwe_dimension + 1,
                1); // (64, 2, 1) = 128 threads
  uint64_t mp_smem = SPECIALIZED_2_2_PARAMS_SMEM_BYTES;

// Names the step that failed, since every call below expands to the line the
// macro is invoked from.
#define CHECK_2_2_SPECIALIZED(call, step)                                      \
  check_2_2_specialized_error((call), (step), bsk_params, mp_grid, mp_block,   \
                              mp_smem, __FILE__, __LINE__)

// The launched size and the opt-in are both the compile-time SMEM_BYTES, never
// a per-call value: see the a_hat comment above.
// The kernel attributes were applied once at scratch time
// (configure_2_2_specialized_kernel_for_base_log); the launch only checks and
// runs.
#define LAUNCH_2_2_SPECIALIZED(BL)                                             \
  do {                                                                         \
    CHECK_2_2_SPECIALIZED(cudaGetLastError(),                                  \
                          "a CUDA call issued before this launch");            \
    device_programmable_bootstrap_2_2_specialized<Torus, mp_params, BL>        \
        <<<mp_grid, mp_block, mp_smem, stream>>>(                              \
            lwe_array_out, lwe_output_indexes, lut_vector, lut_vector_indexes, \
            lwe_array_in, lwe_input_indexes, bootstrapping_key,                \
            bsk_params.input_lwe_dimension, num_many_lut, lut_stride,          \
            noise_reduction_type);                                             \
    CHECK_2_2_SPECIALIZED(cudaGetLastError(), "the kernel launch");            \
  } while (0)
#define LAUNCH_2_2_SPECIALIZED_LEVEL_2(BL)                                     \
  do {                                                                         \
    CHECK_2_2_SPECIALIZED(cudaGetLastError(),                                  \
                          "a CUDA call issued before this launch");            \
    device_programmable_bootstrap_2_2_specialized_multi_level<                 \
        Torus, mp_params, BL, 2><<<mp_grid, mp_block, mp_smem, stream>>>(      \
        lwe_array_out, lwe_output_indexes, lut_vector, lut_vector_indexes,     \
        lwe_array_in, lwe_input_indexes, bootstrapping_key,                    \
        bsk_params.input_lwe_dimension, num_many_lut, lut_stride,              \
        noise_reduction_type);                                                 \
    CHECK_2_2_SPECIALIZED(cudaGetLastError(), "the kernel launch");            \
  } while (0)

  if (bsk_params.level_count == 2) {
    switch (bsk_params.base_log) {
    case 12:
      LAUNCH_2_2_SPECIALIZED_LEVEL_2(12);
      break;
    case 13:
      LAUNCH_2_2_SPECIALIZED_LEVEL_2(13);
      break;
    case 14:
      LAUNCH_2_2_SPECIALIZED_LEVEL_2(14);
      break;
    case 15:
      LAUNCH_2_2_SPECIALIZED_LEVEL_2(15);
      break;
    default:
      PANIC("Unsupported base_log value for the level-2 2_2 specialized "
            "kernel");
    }
  } else {
    switch (bsk_params.base_log) {
    case 21:
      LAUNCH_2_2_SPECIALIZED(21);
      break;
    case 22:
      LAUNCH_2_2_SPECIALIZED(22);
      break;
    case 23:
      LAUNCH_2_2_SPECIALIZED(23);
      break;
    case 24:
      LAUNCH_2_2_SPECIALIZED(24);
      break;
    case 25:
      LAUNCH_2_2_SPECIALIZED(25);
      break;
    default:
      PANIC("Unsupported base_log value for the 2_2 specialized kernel");
    }
  }

#undef LAUNCH_2_2_SPECIALIZED_LEVEL_2
#undef LAUNCH_2_2_SPECIALIZED
#undef CHECK_2_2_SPECIALIZED
}

// The generic DEFAULT classical PBS: the split step-one/step-two kernels, valid
// for any parameter set. Expects the bootstrapping key in the default FFT
// layout.
template <typename Torus, class params>
__host__ void host_programmable_bootstrap(
    cudaStream_t stream, uint32_t gpu_index, Torus *lwe_array_out,
    Torus const *lwe_output_indexes, Torus const *lut_vector,
    Torus const *lut_vector_indexes, Torus const *lwe_array_in,
    Torus const *lwe_input_indexes, double2 const *bootstrapping_key,
    pbs_buffer<Torus, CLASSICAL> *pbs_buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count, uint32_t num_many_lut,
    uint32_t lut_stride) {
  cuda_set_device(gpu_index);

  // With SM each block corresponds to either the mask or body, no need to
  // duplicate data for each
  uint64_t full_sm_step_one =
      get_buffer_size_full_sm_programmable_bootstrap_step_one<Torus>(
          bsk_params.polynomial_size);
  uint64_t full_sm_step_two =
      get_buffer_size_full_sm_programmable_bootstrap_step_two<Torus>(
          bsk_params.polynomial_size);

  uint64_t partial_sm =
      get_buffer_size_partial_sm_programmable_bootstrap<Torus>(
          bsk_params.polynomial_size);

  uint64_t partial_dm_step_one = full_sm_step_one - partial_sm;
  uint64_t partial_dm_step_two = full_sm_step_two - partial_sm;
  uint64_t full_dm_step_one = full_sm_step_one;
  uint64_t full_dm_step_two = full_sm_step_two;

  Torus *global_accumulator = pbs_buffer->global_accumulator;
  double2 *global_join_buffer = pbs_buffer->global_join_buffer;
  int8_t *d_mem = pbs_buffer->d_mem;
  auto noise_reduction_type = pbs_buffer->noise_reduction_type;

  for (int i = 0; i < bsk_params.input_lwe_dimension; i++) {
    if (i == 0) {
      execute_step_one<Torus, params, true>(
          stream, gpu_index, lut_vector, lut_vector_indexes, lwe_array_in,
          lwe_input_indexes, bootstrapping_key, global_accumulator,
          global_join_buffer, input_lwe_ciphertext_count, bsk_params, d_mem, i,
          partial_sm, partial_dm_step_one, full_sm_step_one, full_dm_step_one,
          noise_reduction_type);
    } else {
      execute_step_one<Torus, params, false>(
          stream, gpu_index, lut_vector, lut_vector_indexes, lwe_array_in,
          lwe_input_indexes, bootstrapping_key, global_accumulator,
          global_join_buffer, input_lwe_ciphertext_count, bsk_params, d_mem, i,
          partial_sm, partial_dm_step_one, full_sm_step_one, full_dm_step_one,
          noise_reduction_type);
    }
    if (i == bsk_params.input_lwe_dimension - 1) {
      execute_step_two<Torus, params, true>(
          stream, gpu_index, lwe_array_out, lwe_output_indexes, lut_vector,
          lut_vector_indexes, bootstrapping_key, global_accumulator,
          global_join_buffer, input_lwe_ciphertext_count, bsk_params, d_mem, i,
          partial_sm, partial_dm_step_two, full_sm_step_two, full_dm_step_two,
          num_many_lut, lut_stride);
    } else {
      execute_step_two<Torus, params, false>(
          stream, gpu_index, lwe_array_out, lwe_output_indexes, lut_vector,
          lut_vector_indexes, bootstrapping_key, global_accumulator,
          global_join_buffer, input_lwe_ciphertext_count, bsk_params, d_mem, i,
          partial_sm, partial_dm_step_two, full_sm_step_two, full_dm_step_two,
          num_many_lut, lut_stride);
    }
  }
}

#endif // CUDA_PBS_CUH
