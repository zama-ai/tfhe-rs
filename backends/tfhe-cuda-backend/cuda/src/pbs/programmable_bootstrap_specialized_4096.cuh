#ifndef CUDA_PBS_SPECIALIZED_4096_CUH
#define CUDA_PBS_SPECIALIZED_4096_CUH

#ifdef __CDT_PARSER__
#undef __CUDA_RUNTIME_H__
#include <cuda_runtime.h>
#endif

#include "cooperative_groups.h"
#include "crypto/gadget.cuh"
#include "crypto/torus.cuh"
#include "device.h"
#include "fft/bnsmfft.cuh"
#include "fft/twiddles.cuh"
#include "pbs/pbs_utilities.h"
#include "pbs/programmable_bootstrap.cuh"
#include "polynomial/functions.cuh"
#include "polynomial/parameters.cuh"
#include "polynomial/polynomial_math.cuh"
#include "types/complex/operations.cuh"

// ─────────────────────────────────────────────────────────────────────────────
//  Specialized classical PBS for N=4096, k=1, l=1 (thread block clusters)
//
//  The 2_2-like parameter sets with a 4096 polynomial. A cluster of two blocks
//  of 512 threads per bootstrap, each block owning one polynomial of the GLWE
//  accumulator: it decomposes its polynomial, transforms the digit, publishes
//  the spectrum in shared memory, and accumulates the product of its own
//  spectrum (registers) and of the peer's (distributed shared memory) with the
//  GGSW, in registers. One cluster sync per iteration.
//
//  Shared memory (112 KB, two blocks per SM on Hopper): two published spectra
//  (ping-pong), the first half of the twiddles, the uint64 accumulator. The
//  forward FFT uses as scratch the buffer it publishes into, the inverse the
//  other one; the twiddles of the level that needs the second half are read
//  from global memory.
//
//  The bootstrapping key must be in the pair-ordered layout of
//  batch_NSMFFT_classical_specialized (u of butterfly pair p at p, v at
//  p + N/4): every key load is then coalesced. The key conversion and the
//  dispatch decide through the same gate (supports_2_2_specialized_pbs).
// ─────────────────────────────────────────────────────────────────────────────

#ifdef __CUDACC_DEBUG__
#define SPECIALIZED_4096_LAUNCH_BOUNDS
#else
#define SPECIALIZED_4096_LAUNCH_BOUNDS __launch_bounds__(512, 2)
#endif

// Degree type of the kernel: 8 coefficients per thread, so 512 threads per
// block, the register budget that keeps two blocks per SM.
template <int N> class Specialized4096Degree {
public:
  constexpr static int degree = N;
  constexpr static int opt = 8;
  constexpr static int log2_degree = log2_int(N);
};

constexpr uint32_t SPECIALIZED_4096_POLYNOMIAL_SIZE = 4096;
// Instantiated base_log range, the one of the N=2048 level-1 kernel.
constexpr uint32_t SPECIALIZED_4096_MIN_BASE_LOG = 21;
constexpr uint32_t SPECIALIZED_4096_MAX_BASE_LOG = 25;

// ping + pong (N/2 complex each), N/4 twiddles, N uint64 accumulator.
constexpr uint64_t SPECIALIZED_4096_SMEM_BYTES =
    2 * (SPECIALIZED_4096_POLYNOMIAL_SIZE / 2) * sizeof(double2) +
    (SPECIALIZED_4096_POLYNOMIAL_SIZE / 4) * sizeof(double2) +
    SPECIALIZED_4096_POLYNOMIAL_SIZE * sizeof(uint64_t);
static_assert(2 * (SPECIALIZED_4096_SMEM_BYTES + 1024) <= 228u * 1024u,
              "the N=4096 specialized kernel would drop to 1 block/SM on "
              "Hopper");

// Hard constraints of the N=4096 specialized kernel: parameters, thread block
// clusters (sm_90 build and device) and shared memory.
template <typename Torus>
__host__ bool pbs_specialized_4096_params_checker(
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t max_shared_memory) {
#if CUDA_ARCH >= 900
  return sizeof(Torus) == 8 &&
         bsk_params.polynomial_size == SPECIALIZED_4096_POLYNOMIAL_SIZE &&
         bsk_params.glwe_dimension == 1 && bsk_params.level_count == 1 &&
         bsk_params.base_log >= SPECIALIZED_4096_MIN_BASE_LOG &&
         bsk_params.base_log <= SPECIALIZED_4096_MAX_BASE_LOG &&
         SPECIALIZED_4096_SMEM_BYTES <=
             static_cast<uint64_t>(max_shared_memory) &&
         cuda_check_support_thread_block_clusters();
#else
  (void)bsk_params;
  (void)max_shared_memory;
  return false;
#endif
}

#if CUDA_ARCH >= 900

// Writes a block's spectrum (the register layout NSMFFT_direct_2_2_params
// returns) to shared memory in the pair-ordered layout the peer reads through
// dsm: u of butterfly pair p at p, v at p + degree / 4.
template <class params>
__device__ __forceinline__ void
publish_fft_specialized_4096(double2 *dst, const double2 *regs) {
  int tid = threadIdx.x;
#pragma unroll
  for (int k = 0; k < params::opt / 4; k++) {
    dst[tid] = regs[k];
    dst[tid + params::degree / 4] = regs[k + params::opt / 4];
    tid = tid + params::degree / params::opt;
  }
}

// result (+)= first * second over this thread's coefficients. `second` is the
// key polynomial; its loads are issued together, before the multiplies. With
// init_accumulator `first` is this block's spectrum in registers, otherwise
// the peer's, read through distributed shared memory.
template <class params, bool init_accumulator>
__device__ __forceinline__ void polynomial_product_accumulate_specialized_4096(
    double2 *__restrict__ result, const double2 *__restrict__ first,
    const double2 *__restrict__ second) {
  constexpr int elems = params::opt / 2;
  constexpr int stride = params::degree / params::opt;
  int tid = threadIdx.x;
  double2 second_regs[elems];
#pragma unroll
  for (int i = 0; i < elems; i++)
    second_regs[i] = __ldg(&second[tid + i * stride]);
  if constexpr (init_accumulator) {
#pragma unroll
    for (int i = 0; i < elems; i++)
      result[i] = first[i] * second_regs[i];
  } else {
    double2 first_regs[elems];
#pragma unroll
    for (int i = 0; i < elems; i++)
      first_regs[i] = first[tid + i * stride];
#pragma unroll
    for (int i = 0; i < elems; i++)
      result[i] += first_regs[i] * second_regs[i];
  }
}

// G^-1(ACC) * GGSW for one iteration: the own product before the cluster sync
// (the spectrum is still in registers), the peer's after it.
template <class params>
__device__ __forceinline__ void mul_ggsw_glwe_specialized_4096(
    double2 *fft, const double2 *fft_regs, double2 *buffer_regs,
    const double2 *__restrict__ bootstrapping_key, int iteration,
    cooperative_groups::cluster_group &cluster, int this_block_rank) {
  constexpr uint32_t polynomial_size = params::degree;
  constexpr uint32_t glwe_dimension = 1;
  constexpr uint32_t level_count = 1;
  constexpr uint32_t level_id = 0;
  auto bsk_slice =
      get_ith_mask_kth_block_2_2_params<double2, polynomial_size,
                                        glwe_dimension, level_count, level_id>(
          bootstrapping_key, iteration, this_block_rank);
  polynomial_product_accumulate_specialized_4096<params, true>(
      buffer_regs, fft_regs, bsk_slice + blockIdx.y * polynomial_size / 2);

  // Both blocks have published this iteration's spectrum.
  cluster.sync();

  const int peer = (1 + this_block_rank) % (glwe_dimension + 1);
  bsk_slice =
      get_ith_mask_kth_block_2_2_params<double2, polynomial_size,
                                        glwe_dimension, level_count, level_id>(
          bootstrapping_key, iteration, peer);
  const double2 *peer_fft = cluster.map_shared_rank(fft, peer);
  polynomial_product_accumulate_specialized_4096<params, false>(
      buffer_regs, peer_fft, bsk_slice + blockIdx.y * polynomial_size / 2);
}

// Adds the inverse transform's output to the accumulator in shared memory.
template <typename Torus, class params>
__device__ __forceinline__ void
add_to_torus_specialized_4096(const double2 *m_values, Torus *result) {
  int tid = threadIdx.x;
#pragma unroll
  for (int i = 0; i < params::opt / 2; i++) {
    Torus torus_real = 0;
    typecast_double_round_to_torus<Torus>(m_values[i].x, torus_real);
    Torus torus_imag = 0;
    typecast_double_round_to_torus<Torus>(m_values[i].y, torus_imag);
    result[tid] += torus_real;
    result[tid + params::degree / 2] += torus_imag;
    tid = tid + params::degree / params::opt;
  }
}

template <typename Torus, class params, uint32_t base_log>
__global__ SPECIALIZED_4096_LAUNCH_BOUNDS void
device_programmable_bootstrap_tbc_specialized_4096(
    Torus *lwe_array_out, const Torus *__restrict__ lwe_output_indexes,
    const Torus *__restrict__ lut_vector,
    const Torus *__restrict__ lut_vector_indexes,
    const Torus *__restrict__ lwe_array_in,
    const Torus *__restrict__ lwe_input_indexes,
    const double2 *__restrict__ bootstrapping_key, uint32_t lwe_dimension,
    uint32_t num_many_lut, uint32_t lut_stride,
    PBS_MS_REDUCTION_T noise_reduction_type) {

  constexpr uint32_t polynomial_size = params::degree;
  constexpr uint32_t half_degree = polynomial_size / 2;
  constexpr uint32_t glwe_dimension = 1;
  constexpr uint32_t level_count = 1;
  constexpr uint32_t num_shared_twiddles = polynomial_size / 4;
  cooperative_groups::cluster_group cluster =
      cooperative_groups::this_cluster();
  auto this_block_rank = cluster.block_index().y;

  extern __shared__ int8_t sharedmem[];

  // The published spectra come first: the peer reads them through dsm.
  double2 *accumulator_ping = (double2 *)sharedmem;
  double2 *accumulator_pong = accumulator_ping + half_degree;
  double2 *shared_twiddles = accumulator_pong + half_degree;
  Torus *accumulator = (Torus *)(shared_twiddles + num_shared_twiddles);

  for (int k = 0; k < num_shared_twiddles / (params::degree / params::opt);
       k++) {
    shared_twiddles[threadIdx.x + k * (params::degree / params::opt)] =
        negtwiddles[threadIdx.x + k * (params::degree / params::opt)];
  }

  const Torus *block_lwe_array_in =
      &lwe_array_in[lwe_input_indexes[blockIdx.x] * (lwe_dimension + 1)];

  const Torus *block_lut_vector =
      &lut_vector[lut_vector_indexes[blockIdx.x] * params::degree *
                  (glwe_dimension + 1)];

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

  divide_by_monomial_negacyclic_inplace<Torus, params::opt,
                                        params::degree / params::opt>(
      accumulator, &block_lut_vector[blockIdx.y * params::degree], b_hat,
      false);

  Torus temp_a_hat = 0;
  for (int i = 0; i < lwe_dimension; i++) {

    constexpr int WARP_SIZE = 32;
    // Modulus switch of a warp size of elements, then broadcast
    if (i % WARP_SIZE == 0 && (i + threadIdx.x % WARP_SIZE) < lwe_dimension) {
      modulus_switch(block_lwe_array_in[i + threadIdx.x % WARP_SIZE],
                     temp_a_hat, log_modulus);
    }
    Torus a_hat = __shfl_sync(0xFFFFFFFF, temp_a_hat, i % WARP_SIZE);

    __syncthreads();
    Torus reg_acc_rotated[params::opt];
    // ACC * (X^ä - 1)
    multiply_by_monomial_negacyclic_and_sub_polynomial_in_regs<
        Torus, params::opt, params::degree / params::opt>(
        accumulator, reg_acc_rotated, a_hat);

    init_decomposer_state_inplace_2_2_params<Torus, params::opt,
                                             params::degree / params::opt,
                                             base_log, level_count>(
        reg_acc_rotated);

    // The forward FFT uses as scratch the buffer it publishes into: the peer
    // last read it two iterations ago, before the previous cluster sync. The
    // inverse uses the other buffer: the cluster sync of this iteration
    // guarantees the peer is done reading it.
    double2 *accumulator_fft = i % 2 ? accumulator_ping : accumulator_pong;
    double2 *inverse_fft_scratch = i % 2 ? accumulator_pong : accumulator_ping;
    double2 fft_out_regs[params::opt / 2];
    double2 buffer_regs[params::opt / 2];
    decompose_and_compress_level_2_2_params<Torus, params, base_log>(
        fft_out_regs, reg_acc_rotated);

    NSMFFT_direct_2_2_params<HalfDegree<params>, true>(
        accumulator_fft, fft_out_regs, shared_twiddles);
    publish_fft_specialized_4096<params>(accumulator_fft, fft_out_regs);

    mul_ggsw_glwe_specialized_4096<params>(accumulator_fft, fft_out_regs,
                                           buffer_regs, bootstrapping_key, i,
                                           cluster, this_block_rank);

    NSMFFT_inverse_2_2_params<HalfDegree<params>, true>(
        inverse_fft_scratch, buffer_regs, shared_twiddles);

    add_to_torus_specialized_4096<Torus, params>(buffer_regs, accumulator);
  }
  __syncthreads();
  auto block_lwe_array_out =
      &lwe_array_out[lwe_output_indexes[blockIdx.x] *
                         (glwe_dimension * polynomial_size + 1) +
                     blockIdx.y * polynomial_size];

  if (blockIdx.y < glwe_dimension) {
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
        sample_extract_body<Torus, params>(next_block_lwe_array_out,
                                           accumulator, 0, i * lut_stride);
      }
    }
  }
  // The peer may still read this block's published spectrum.
  cluster.sync();
}

#endif // CUDA_ARCH >= 900

// Applies the kernel's fixed attributes at scratch time.
template <typename Torus, uint32_t base_log>
__host__ void configure_specialized_4096_kernel() {
#if CUDA_ARCH >= 900
  using params = Specialized4096Degree<SPECIALIZED_4096_POLYNOMIAL_SIZE>;
  auto kernel =
      device_programmable_bootstrap_tbc_specialized_4096<Torus, params,
                                                         base_log>;
  check_cuda_error(
      cudaFuncSetAttribute(kernel, cudaFuncAttributeMaxDynamicSharedMemorySize,
                           static_cast<int>(SPECIALIZED_4096_SMEM_BYTES)));
  check_cuda_error(cudaFuncSetAttribute(
      kernel, cudaFuncAttributePreferredSharedMemoryCarveout,
      cudaSharedmemCarveoutMaxShared));
  check_cuda_error(cudaFuncSetCacheConfig(kernel, cudaFuncCachePreferShared));
#else
  PANIC("Cuda error (N=4096 specialized PBS): requires an sm_90 build");
#endif
}

template <typename Torus>
__host__ void configure_specialized_4096_kernel_for_base_log(
    const CudaLweBootstrapKeyParamsFFI &bsk_params) {
  switch (bsk_params.base_log) {
  case 21:
    configure_specialized_4096_kernel<Torus, 21>();
    break;
  case 22:
    configure_specialized_4096_kernel<Torus, 22>();
    break;
  case 23:
    configure_specialized_4096_kernel<Torus, 23>();
    break;
  case 24:
    configure_specialized_4096_kernel<Torus, 24>();
    break;
  case 25:
    configure_specialized_4096_kernel<Torus, 25>();
    break;
  default:
    PANIC("Cuda error (N=4096 specialized PBS): unsupported base_log %u",
          bsk_params.base_log);
  }
}

// Launches the N=4096 specialized kernel. The caller guarantees
// pbs_specialized_4096_params_checker holds and that the key was converted to
// the pair-ordered layout.
template <typename Torus>
__host__ void host_programmable_bootstrap_specialized_4096(
    cudaStream_t stream, uint32_t gpu_index, Torus *lwe_array_out,
    Torus const *lwe_output_indexes, Torus const *lut_vector,
    Torus const *lut_vector_indexes, Torus const *lwe_array_in,
    Torus const *lwe_input_indexes, double2 const *bootstrapping_key,
    PBS_MS_REDUCTION_T noise_reduction_type,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count, uint32_t num_many_lut,
    uint32_t lut_stride) {
#if CUDA_ARCH >= 900
  cuda_set_device(gpu_index);
  using params = Specialized4096Degree<SPECIALIZED_4096_POLYNOMIAL_SIZE>;

  cudaLaunchConfig_t config = {0};
  // One cluster of glwe_dimension + 1 blocks per bootstrap.
  config.gridDim = dim3(input_lwe_ciphertext_count, 2, 1);
  config.blockDim = dim3(SPECIALIZED_4096_POLYNOMIAL_SIZE / params::opt, 1, 1);
  config.dynamicSmemBytes = SPECIALIZED_4096_SMEM_BYTES;
  config.stream = stream;
  cudaLaunchAttribute attribute[1];
  attribute[0].id = cudaLaunchAttributeClusterDimension;
  attribute[0].val.clusterDim.x = 1;
  attribute[0].val.clusterDim.y = 2;
  attribute[0].val.clusterDim.z = 1;
  config.attrs = attribute;
  config.numAttrs = 1;

#define LAUNCH_SPECIALIZED_4096(BL)                                            \
  check_cuda_error(cudaLaunchKernelEx(                                         \
      &config,                                                                 \
      device_programmable_bootstrap_tbc_specialized_4096<Torus, params, BL>,   \
      lwe_array_out, lwe_output_indexes, lut_vector, lut_vector_indexes,       \
      lwe_array_in, lwe_input_indexes, bootstrapping_key,                      \
      bsk_params.input_lwe_dimension, num_many_lut, lut_stride,                \
      noise_reduction_type))

  switch (bsk_params.base_log) {
  case 21:
    LAUNCH_SPECIALIZED_4096(21);
    break;
  case 22:
    LAUNCH_SPECIALIZED_4096(22);
    break;
  case 23:
    LAUNCH_SPECIALIZED_4096(23);
    break;
  case 24:
    LAUNCH_SPECIALIZED_4096(24);
    break;
  case 25:
    LAUNCH_SPECIALIZED_4096(25);
    break;
  default:
    PANIC("Cuda error (N=4096 specialized PBS): unsupported base_log %u",
          bsk_params.base_log);
  }
#undef LAUNCH_SPECIALIZED_4096
#else
  PANIC("Cuda error (N=4096 specialized PBS): requires an sm_90 build");
#endif
}

#endif // CUDA_PBS_SPECIALIZED_4096_CUH
