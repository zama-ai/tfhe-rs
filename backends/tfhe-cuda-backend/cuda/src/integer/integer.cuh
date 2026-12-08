#ifndef CUDA_INTEGER_CUH
#define CUDA_INTEGER_CUH

#include "checked_arithmetic.h"
#include "crypto/keyswitch.cuh"
#include "device.h"
#include "helper_multi_gpu.h"
#include "helper_profile.cuh"
#include "integer/comparison.h"
#include "integer/integer_utilities.h"
#include "integer/negation.cuh"
#include "integer/scalar_addition.cuh"
#include "linearalgebra/addition.cuh"
#include "linearalgebra/multiplication.cuh"
#include <algorithm>

#include "pbs/pbs_128_utilities.h"
#include "polynomial/functions.cuh"
#include "utils/helper.cuh"
#include "utils/helper_multi_gpu.cuh"
#include "verification/trace.h"
#include <algorithm>
#include <functional>

/** @brief Adds the first num_radix_blocks blocks of two radix ciphertexts.
 * Degrees and noise levels are updated. This is a fully levelled addition and
 * no PBS is performed.
 * @param output destination radix-ciphertext
 * @param input_1 first operand radix-ciphertext
 * @param input_2 second operand radix-ciphertext; must have the same
 * lwe_dimension as input_1
 * @param num_radix_blocks number of blocks to add
 */
template <typename T>
__host__ void
host_addition(cudaStream_t stream, uint32_t gpu_index,
              CudaRadixCiphertextFFI *output,
              CudaRadixCiphertextFFI const *input_1,
              CudaRadixCiphertextFFI const *input_2, uint32_t num_radix_blocks,
              const uint32_t message_modulus, const uint32_t carry_modulus) {
  if (output->lwe_dimension != input_1->lwe_dimension ||
      output->lwe_dimension != input_2->lwe_dimension)
    PANIC("Cuda error: input and output num radix blocks must be the same")
  if (output->num_radix_blocks < num_radix_blocks ||
      input_1->num_radix_blocks < num_radix_blocks ||
      input_2->num_radix_blocks < num_radix_blocks)
    PANIC("Cuda error: input and output num radix blocks must be larger or "
          "equal to the num blocks to add")

  cuda_set_device(gpu_index);
  int lwe_size = output->lwe_dimension + 1;
  int num_blocks = 0, num_threads = 0;
  int num_entries = num_radix_blocks * lwe_size;
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  addition<T><<<grid, thds, 0, stream>>>(
      static_cast<T *>(output->ptr), static_cast<const T *>(input_1->ptr),
      static_cast<const T *>(input_2->ptr), num_entries);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < num_radix_blocks; i++) {
    output->degrees[i] = input_1->degrees[i] + input_2->degrees[i];
    output->noise_levels[i] =
        input_1->noise_levels[i] + input_2->noise_levels[i];
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
  VERIFICATION_TRACE_HOOK(verification::record_elementwise<T>(
      __func__, verification::Kernel::ADDITION, output, {input_1, input_2},
      num_radix_blocks));
}

/** @brief Adds a single-block radix-ciphertext to every block of a multi-block
 * radix-ciphertext. This is a fully levelled addition and no PBS is performed.
 * @param output destination radix-ciphertext
 * @param input_with_multiple_blocks multi-block operand radix-ciphertext
 * @param input_with_single_block single-block radix-ciphertext added to every
 * block of input_with_multiple_blocks
 */
template <typename T>
__host__ void host_add_the_same_block_to_all_blocks(
    cudaStream_t stream, uint32_t gpu_index, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI const *input_with_multiple_blocks,
    CudaRadixCiphertextFFI const *input_with_single_block,
    const uint32_t message_modulus, const uint32_t carry_modulus) {
  if (output->num_radix_blocks != input_with_multiple_blocks->num_radix_blocks)
    PANIC("Cuda error: input and output num radix blocks must be the same")
  if (input_with_single_block->num_radix_blocks != 1)
    PANIC(
        "Cuda error: input_with_single_block must be a single-block ciphertext")
  if (output->lwe_dimension != input_with_multiple_blocks->lwe_dimension ||
      output->lwe_dimension != input_with_single_block->lwe_dimension)
    PANIC("Cuda error: input and output lwe dimensions must be the same")

  cuda_set_device(gpu_index);
  int lwe_size = output->lwe_dimension + 1;
  int num_blocks = 0, num_threads = 0;
  int num_entries = output->num_radix_blocks * lwe_size;
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  constant_addition<T><<<grid, thds, 0, stream>>>(
      static_cast<T *>(output->ptr),
      static_cast<const T *>(input_with_multiple_blocks->ptr),
      static_cast<const T *>(input_with_single_block->ptr), lwe_size,
      num_entries);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < output->num_radix_blocks; i++) {
    output->degrees[i] = input_with_multiple_blocks->degrees[i] +
                         input_with_single_block->degrees[0];
    output->noise_levels[i] = input_with_multiple_blocks->noise_levels[i] +
                              input_with_single_block->noise_levels[0];
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
}

/** @brief Subtracts the first num_radix_blocks blocks of input_2 (rhs) from
 * input_1 (lhs). Normal subtraction for the mask, but the message is subtracted
 * by computing lhs + (z - rhs), where z = ceil(degree /
 * message_modulus) * message_modulus is a correcting term added to each block
 * body (encoded as w = z * delta) to prevent message underflow. No carry
 * propagation is performed. This is a fully levelled subtraction and no PBS is
 * performed.
 * @param output destination radix-ciphertext
 * @param input_1 lhs radix-ciphertext
 * @param input_2 rhs radix-ciphertext
 * @param num_radix_blocks number of blocks to subtract
 */
template <typename T>
__host__ void host_unchecked_sub_with_correcting_term(
    cudaStream_t stream, uint32_t gpu_index, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI const *input_1,
    CudaRadixCiphertextFFI const *input_2, uint32_t num_radix_blocks,
    uint32_t message_modulus, uint32_t carry_modulus) {

  if (output->lwe_dimension != input_1->lwe_dimension ||
      output->lwe_dimension != input_2->lwe_dimension)
    PANIC("Cuda error: input and output num radix blocks must be the same")
  if (output->num_radix_blocks < num_radix_blocks ||
      input_1->num_radix_blocks < num_radix_blocks ||
      input_2->num_radix_blocks < num_radix_blocks)
    PANIC("Cuda error: input and output num radix blocks must be larger or "
          "equal to the num blocks to add")

  cuda_set_device(gpu_index);
  int lwe_size = output->lwe_dimension + 1;
  int num_blocks = 0, num_threads = 0;
  int num_entries = num_radix_blocks * lwe_size;
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  // The kernel adds the same correcting term z to every block and borrows
  // nothing from the next one, like the CPU's per-block unchecked_sub (block
  // < message_modulus means the block borrows). z is computed from a fixed
  // rhs degree, so the output degree is the lhs degree plus that same z.
  const uint32_t rhs_degree_for_z = message_modulus - 1;
  const uint64_t z =
      std::max<uint64_t>(CEIL_DIV(rhs_degree_for_z, message_modulus), 1) *
      message_modulus;
  unchecked_sub_with_correcting_term<T><<<grid, thds, 0, stream>>>(
      (T *)output->ptr, (T *)input_1->ptr, (T *)input_2->ptr, num_entries,
      lwe_size, message_modulus, carry_modulus, rhs_degree_for_z);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < num_radix_blocks; i++) {
    output->degrees[i] = input_1->degrees[i] + z;
    output->noise_levels[i] =
        input_1->noise_levels[i] + input_2->noise_levels[i];
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
}

/// @brief Rotates the blocks of a radix ciphertext right by value positions.
/// One CUDA block per radix block.
/// @param dst Destination blocks, must not alias src.
/// @param src Source blocks.
/// @param value Number of positions, taken modulo blocks_count.
/// @param blocks_count Number of radix blocks.
/// @param lwe_size Torus elements per LWE block.
template <typename Torus>
static __global__ void
radix_blocks_rotate_right(Torus *dst, Torus *src, uint32_t value,
                          uint32_t blocks_count, uint32_t lwe_size) {
  size_t tid = threadIdx.x;
  if (tid < lwe_size) {
    value %= blocks_count;
    size_t src_block_id = blockIdx.x;
    size_t dst_block_id = (src_block_id + value) % blocks_count;
    size_t stride = blockDim.x;

    auto cur_src_block = &src[src_block_id * lwe_size];
    auto cur_dst_block = &dst[dst_block_id * lwe_size];

    for (size_t i = tid; i < lwe_size; i += stride) {
      cur_dst_block[i] = cur_src_block[i];
    }
  }
}

/// @brief Rotates the blocks of a radix ciphertext left by value positions.
/// One CUDA block per radix block.
/// @param dst Destination blocks, must not alias src.
/// @param src Source blocks.
/// @param value Number of positions, taken modulo blocks_count.
/// @param blocks_count Number of radix blocks.
/// @param lwe_size Torus elements per LWE block.
template <typename Torus>
static __global__ void
radix_blocks_rotate_left(Torus *dst, Torus *src, uint32_t value,
                         uint32_t blocks_count, uint32_t lwe_size) {
  size_t tid = threadIdx.x;
  if (tid < lwe_size) {
    value %= blocks_count;
    size_t src_block_id = blockIdx.x;

    size_t dst_block_id = (src_block_id >= value)
                              ? src_block_id - value
                              : src_block_id - value + blocks_count;
    size_t stride = blockDim.x;

    auto cur_src_block = &src[src_block_id * lwe_size];
    auto cur_dst_block = &dst[dst_block_id * lwe_size];

    for (size_t i = tid; i < lwe_size; i += stride) {
      cur_dst_block[i] = cur_src_block[i];
    }
  }
}

// rotate an array in the CPU memory by value positions
template <typename Torus>
__host__ void array_rotate_right(Torus *array_out, Torus *array_in,
                                 uint32_t value, uint32_t num_elements) {
  value %= num_elements;
  for (uint32_t i = 0; i < num_elements; i++) {
    auto src_i = (size_t)i;
    auto dst_j = (src_i + value) % num_elements;
    array_out[dst_j] = array_in[src_i];
  }
}

// rotate an array in the CPU memory by value positions
template <typename Torus>
__host__ void array_rotate_left(Torus *array_out, Torus *array_in,
                                uint32_t value, uint32_t num_elements) {
  value %= num_elements;
  for (uint32_t i = 0; i < num_elements; i++) {
    auto src_i = (size_t)i;
    auto dst_j =
        (src_i >= value) ? src_i - value : src_i - value + num_elements;
    array_out[dst_j] = array_in[src_i];
  }
}

// rotate radix ciphertext right with specific rotations
// calculation is not inplace, so `dst` and `src` must not be the same
// one block is responsible to process single lwe ciphertext
template <typename Torus>
__host__ void
host_radix_blocks_rotate_right(CudaStreams streams, CudaRadixCiphertextFFI *dst,
                               CudaRadixCiphertextFFI *src, uint32_t rotations,
                               uint32_t num_blocks) {
  PANIC_IF_FALSE(src != dst,
                 "Cuda error (blocks_rotate_right): the source and destination "
                 "pointers should be different");

  PANIC_IF_FALSE(dst->lwe_dimension == src->lwe_dimension,
                 "Cuda error: input and output should have the same "
                 "lwe dimension");

  PANIC_IF_FALSE(
      dst->num_radix_blocks >= num_blocks &&
          src->num_radix_blocks >= num_blocks,
      "Cuda error: input and output should have more blocks than asked for "
      "in the "
      "function call");

  auto lwe_size = src->lwe_dimension + 1;

  cuda_set_device(streams.gpu_index(0));
  radix_blocks_rotate_right<Torus><<<num_blocks, 1024, 0, streams.stream(0)>>>(
      (Torus *)dst->ptr, (Torus *)src->ptr, rotations, num_blocks, lwe_size);
  check_cuda_error(cudaGetLastError());

  // Rotate degrees and noise to follow blocks
  array_rotate_right(dst->degrees, src->degrees, rotations, num_blocks);
  array_rotate_right(dst->noise_levels, src->noise_levels, rotations,
                     num_blocks);
  VERIFICATION_TRACE_HOOK(verification::record_blocks_rotate<Torus>(
      __func__, true, dst, src, rotations, num_blocks));
}

// rotate radix ciphertext left with specific value
// calculation is not inplace, so `dst` and `src` must not be the same
template <typename Torus>
__host__ void
host_radix_blocks_rotate_left(CudaStreams streams, CudaRadixCiphertextFFI *dst,
                              CudaRadixCiphertextFFI *src, uint32_t value,
                              uint32_t num_blocks) {
  if (src == dst) {
    PANIC("Cuda error (blocks_rotate_left): the source and destination "
          "pointers should be different");
  }

  if (dst->lwe_dimension != src->lwe_dimension)
    PANIC("Cuda error: input and output should have the same "
          "lwe dimension")
  if (dst->num_radix_blocks < num_blocks || src->num_radix_blocks < num_blocks)
    PANIC("Cuda error: input and output should have more blocks than asked for "
          "in the "
          "function call")

  auto lwe_size = src->lwe_dimension + 1;

  cuda_set_device(streams.gpu_index(0));
  radix_blocks_rotate_left<Torus><<<num_blocks, 1024, 0, streams.stream(0)>>>(
      (Torus *)dst->ptr, (Torus *)src->ptr, value, num_blocks, lwe_size);
  check_cuda_error(cudaGetLastError());

  // Rotate degrees and noise to follow blocks
  array_rotate_left(dst->degrees, src->degrees, value, num_blocks);
  array_rotate_left(dst->noise_levels, src->noise_levels, value, num_blocks);
  VERIFICATION_TRACE_HOOK(verification::record_blocks_rotate<Torus>(
      __func__, false, dst, src, value, num_blocks));
}

/// @brief Reverses the order of the blocks of a radix ciphertext in place.
/// Each CUDA block swaps a pair of blocks.
/// @param src Blocks reversed in place.
/// @param blocks_count Number of radix blocks.
/// @param lwe_size Torus elements per LWE block.
template <typename Torus>
static __global__ void radix_blocks_reverse_lwe_inplace(Torus *src,
                                                        uint32_t blocks_count,
                                                        uint32_t lwe_size) {

  size_t idx = blockIdx.x;
  size_t rev_idx = blocks_count - 1 - idx;

  for (int j = threadIdx.x; j < lwe_size; j += blockDim.x) {
    Torus back_element = src[rev_idx * lwe_size + j];
    Torus front_element = src[idx * lwe_size + j];
    src[idx * lwe_size + j] = back_element;
    src[rev_idx * lwe_size + j] = front_element;
  }
}

/// This function does not update noise level/degree at this stage,
/// it can be added later
template <typename Torus>
__host__ void host_radix_blocks_reverse_inplace(CudaStreams streams,
                                                CudaRadixCiphertextFFI *src) {
  if (src->num_radix_blocks < 2)
    return;
  cuda_set_device(streams.gpu_index(0));
  int num_blocks = src->num_radix_blocks / 2, num_threads = 1024;
  radix_blocks_reverse_lwe_inplace<Torus>
      <<<num_blocks, num_threads, 0, streams.stream(0)>>>(
          (Torus *)src->ptr, src->num_radix_blocks, src->lwe_dimension + 1);
  check_cuda_error(cudaGetLastError());
  reverseArray(src->degrees, src->num_radix_blocks);
  reverseArray(src->noise_levels, src->num_radix_blocks);
}

/// @brief Computes the cumulative sum of the blocks within each group.
///
/// If group_size = 4, the first group of 4 elements will be transformed as
/// follows:
///  dest[0] = src[0]
///  dest[1] = src[0] + src[1]
///  dest[2] = src[0] + src[1] + src[2]
///  dest[3] = src[0] + src[1] + src[2] + src[3]
/// @param dest Destination blocks.
/// @param src Source blocks.
/// @param blocks_count Number of radix blocks.
/// @param lwe_size Torus elements per LWE block.
/// @param group_size Number of blocks per group.
template <typename Torus>
static __global__ void
device_radix_cumulative_sum_in_groups(Torus *dest, Torus *src,
                                      uint32_t blocks_count, uint32_t lwe_size,
                                      uint32_t group_size) {

  size_t block_offset = blockIdx.x * group_size * lwe_size;

  for (int j = threadIdx.x; j < lwe_size; j += blockDim.x) {
    size_t idx = j + block_offset;
    Torus sum = src[idx];
    dest[idx] = sum;
    for (int gidx = 1; gidx < group_size; gidx++) {
      if (gidx + blockIdx.x * group_size <
          blocks_count) { // in case the last group is not full
        sum += src[idx + gidx * lwe_size];
        dest[idx + gidx * lwe_size] = sum;
      }
    }
  }
}

template <typename Torus>
__host__ void host_radix_cumulative_sum_in_groups(cudaStream_t stream,
                                                  uint32_t gpu_index,
                                                  CudaRadixCiphertextFFI *dest,
                                                  CudaRadixCiphertextFFI *src,
                                                  uint32_t num_radix_blocks,
                                                  uint32_t group_size) {
  if (dest->lwe_dimension != src->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")
  if (num_radix_blocks > dest->num_radix_blocks ||
      num_radix_blocks > src->num_radix_blocks)
    PANIC("Cuda error: input and output num radix blocks should have more "
          "blocks than the number used in cum sum")

  auto lwe_size = dest->lwe_dimension + 1;
  cuda_set_device(gpu_index);
  // Each CUDA block is responsible for a single group
  int num_blocks = CEIL_DIV(num_radix_blocks, group_size);
  int num_threads = 512;
  device_radix_cumulative_sum_in_groups<Torus>
      <<<num_blocks, num_threads, 0, stream>>>(
          (Torus *)dest->ptr, (Torus *)src->ptr, num_radix_blocks, lwe_size,
          group_size);
  check_cuda_error(cudaGetLastError());

  // Running sums of the metadata, restarting at each group. Works in place
  // (dest == src): src[i] is read before dest[i] is written and not read again.
  for (uint32_t i = 0; i < num_radix_blocks; i++) {
    bool first = i % group_size == 0;
    dest->degrees[i] = src->degrees[i] + (first ? 0 : dest->degrees[i - 1]);
    dest->noise_levels[i] =
        src->noise_levels[i] + (first ? 0 : dest->noise_levels[i - 1]);
  }
  VERIFICATION_TRACE_HOOK(
      verification::record_radix_cumulative_sum_in_groups<Torus>(
          __func__, dest, src, num_radix_blocks, group_size));
}

/// @brief Splits src into simulators and grouping PGNs.
///
/// simulators[i] is src[i - 1], except on the first block of a group where it
/// is a trivial 0 (first group) or a trivial 1. grouping_pgns[g] is the last
/// block of group g, for every group but the last.
/// @param simulators Destination simulator blocks.
/// @param grouping_pgns Destination grouping PGN blocks, one per group.
/// @param src Source blocks.
/// @param blocks_count Number of radix blocks.
/// @param lwe_size Torus elements per LWE block.
/// @param group_size Number of blocks per group.
/// @param delta Encoding scaling factor of the trivial 1.
template <typename Torus>
static __global__ void device_radix_split_simulators_and_grouping_pgns(
    Torus *simulators, Torus *grouping_pgns, Torus *src, uint32_t blocks_count,
    uint32_t lwe_size, uint32_t group_size, Torus delta) {

  size_t block_offset = blockIdx.x * lwe_size;
  if (blockIdx.x % group_size == 0) {
    if (blockIdx.x == 0) {
      // save trivial 0
      for (int j = threadIdx.x; j < lwe_size; j += blockDim.x) {
        simulators[j] = 0;
      }
    } else {
      // save trivial 1
      for (int j = threadIdx.x; j < lwe_size - 1; j += blockDim.x) {
        size_t simu_idx = j + block_offset;
        simulators[simu_idx] = 0;
      }
      if (threadIdx.x == 0) {
        simulators[lwe_size - 1 + block_offset] = 1 * delta;
      }
    }

    if ((blockIdx.x / group_size + 1) < CEIL_DIV(blocks_count, group_size)) {
      size_t src_offset = (blockIdx.x + group_size - 1) * lwe_size;
      size_t pgns_offset = (blockIdx.x / group_size) * lwe_size;
      for (int j = threadIdx.x; j < lwe_size; j += blockDim.x) {
        size_t in_offset = j + src_offset;
        size_t out_offset = j + pgns_offset;
        grouping_pgns[out_offset] = src[in_offset];
      }
    }
  } else {
    // save simulators
    size_t src_offset = (blockIdx.x - 1) * lwe_size;
    for (int j = threadIdx.x; j < lwe_size; j += blockDim.x) {
      simulators[j + block_offset] = src[j + src_offset];
    }
  }
}

template <typename Torus>
__host__ void host_radix_split_simulators_and_grouping_pgns(
    cudaStream_t stream, uint32_t gpu_index, CudaRadixCiphertextFFI *simulators,
    CudaRadixCiphertextFFI *grouping_pgns, CudaRadixCiphertextFFI *src,
    uint32_t num_radix_blocks, uint32_t group_size, Torus delta) {

  if (simulators->lwe_dimension != src->lwe_dimension ||
      simulators->lwe_dimension != grouping_pgns->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")
  if (num_radix_blocks > simulators->num_radix_blocks)
    PANIC("Cuda error: simulators num radix blocks should have more "
          "blocks than the number used in split "
          "simulators and grouping pgns")
  if (num_radix_blocks > src->num_radix_blocks)
    PANIC("Cuda error: src num radix blocks should have more "
          "blocks than the number used in split "
          "simulators and grouping pgns")

  cuda_set_device(gpu_index);
  auto lwe_size = simulators->lwe_dimension + 1;
  // Each CUDA block is responsible for a single group
  int num_blocks = num_radix_blocks, num_threads = 512;
  device_radix_split_simulators_and_grouping_pgns<Torus>
      <<<num_blocks, num_threads, 0, stream>>>(
          (Torus *)simulators->ptr, (Torus *)grouping_pgns->ptr,
          (Torus *)src->ptr, num_radix_blocks, lwe_size, group_size, delta);
  check_cuda_error(cudaGetLastError());

  // Same moves as the kernel, on the metadata: a simulator is the previous
  // block inside its group and a trivial 0 (first group) or 1 at the group
  // start. Each group but the last hands its last block to grouping_pgns.
  auto num_groups = CEIL_DIV(num_radix_blocks, group_size);
  for (uint32_t i = 0; i < num_radix_blocks; i++) {
    if (i % group_size != 0) {
      simulators->degrees[i] = src->degrees[i - 1];
      simulators->noise_levels[i] = src->noise_levels[i - 1];
      continue;
    }
    simulators->degrees[i] = i == 0 ? 0 : 1;
    simulators->noise_levels[i] = NoiseLevel::ZERO;
    uint32_t group = i / group_size;
    if (group + 1 < num_groups) {
      uint32_t last = i + group_size - 1;
      grouping_pgns->degrees[group] = src->degrees[last];
      grouping_pgns->noise_levels[group] = src->noise_levels[last];
    }
  }
  VERIFICATION_TRACE_HOOK(
      verification::record_split_simulators_and_grouping_pgns<Torus>(
          __func__, simulators, grouping_pgns, src, num_radix_blocks,
          group_size, delta));
}

/// @brief Adds to each block of src1 the block of src2 of its group.
///
/// If group_size = 4, the first group of 4 elements will be transformed as
/// follows:
///  dest[0] = src1[0] + src2[0]
///  dest[1] = src1[1] + src2[0]
///  dest[2] = src1[2] + src2[0]
///  dest[3] = src1[3] + src2[0]
/// @param dest Destination blocks.
/// @param src1 Source blocks, size num_radix_blocks * lwe_size.
/// @param src2 One source block per group, size num_group * lwe_size.
/// @param blocks_count Number of radix blocks.
/// @param lwe_size Torus elements per LWE block.
/// @param group_size Number of blocks per group.
template <typename Torus>
static __global__ void
device_radix_sum_in_groups(Torus *dest, Torus *src1, Torus *src2,
                           uint32_t blocks_count, uint32_t lwe_size,
                           uint32_t group_size) {

  size_t src1_offset = blockIdx.x * lwe_size;
  size_t src2_index = (blockIdx.x / group_size) * lwe_size;
  for (int j = threadIdx.x; j < lwe_size; j += blockDim.x) {
    size_t idx = j + src1_offset;
    dest[idx] = src1[idx] + src2[j + src2_index];
  }
}

/// Keeps degrees and noise levels in sync like host_addition, the noise check
/// is left to whatever consumes dest. dest may be src1.
template <typename Torus>
__host__ void host_radix_sum_in_groups(cudaStream_t stream, uint32_t gpu_index,
                                       CudaRadixCiphertextFFI *dest,
                                       CudaRadixCiphertextFFI const *src1,
                                       CudaRadixCiphertextFFI const *src2,
                                       uint32_t num_radix_blocks,
                                       uint32_t group_size) {
  if (dest->lwe_dimension != src1->lwe_dimension ||
      dest->lwe_dimension != src2->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")
  if (num_radix_blocks > dest->num_radix_blocks ||
      num_radix_blocks > src1->num_radix_blocks)
    PANIC("Cuda error: input and output num radix blocks should have more "
          "blocks than the number used in sum in groups")
  auto num_groups = CEIL_DIV(num_radix_blocks, group_size);
  if (src2->num_radix_blocks < num_groups)
    PANIC("Cuda error: second input in sum in groups should have at least "
          "num_groups blocks")

  cuda_set_device(gpu_index);
  auto lwe_size = dest->lwe_dimension + 1;
  int num_blocks = num_radix_blocks, num_threads = 512;
  device_radix_sum_in_groups<Torus><<<num_blocks, num_threads, 0, stream>>>(
      (Torus *)dest->ptr, (Torus *)src1->ptr, (Torus *)src2->ptr,
      num_radix_blocks, lwe_size, group_size);
  check_cuda_error(cudaGetLastError());

  for (uint32_t i = 0; i < num_radix_blocks; i++) {
    dest->degrees[i] = src1->degrees[i] + src2->degrees[i / group_size];
    dest->noise_levels[i] =
        src1->noise_levels[i] + src2->noise_levels[i / group_size];
  }
  VERIFICATION_TRACE_HOOK(verification::record_radix_sum_in_groups<Torus>(
      __func__, dest, src1, src2, num_radix_blocks, group_size));
}

// polynomial_size threads
template <typename Torus>
static __global__ void
device_pack_bivariate_blocks(Torus *lwe_array_out, Torus const *lwe_indexes_out,
                             Torus const *lwe_array_1, Torus const *lwe_array_2,
                             Torus const *lwe_indexes_in,
                             uint32_t lwe_dimension, uint32_t shift,
                             uint32_t num_blocks) {
  int tid = threadIdx.x + blockIdx.x * blockDim.x;

  if (tid < num_blocks * (lwe_dimension + 1)) {
    int block_id = tid / (lwe_dimension + 1);
    int coeff_id = tid % (lwe_dimension + 1);

    const int pos_in =
        lwe_indexes_in[block_id] * (lwe_dimension + 1) + coeff_id;
    const int pos_out =
        lwe_indexes_out[block_id] * (lwe_dimension + 1) + coeff_id;
    lwe_array_out[pos_out] = lwe_array_1[pos_in] * shift + lwe_array_2[pos_in];
  }
}

/* Combine lwe_array_1 and lwe_array_2 so that each block m1 and m2
 *  becomes out = m1 * shift + m2
 */
template <typename Torus>
__host__ void host_pack_bivariate_blocks(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
    Torus const *lwe_indexes_out, CudaRadixCiphertextFFI const *lwe_array_1,
    CudaRadixCiphertextFFI const *lwe_array_2, Torus const *lwe_indexes_in,
    uint32_t shift, uint32_t num_radix_blocks, uint32_t const message_modulus,
    uint32_t const carry_modulus) {

  if (lwe_array_out->lwe_dimension != lwe_array_1->lwe_dimension ||
      lwe_array_out->lwe_dimension != lwe_array_2->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")
  if (num_radix_blocks > lwe_array_out->num_radix_blocks ||
      num_radix_blocks > lwe_array_1->num_radix_blocks ||
      num_radix_blocks > lwe_array_2->num_radix_blocks)
    PANIC("Cuda error: num radix blocks on which packing is applied should be "
          "smaller or equal to the number of input & output radix blocks")

  auto lwe_dimension = lwe_array_out->lwe_dimension;
  cuda_set_device(streams.gpu_index(0));
  // Left message is shifted
  int num_blocks = 0, num_threads = 0;
  int num_entries = num_radix_blocks * (lwe_dimension + 1);
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  device_pack_bivariate_blocks<Torus>
      <<<num_blocks, num_threads, 0, streams.stream(0)>>>(
          (Torus *)lwe_array_out->ptr, lwe_indexes_out,
          (Torus *)lwe_array_1->ptr, (Torus *)lwe_array_2->ptr, lwe_indexes_in,
          lwe_dimension, shift, num_radix_blocks);
  check_cuda_error(cudaGetLastError());

  for (uint i = 0; i < num_radix_blocks; i++) {
    lwe_array_out->degrees[i] =
        lwe_array_1->degrees[i] * shift + lwe_array_2->degrees[i];
    lwe_array_out->noise_levels[i] =
        lwe_array_1->noise_levels[i] * shift + lwe_array_2->noise_levels[i];
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[i], message_modulus,
                      carry_modulus);
  }
  VERIFICATION_TRACE_HOOK(verification::record_pack_bivariate<Torus>(
      __func__, streams.stream(0), streams.gpu_index(0), false, lwe_array_out,
      lwe_indexes_out, lwe_array_1, lwe_array_2, lwe_indexes_in, shift,
      num_radix_blocks));
}

// polynomial_size threads
/// @brief Packs each block of lwe_array_1 with the single block lwe_2:
/// out = lwe_array_1 * shift + lwe_2.
/// @param lwe_array_out Destination blocks.
/// @param lwe_indexes_out Destination block index of each block.
/// @param lwe_array_1 Source blocks.
/// @param lwe_2 Single source block.
/// @param lwe_indexes_in Source block index of each block.
/// @param lwe_dimension LWE dimension of the blocks.
/// @param shift Scaling factor applied to lwe_array_1.
/// @param num_blocks Number of radix blocks.
template <typename Torus>
static __global__ void device_pack_bivariate_blocks_with_single_block(
    Torus *lwe_array_out, Torus const *lwe_indexes_out,
    Torus const *lwe_array_1, Torus const *lwe_2, Torus const *lwe_indexes_in,
    uint32_t lwe_dimension, uint32_t shift, uint32_t num_blocks) {
  int tid = threadIdx.x + blockIdx.x * blockDim.x;

  if (tid < num_blocks * (lwe_dimension + 1)) {
    int block_id = tid / (lwe_dimension + 1);
    int coeff_id = tid % (lwe_dimension + 1);

    const int pos_in =
        lwe_indexes_in[block_id] * (lwe_dimension + 1) + coeff_id;
    const int pos_out =
        lwe_indexes_out[block_id] * (lwe_dimension + 1) + coeff_id;
    lwe_array_out[pos_out] = lwe_array_1[pos_in] * shift + lwe_2[coeff_id];
  }
}

/* Combine lwe_array_1 and lwe_2 so that each block m1 and lwe_2
 *  becomes out = m1 * shift + lwe_2
 *
 *  This is for the special case when one of the operands is not an array
 */
template <typename Torus>
__host__ void host_pack_bivariate_blocks_with_single_block(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
    Torus const *lwe_indexes_out, CudaRadixCiphertextFFI const *lwe_array_1,
    CudaRadixCiphertextFFI const *lwe_2, Torus const *lwe_indexes_in,
    uint32_t shift, uint32_t num_radix_blocks, uint32_t const message_modulus,
    uint32_t const carry_modulus) {

  if (lwe_array_out->num_radix_blocks < num_radix_blocks ||
      lwe_array_1->num_radix_blocks < num_radix_blocks)
    PANIC("Cuda error: input or output radix ciphertexts does not have enough "
          "blocks")
  if (lwe_array_out->lwe_dimension != lwe_array_1->lwe_dimension ||
      lwe_array_1->lwe_dimension != lwe_2->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts must have the same "
          "lwe dimension")
  auto lwe_dimension = lwe_array_out->lwe_dimension;
  cuda_set_device(streams.gpu_index(0));
  // Left message is shifted
  int num_blocks = 0, num_threads = 0;
  int num_entries = num_radix_blocks * (lwe_dimension + 1);
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  device_pack_bivariate_blocks_with_single_block<Torus>
      <<<num_blocks, num_threads, 0, streams.stream(0)>>>(
          (Torus *)lwe_array_out->ptr, lwe_indexes_out,
          (Torus *)lwe_array_1->ptr, (Torus *)lwe_2->ptr, lwe_indexes_in,
          lwe_dimension, shift, num_radix_blocks);
  check_cuda_error(cudaGetLastError());

  // The single operand is broadcast, so every output block takes its degree
  // and noise from the same block of lwe_2.
  for (uint i = 0; i < num_radix_blocks; i++) {
    lwe_array_out->degrees[i] =
        lwe_array_1->degrees[i] * shift + lwe_2->degrees[0];
    lwe_array_out->noise_levels[i] =
        lwe_array_1->noise_levels[i] * shift + lwe_2->noise_levels[0];
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[i], message_modulus,
                      carry_modulus);
  }
}

/// @brief Packs each LWE block with a per-ciphertext single-block condition
/// for bivariate PBS evaluation.
///
/// For each output block, computes out = in * shift + condition, where the
/// condition block is selected by the ciphertext index (one condition per
/// entry). When replicate_input is true, the input is a single ciphertext
/// reused across all entries.
///
/// @param lwe_array_out      Output packed LWE array
/// @param lwe_array_in       Input LWE array (or single CT when
/// replicate_input)
/// @param lwe_conditions     Single-block conditions, one per entry
/// @param lwe_dimension      LWE dimension (lwe_size = lwe_dimension + 1)
/// @param shift              Multiplicative shift applied to the input block
/// @param total_num_blocks   Total number of output blocks (num_entries *
/// num_blocks_per_ct)
/// @param num_blocks_per_ct  Number of radix blocks per ciphertext
/// @param replicate_input    When true, reuse the first num_blocks_per_ct input
/// blocks for every entry
template <typename Torus>
__global__ void device_pack_bivariate_blocks_with_per_ct_single_block(
    Torus *lwe_array_out, Torus const *lwe_array_in,
    Torus const *lwe_conditions, uint32_t lwe_dimension, uint32_t shift,
    uint32_t total_num_blocks, uint32_t num_blocks_per_ct,
    bool replicate_input) {
  int tid = threadIdx.x + blockIdx.x * blockDim.x;
  uint32_t lwe_size = lwe_dimension + 1;

  if (tid < total_num_blocks * lwe_size) {
    int global_block_id = tid / lwe_size;
    int coeff_id = tid % lwe_size;
    int ct_idx = global_block_id / num_blocks_per_ct;
    int in_block_id = replicate_input ? (global_block_id % num_blocks_per_ct)
                                      : global_block_id;

    lwe_array_out[global_block_id * lwe_size + coeff_id] =
        lwe_array_in[in_block_id * lwe_size + coeff_id] * shift +
        lwe_conditions[ct_idx * lwe_size + coeff_id];
  }
}

/// @brief Fused two-region bivariate packing for batched CMUX.
///
/// Packs both the true and false branch LWE arrays against the same
/// conditions in a single kernel launch. The output layout is the true
/// region (total_num_blocks blocks) followed by the false region
/// (total_num_blocks blocks), matching two sequential calls to
/// device_pack_bivariate_blocks_with_per_ct_single_block.
///
/// @param lwe_array_out      Output packed array (2 * total_num_blocks blocks)
/// @param lwe_array_true     True-branch LWE array (or single CT when
/// replicate_true)
/// @param lwe_array_false    False-branch LWE array
/// @param lwe_conditions     Single-block conditions, one per entry
/// @param lwe_dimension      LWE dimension (lwe_size = lwe_dimension + 1)
/// @param shift              Multiplicative shift applied to each input block
/// @param total_num_blocks   Blocks per region (num_entries *
/// num_blocks_per_ct)
/// @param num_blocks_per_ct  Number of radix blocks per ciphertext
/// @param replicate_true     When true, reuse a single true-branch CT for every
/// entry
template <typename Torus>
__global__ void device_pack_bivariate_blocks_cmux_two_regions(
    Torus *lwe_array_out, Torus const *lwe_array_true,
    Torus const *lwe_array_false, Torus const *lwe_conditions,
    uint32_t lwe_dimension, uint32_t shift, uint32_t total_num_blocks,
    uint32_t num_blocks_per_ct, bool replicate_true) {
  int tid = threadIdx.x + blockIdx.x * blockDim.x;
  uint32_t lwe_size = lwe_dimension + 1;

  if (tid < 2 * total_num_blocks * lwe_size) {
    int global_block_id = tid / lwe_size;
    int coeff_id = tid % lwe_size;

    bool is_true_region = global_block_id < total_num_blocks;
    int region_block_id =
        is_true_region ? global_block_id : global_block_id - total_num_blocks;
    int ct_idx = region_block_id / num_blocks_per_ct;

    Torus const *lwe_array_in =
        is_true_region ? lwe_array_true : lwe_array_false;
    int in_block_id = (is_true_region && replicate_true)
                          ? (region_block_id % num_blocks_per_ct)
                          : region_block_id;

    lwe_array_out[global_block_id * lwe_size + coeff_id] =
        lwe_array_in[in_block_id * lwe_size + coeff_id] * shift +
        lwe_conditions[ct_idx * lwe_size + coeff_id];
  }
}

/// @brief Host wrapper that packs both CMUX branches into a single output
/// buffer via device_pack_bivariate_blocks_cmux_two_regions.
///
/// @param lwe_array_out      Output packed radix ciphertext (2 * num_entries *
/// num_blocks_per_ct blocks)
/// @param lwe_array_true     True-branch radix ciphertext (or single CT when
/// replicate_true)
/// @param lwe_array_false    False-branch radix ciphertext
/// @param lwe_conditions     Single-block encrypted conditions, one per entry
/// @param shift              Multiplicative shift (typically message_modulus)
/// @param num_entries        Number of CMUX entries to pack
/// @param num_blocks_per_ct  Number of radix blocks per ciphertext
/// @param replicate_true     When true, reuse a single true-branch CT for every
/// entry
template <typename Torus>
__host__ void host_pack_bivariate_blocks_cmux_two_regions(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_true,
    CudaRadixCiphertextFFI const *lwe_array_false,
    CudaRadixCiphertextFFI const *lwe_conditions, uint32_t shift,
    uint32_t num_entries, uint32_t num_blocks_per_ct, bool replicate_true) {

  uint32_t total_num_blocks =
      static_cast<uint32_t>(safe_mul(static_cast<size_t>(num_entries),
                                     static_cast<size_t>(num_blocks_per_ct)));

  PANIC_IF_FALSE(
      lwe_array_out->num_radix_blocks >= 2 * total_num_blocks,
      "Cuda error: output radix ciphertext does not have enough blocks");

  uint32_t required_true_blocks =
      replicate_true ? num_blocks_per_ct : total_num_blocks;
  PANIC_IF_FALSE(
      lwe_array_true->num_radix_blocks >= required_true_blocks,
      "Cuda error: true-branch radix ciphertext does not have enough blocks");
  PANIC_IF_FALSE(
      lwe_array_false->num_radix_blocks >= total_num_blocks,
      "Cuda error: false-branch radix ciphertext does not have enough blocks");
  PANIC_IF_FALSE(
      lwe_conditions->num_radix_blocks >= num_entries,
      "Cuda error: conditions radix ciphertext does not have enough blocks");
  PANIC_IF_FALSE(
      lwe_array_out->lwe_dimension == lwe_array_true->lwe_dimension &&
          lwe_array_true->lwe_dimension == lwe_array_false->lwe_dimension &&
          lwe_array_false->lwe_dimension == lwe_conditions->lwe_dimension,
      "Cuda error: input and output radix ciphertexts must have the same "
      "lwe dimension");

  auto lwe_dimension = lwe_array_out->lwe_dimension;
  cuda_set_device(streams.gpu_index(0));
  int num_blocks = 0, num_threads = 0;
  int num_entries_kernel = 2 * total_num_blocks * (lwe_dimension + 1);
  getNumBlocksAndThreads(num_entries_kernel, 512, num_blocks, num_threads);
  device_pack_bivariate_blocks_cmux_two_regions<Torus>
      <<<num_blocks, num_threads, 0, streams.stream(0)>>>(
          (Torus *)lwe_array_out->ptr, (Torus *)lwe_array_true->ptr,
          (Torus *)lwe_array_false->ptr, (Torus *)lwe_conditions->ptr,
          lwe_dimension, shift, total_num_blocks, num_blocks_per_ct,
          replicate_true);
  check_cuda_error(cudaGetLastError());
}

/// @brief Host wrapper that packs input LWE blocks with per-ciphertext
/// single-block conditions for bivariate PBS evaluation.
///
/// @param lwe_array_out      Output packed radix ciphertext
/// @param lwe_array_in       Input radix ciphertext (or single CT when
/// replicate_input)
/// @param lwe_conditions     Single-block encrypted conditions, one per entry
/// @param shift              Multiplicative shift (typically message_modulus)
/// @param num_entries        Number of entries to pack
/// @param num_blocks_per_ct  Number of radix blocks per ciphertext
/// @param replicate_input    When true, reuse the first num_blocks_per_ct input
/// blocks for every entry
template <typename Torus>
__host__ void host_pack_bivariate_blocks_with_per_ct_single_block(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_in,
    CudaRadixCiphertextFFI const *lwe_conditions, uint32_t shift,
    uint32_t num_entries, uint32_t num_blocks_per_ct,
    bool replicate_input = false) {

  uint32_t total_num_blocks =
      static_cast<uint32_t>(safe_mul(static_cast<size_t>(num_entries),
                                     static_cast<size_t>(num_blocks_per_ct)));

  PANIC_IF_FALSE(
      lwe_array_out->num_radix_blocks >= total_num_blocks,
      "Cuda error: output radix ciphertext does not have enough blocks");

  uint32_t required_in_blocks =
      replicate_input ? num_blocks_per_ct : total_num_blocks;
  PANIC_IF_FALSE(
      lwe_array_in->num_radix_blocks >= required_in_blocks,
      "Cuda error: input radix ciphertext does not have enough blocks");
  PANIC_IF_FALSE(
      lwe_conditions->num_radix_blocks >= num_entries,
      "Cuda error: conditions radix ciphertext does not have enough blocks");
  PANIC_IF_FALSE(
      lwe_array_out->lwe_dimension == lwe_array_in->lwe_dimension &&
          lwe_array_in->lwe_dimension == lwe_conditions->lwe_dimension,
      "Cuda error: input and output radix ciphertexts must have the same "
      "lwe dimension");

  auto lwe_dimension = lwe_array_out->lwe_dimension;
  cuda_set_device(streams.gpu_index(0));
  int num_blocks = 0, num_threads = 0;
  int num_entries_kernel = total_num_blocks * (lwe_dimension + 1);
  getNumBlocksAndThreads(num_entries_kernel, 512, num_blocks, num_threads);
  device_pack_bivariate_blocks_with_per_ct_single_block<Torus>
      <<<num_blocks, num_threads, 0, streams.stream(0)>>>(
          (Torus *)lwe_array_out->ptr, (Torus *)lwe_array_in->ptr,
          (Torus *)lwe_conditions->ptr, lwe_dimension, shift, total_num_blocks,
          num_blocks_per_ct, replicate_input);
  check_cuda_error(cudaGetLastError());
}
/// num_radix_blocks corresponds to the number of blocks on which to apply the
/// LUT In scalar bitops we use a number of blocks that may be lower or equal to
/// the input and output numbers of blocks
template <typename Torus, typename KSTorus>
__host__ void integer_radix_apply_univariate_lookup_table(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_in, void *const *bsks,
    KSTorus *const *ksks, int_radix_lut<Torus> *lut, uint32_t num_radix_blocks,
    bool skip_input_noise_check = false) {
  PUSH_RANGE("apply lut")
  // apply_lookup_table
  auto params = lut->params;
  auto big_lwe_dimension = params.big_lwe_dimension;
  auto small_lwe_dimension = params.small_lwe_dimension;
  auto ks_level = params.ks_level;
  auto ks_base_log = params.ks_base_log;

  if (lwe_array_out->lwe_dimension != lwe_array_in->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")
  if (num_radix_blocks > lut->num_blocks)
    PANIC("Cuda error: num radix blocks on which lut is applied should be "
          "smaller or equal to the number of lut radix blocks")
  if (num_radix_blocks > lwe_array_out->num_radix_blocks)
    PANIC("Cuda error: num radix blocks on which lut is applied should be "
          "smaller or equal to the number of input & output radix blocks")

  if (!skip_input_noise_check) {
    for (uint32_t i = 0; i < num_radix_blocks; i++) {
      auto idx = lut->using_trivial_lwe_indexes ? i : lut->h_lwe_indexes_in[i];
      CHECK_NOISE_LEVEL(lwe_array_in->noise_levels[idx], params.message_modulus,
                        params.carry_modulus);
    }
  }

  // In the case of extracting a single LWE this parameters are dummy
  uint32_t num_many_lut = 1;
  uint32_t lut_stride = 0;
  /// For multi GPU execution we create vectors of pointers for inputs and
  /// outputs
  std::vector<Torus *> lwe_array_in_vec = lut->lwe_array_in_vec;
  std::vector<Torus *> lwe_after_ks_vec = lut->lwe_after_ks_vec;
  std::vector<Torus *> lwe_after_pbs_vec = lut->lwe_after_pbs_vec;
  std::vector<Torus *> lwe_trivial_indexes_vec = lut->lwe_trivial_indexes_vec;

  auto active_streams =
      streams.active_gpu_subset(num_radix_blocks, params.pbs_type());

  // Verify consistency between set_lut_indexes and apply_lookup_table
  GPU_ASSERT(
      num_radix_blocks <= lut->last_broadcast_num_radix_blocks,
      "num_radix_blocks (%u) must match last_broadcast_num_radix_blocks (%u)",
      num_radix_blocks, lut->last_broadcast_num_radix_blocks);
  GPU_ASSERT(active_streams.count() <= lut->last_broadcast_streams.count(),
             "active_streams count (%u) must match last_broadcast_streams "
             "count (%u)",
             active_streams.count(), lut->last_broadcast_streams.count());
  for (uint32_t i = 0; i < active_streams.count(); i++) {
    GPU_ASSERT(active_streams.gpu_index(i) ==
                   lut->last_broadcast_streams.gpu_index(i),
               "active_streams gpu_index(%u) = %u must match "
               "last_broadcast_streams gpu_index(%u) = %u",
               i, active_streams.gpu_index(i), i,
               lut->last_broadcast_streams.gpu_index(i));
  }
  if (active_streams.count() == 1) {
    execute_keyswitch_async<Torus>(
        streams.get_ith(0), lwe_after_ks_vec[0], lwe_trivial_indexes_vec[0],
        (Torus *)lwe_array_in->ptr, lut->lwe_indexes_in, ksks,
        big_lwe_dimension, small_lwe_dimension, ks_base_log, ks_level,
        num_radix_blocks, lut->using_trivial_lwe_indexes);

    /// Apply PBS to apply a LUT, reduce the noise and go from a small LWE
    /// dimension to a big LWE dimension
    execute_pbs_async<Torus, Torus>(
        streams.get_ith(0), (Torus *)lwe_array_out->ptr, lut->lwe_indexes_out,
        lut->lut_vec, lut->lut_indexes_vec, lwe_after_ks_vec[0],
        lwe_trivial_indexes_vec[0], bsks, lut->buffer, params.bsk_params(),
        num_radix_blocks, num_many_lut, lut_stride);
  } else {
    /// Make sure all data that should be on GPU 0 is indeed there
    lut->multi_gpu_scatter_barrier.local_streams_wait_for_stream_0(
        active_streams);

    /// With multiple GPUs we push to the vectors on each GPU then when we
    /// gather data to GPU 0 we can copy back to the original indexing
    PUSH_RANGE("scatter")
    multi_gpu_scatter_lwe_async<Torus>(
        active_streams, lwe_array_in_vec, (Torus *)lwe_array_in->ptr,
        lut->lwe_indexes_in, lut->using_trivial_lwe_indexes,
        lut->lwe_aligned_vec, lut->event_pool, lut->active_streams.count(),
        num_radix_blocks, big_lwe_dimension + 1);
    POP_RANGE()
    /// Apply KS to go from a big LWE dimension to a small LWE dimension
    execute_keyswitch_async<Torus>(
        active_streams, lwe_after_ks_vec, lwe_trivial_indexes_vec,
        lwe_array_in_vec, lwe_trivial_indexes_vec, ksks, big_lwe_dimension,
        small_lwe_dimension, ks_base_log, ks_level, num_radix_blocks, true);

    /// Apply PBS to apply a LUT, reduce the noise and go from a small LWE
    /// dimension to a big LWE dimension
    execute_pbs_async<Torus, Torus>(
        active_streams, lwe_after_pbs_vec, lwe_trivial_indexes_vec,
        lut->lut_vec, lut->lut_indexes_vec, lwe_after_ks_vec,
        lwe_trivial_indexes_vec, bsks, lut->buffer, params.bsk_params(),
        num_radix_blocks, num_many_lut, lut_stride);

    /// Copy data back to GPU 0 and release vecs
    PUSH_RANGE("gather")
    multi_gpu_gather_lwe_async<Torus>(
        active_streams, (Torus *)lwe_array_out->ptr, lwe_after_pbs_vec,
        lut->lwe_indexes_out, lut->using_trivial_lwe_indexes,
        lut->lwe_aligned_vec, lut->event_pool, num_radix_blocks,
        big_lwe_dimension + 1);
    POP_RANGE()
    lut->multi_gpu_gather_barrier.stream_0_wait_for_local_streams(
        active_streams);
  }
  // Input claims, taken before an in-place PBS overwrites them below.
  VERIFICATION_TRACE_HOOK(auto vt_meta_in = verification::pbs_meta_in<Torus>(
                              streams.stream(0), streams.gpu_index(0),
                              lwe_array_in, lut, num_radix_blocks));
  for (uint i = 0; i < num_radix_blocks; i++) {
    auto degrees_index = lut->h_lut_indexes[i];
    lwe_array_out->degrees[i] = lut->degrees[degrees_index];
    lwe_array_out->noise_levels[i] = NoiseLevel::NOMINAL;
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[i], params.message_modulus,
                      params.carry_modulus);
  }
  VERIFICATION_TRACE_HOOK(verification::record_programmable_bootstrap<Torus>(
      __func__, streams.stream(0), streams.gpu_index(0), lwe_array_out,
      lwe_array_in, lut, num_radix_blocks, num_many_lut, lut_stride,
      std::move(vt_meta_in)));
  POP_RANGE()
}

template <typename Torus, typename KSTorus>
__host__ void integer_radix_apply_many_univariate_lookup_table(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_in, void *const *bsks,
    KSTorus *const *ksks, int_radix_lut<Torus> *lut, uint32_t num_many_lut,
    uint32_t lut_stride) {
  PUSH_RANGE("apply many lut")
  // apply_lookup_table
  auto params = lut->params;
  auto big_lwe_dimension = params.big_lwe_dimension;
  auto small_lwe_dimension = params.small_lwe_dimension;
  auto ks_level = params.ks_level;
  auto ks_base_log = params.ks_base_log;

  if (lwe_array_out->num_radix_blocks <
      lwe_array_in->num_radix_blocks * num_many_lut)
    PANIC("Cuda error: output radix ciphertext should have at least "
          "num_many_lut times "
          "the number of blocks of the input")
  if (lwe_array_out->lwe_dimension != lwe_array_in->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")

  auto num_radix_blocks = lwe_array_in->num_radix_blocks;

  for (uint32_t i = 0; i < num_radix_blocks; i++) {
    auto idx = lut->using_trivial_lwe_indexes ? i : lut->h_lwe_indexes_in[i];
    CHECK_NOISE_LEVEL(lwe_array_in->noise_levels[idx], params.message_modulus,
                      params.carry_modulus);
  }

  /// For multi GPU execution we create vectors of pointers for inputs and
  /// outputs
  std::vector<Torus *> lwe_array_in_vec = lut->lwe_array_in_vec;
  std::vector<Torus *> lwe_after_ks_vec = lut->lwe_after_ks_vec;
  std::vector<Torus *> lwe_after_pbs_vec = lut->lwe_after_pbs_vec;
  std::vector<Torus *> lwe_trivial_indexes_vec = lut->lwe_trivial_indexes_vec;

  auto active_streams =
      streams.active_gpu_subset(num_radix_blocks, params.pbs_type());
  if (active_streams.count() == 1) {
    execute_keyswitch_async<Torus>(
        streams.get_ith(0), lwe_after_ks_vec[0], lwe_trivial_indexes_vec[0],
        (Torus *)lwe_array_in->ptr, lut->lwe_indexes_in, ksks,
        big_lwe_dimension, small_lwe_dimension, ks_base_log, ks_level,
        num_radix_blocks, lut->using_trivial_lwe_indexes);

    /// Apply PBS to apply a LUT, reduce the noise and go from a small LWE
    /// dimension to a big LWE dimension
    execute_pbs_async<Torus, Torus>(
        streams.get_ith(0), (Torus *)lwe_array_out->ptr, lut->lwe_indexes_out,
        lut->lut_vec, lut->lut_indexes_vec, lwe_after_ks_vec[0],
        lwe_trivial_indexes_vec[0], bsks, lut->buffer, params.bsk_params(),
        num_radix_blocks, num_many_lut, lut_stride);
  } else {
    /// Make sure all data that should be on GPU 0 is indeed there
    lut->multi_gpu_scatter_barrier.local_streams_wait_for_stream_0(
        active_streams);

    /// With multiple GPUs we push to the vectors on each GPU then when we
    /// gather data to GPU 0 we can copy back to the original indexing
    PUSH_RANGE("scatter")
    multi_gpu_scatter_lwe_async<Torus>(
        active_streams, lwe_array_in_vec, (Torus *)lwe_array_in->ptr,
        lut->lwe_indexes_in, lut->using_trivial_lwe_indexes,
        lut->lwe_aligned_vec, lut->event_pool, lut->active_streams.count(),
        num_radix_blocks, big_lwe_dimension + 1);
    POP_RANGE()
    /// Apply KS to go from a big LWE dimension to a small LWE dimension
    execute_keyswitch_async<Torus>(
        active_streams, lwe_after_ks_vec, lwe_trivial_indexes_vec,
        lwe_array_in_vec, lwe_trivial_indexes_vec, ksks, big_lwe_dimension,
        small_lwe_dimension, ks_base_log, ks_level, num_radix_blocks, true);

    /// Apply PBS to apply a LUT, reduce the noise and go from a small LWE
    /// dimension to a big LWE dimension
    execute_pbs_async<Torus, Torus>(
        active_streams, lwe_after_pbs_vec, lwe_trivial_indexes_vec,
        lut->lut_vec, lut->lut_indexes_vec, lwe_after_ks_vec,
        lwe_trivial_indexes_vec, bsks, lut->buffer, params.bsk_params(),
        num_radix_blocks, num_many_lut, lut_stride);

    /// Copy data back to GPU 0 and release vecs
    PUSH_RANGE("gather")
    multi_gpu_gather_many_lut_lwe_async<Torus>(
        active_streams, (Torus *)lwe_array_out->ptr, lwe_after_pbs_vec,
        lut->h_lwe_indexes_out, lut->using_trivial_lwe_indexes,
        num_radix_blocks, big_lwe_dimension + 1, num_many_lut);
    POP_RANGE()

    lut->multi_gpu_gather_barrier.stream_0_wait_for_local_streams(
        active_streams);
  }
  // Input claims, taken before an in-place PBS overwrites them below.
  VERIFICATION_TRACE_HOOK(auto vt_meta_in = verification::pbs_meta_in<Torus>(
                              streams.stream(0), streams.gpu_index(0),
                              lwe_array_in, lut, num_radix_blocks));
  // Outputs are laid out function by function: output i is function
  // i / num_radix_blocks applied to block i % num_radix_blocks. Each LUT stores
  // num_many_lut degrees, one per function (int_radix_lut::get_degree).
  for (uint32_t i = 0; i < num_many_lut * num_radix_blocks; i++) {
    uint32_t block = i % num_radix_blocks;
    uint32_t function = i / num_radix_blocks;
    auto lut_index = lut->h_lut_indexes[block];
    lwe_array_out->degrees[i] =
        lut->degrees[num_many_lut * lut_index + function];
    lwe_array_out->noise_levels[i] = NoiseLevel::NOMINAL;
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[i], params.message_modulus,
                      params.carry_modulus);
  }
  VERIFICATION_TRACE_HOOK(verification::record_programmable_bootstrap<Torus>(
      __func__, streams.stream(0), streams.gpu_index(0), lwe_array_out,
      lwe_array_in, lut, num_radix_blocks, num_many_lut, lut_stride,
      std::move(vt_meta_in)));
  POP_RANGE()
}

template <typename Torus, typename KSTorus>
__host__ void integer_radix_apply_bivariate_lookup_table(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_1,
    CudaRadixCiphertextFFI const *lwe_array_2, void *const *bsks,
    KSTorus *const *ksks, int_radix_lut<Torus> *lut, uint32_t num_radix_blocks,
    uint32_t shift, bool skip_input_noise_check = false) {
  PUSH_RANGE("apply bivar lut")
  if (lwe_array_out->lwe_dimension != lwe_array_1->lwe_dimension ||
      lwe_array_out->lwe_dimension != lwe_array_2->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")
  if (num_radix_blocks > lut->num_blocks)
    PANIC("Cuda error: num radix blocks on which lut is applied should be "
          "smaller or equal to the number of lut radix blocks")
  if (num_radix_blocks > lwe_array_out->num_radix_blocks ||
      num_radix_blocks > lwe_array_1->num_radix_blocks ||
      num_radix_blocks > lwe_array_2->num_radix_blocks)
    PANIC("Cuda error: num radix blocks on which lut is applied should be "
          "smaller or equal to the number of input & output radix blocks")

  auto params = lut->params;
  auto big_lwe_dimension = params.big_lwe_dimension;
  auto small_lwe_dimension = params.small_lwe_dimension;
  auto ks_level = params.ks_level;
  auto ks_base_log = params.ks_base_log;

  if (!skip_input_noise_check) {
    for (uint32_t i = 0; i < num_radix_blocks; i++) {
      auto idx = lut->using_trivial_lwe_indexes ? i : lut->h_lwe_indexes_in[i];
      CHECK_NOISE_LEVEL(lwe_array_1->noise_levels[idx], params.message_modulus,
                        params.carry_modulus);
      CHECK_NOISE_LEVEL(lwe_array_2->noise_levels[idx], params.message_modulus,
                        params.carry_modulus);
    }
  }

  // In the case of extracting a single LWE this parameters are dummy
  uint32_t num_many_lut = 1;
  uint32_t lut_stride = 0;

  // Left message is shifted
  auto lwe_array_pbs_in = lut->tmp_lwe_before_ks;
  host_pack_bivariate_blocks<Torus>(
      streams, lwe_array_pbs_in, lut->lwe_trivial_indexes, lwe_array_1,
      lwe_array_2, lut->lwe_indexes_in, shift, num_radix_blocks,
      params.message_modulus, params.carry_modulus);
  check_cuda_error(cudaGetLastError());

  /// For multi GPU execution we create vectors of pointers for inputs and
  /// outputs
  std::vector<Torus *> lwe_array_in_vec = lut->lwe_array_in_vec;
  std::vector<Torus *> lwe_after_ks_vec = lut->lwe_after_ks_vec;
  std::vector<Torus *> lwe_after_pbs_vec = lut->lwe_after_pbs_vec;
  std::vector<Torus *> lwe_trivial_indexes_vec = lut->lwe_trivial_indexes_vec;

  auto active_streams =
      streams.active_gpu_subset(num_radix_blocks, params.pbs_type());
  if (active_streams.count() == 1) {
    execute_keyswitch_async<Torus>(
        streams.get_ith(0), lwe_after_ks_vec[0], lwe_trivial_indexes_vec[0],
        (Torus *)lwe_array_pbs_in->ptr, lut->lwe_indexes_in, ksks,
        big_lwe_dimension, small_lwe_dimension, ks_base_log, ks_level,
        num_radix_blocks, lut->using_trivial_lwe_indexes);

    /// Apply PBS to apply a LUT, reduce the noise and go from a small LWE
    /// dimension to a big LWE dimension
    execute_pbs_async<Torus, Torus>(
        streams.get_ith(0), (Torus *)(lwe_array_out->ptr), lut->lwe_indexes_out,
        lut->lut_vec, lut->lut_indexes_vec, lwe_after_ks_vec[0],
        lwe_trivial_indexes_vec[0], bsks, lut->buffer, params.bsk_params(),
        num_radix_blocks, num_many_lut, lut_stride);
  } else {
    lut->multi_gpu_scatter_barrier.local_streams_wait_for_stream_0(
        active_streams);

    PUSH_RANGE("scatter")
    multi_gpu_scatter_lwe_async<Torus>(
        active_streams, lwe_array_in_vec, (Torus *)lwe_array_pbs_in->ptr,
        lut->lwe_indexes_in, lut->using_trivial_lwe_indexes,
        lut->lwe_aligned_vec, lut->event_pool, lut->active_streams.count(),
        num_radix_blocks, big_lwe_dimension + 1);
    POP_RANGE()
    /// Apply KS to go from a big LWE dimension to a small LWE dimension
    execute_keyswitch_async<Torus>(
        active_streams, lwe_after_ks_vec, lwe_trivial_indexes_vec,
        lwe_array_in_vec, lwe_trivial_indexes_vec, ksks, big_lwe_dimension,
        small_lwe_dimension, ks_base_log, ks_level, num_radix_blocks, true);

    /// Apply PBS to apply a LUT, reduce the noise and go from a small LWE
    /// dimension to a big LWE dimension
    execute_pbs_async<Torus, Torus>(
        active_streams, lwe_after_pbs_vec, lwe_trivial_indexes_vec,
        lut->lut_vec, lut->lut_indexes_vec, lwe_after_ks_vec,
        lwe_trivial_indexes_vec, bsks, lut->buffer, params.bsk_params(),
        num_radix_blocks, num_many_lut, lut_stride);

    /// Copy data back to GPU 0 and release vecs
    PUSH_RANGE("gather")
    multi_gpu_gather_lwe_async<Torus>(
        active_streams, (Torus *)(lwe_array_out->ptr), lwe_after_pbs_vec,
        lut->lwe_indexes_out, lut->using_trivial_lwe_indexes,
        lut->lwe_aligned_vec, lut->event_pool, num_radix_blocks,
        big_lwe_dimension + 1);
    POP_RANGE()
    lut->multi_gpu_gather_barrier.stream_0_wait_for_local_streams(
        active_streams);
  }
  // Input claims, taken before an in-place PBS overwrites them below.
  VERIFICATION_TRACE_HOOK(auto vt_meta_in = verification::pbs_meta_in<Torus>(
                              streams.stream(0), streams.gpu_index(0),
                              lwe_array_pbs_in, lut, num_radix_blocks));
  for (uint i = 0; i < num_radix_blocks; i++) {
    auto degrees_index = lut->h_lut_indexes[i];
    lwe_array_out->degrees[i] = lut->degrees[degrees_index];
    lwe_array_out->noise_levels[i] = NoiseLevel::NOMINAL;
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[i], params.message_modulus,
                      params.carry_modulus);
  }
  // The keyswitch reads the packed blocks, recorded by the pack leaf.
  VERIFICATION_TRACE_HOOK(verification::record_programmable_bootstrap<Torus>(
      __func__, streams.stream(0), streams.gpu_index(0), lwe_array_out,
      lwe_array_pbs_in, lut, num_radix_blocks, num_many_lut, lut_stride,
      std::move(vt_meta_in)));
  POP_RANGE()
}

// Rotates the slice in-place such that the first mid elements of the slice move
// to the end while the last array_length elements move to the front. After
// calling rotate_left, the element previously at index mid will become the
// first element in the slice.
template <typename Torus>
void rotate_left(Torus *buffer, int mid, uint32_t array_length) {
  mid = mid % array_length;

  std::rotate(buffer, buffer + mid, buffer + array_length);
}

/// Caller needs to ensure that the operation applied is coherent from an
/// encoding perspective.
///
/// For example:
///
/// Input encoding has 2 bits and output encoding has 4 bits, applying the
/// identity lut would map the following:
///
/// 0|00|xx -> 0|00|00
/// 0|01|xx -> 0|00|01
/// 0|10|xx -> 0|00|10
/// 0|11|xx -> 0|00|11
///
/// The reason is the identity function is computed in the input space but the
/// scaling is done in the output space, as there are more bits in the output
/// space, the delta is smaller hence the apparent "division" happening.
template <typename Torus>
uint64_t generate_lookup_table_with_encoding(
    Torus *acc, uint32_t glwe_dimension, uint32_t polynomial_size,
    uint32_t input_message_modulus, uint32_t input_carry_modulus,
    uint32_t output_message_modulus, uint32_t output_carry_modulus,
    std::function<Torus(Torus)> f) {

  uint32_t input_modulus_sup = input_message_modulus * input_carry_modulus;
  uint32_t output_modulus_sup = output_message_modulus * output_carry_modulus;
  uint32_t box_size = polynomial_size / input_modulus_sup;
  auto nbits = sizeof(Torus) * 8;
  Torus output_delta =
      (static_cast<Torus>(1) << (nbits - 1)) / output_modulus_sup;

  memset(
      acc, 0,
      safe_mul_sizeof<Torus>((size_t)glwe_dimension, (size_t)polynomial_size));

  auto body = &acc[glwe_dimension * polynomial_size];
  Torus degree = 0;

  // This accumulator extracts the carry bits
  for (int i = 0; i < input_modulus_sup; i++) {
    int index = i * box_size;
    for (int j = index; j < index + box_size; j++) {
      auto f_eval = f(i);
      degree = std::max(degree, f_eval);
      body[j] = f_eval * output_delta;
    }
  }

  int half_box_size = box_size / 2;

  // Negate the first half_box_size coefficients
  for (int i = 0; i < half_box_size; i++) {
    body[i] = -body[i];
  }

  rotate_left<Torus>(body, half_box_size, polynomial_size);
  return (uint64_t)degree;
}

template <typename Torus>
uint64_t generate_lookup_table(Torus *acc, uint32_t glwe_dimension,
                               uint32_t polynomial_size,
                               uint32_t message_modulus, uint32_t carry_modulus,
                               std::function<Torus(Torus)> f) {
  return generate_lookup_table_with_encoding(
      acc, glwe_dimension, polynomial_size, message_modulus, carry_modulus,
      message_modulus, carry_modulus, f);
}

template <typename Torus>
uint64_t generate_many_lookup_table(
    Torus *acc, uint64_t *degrees, uint32_t glwe_dimension,
    uint32_t polynomial_size, uint32_t message_modulus, uint32_t carry_modulus,
    std::vector<std::function<Torus(Torus)>> &functions) {

  uint32_t modulus_sup = message_modulus * carry_modulus;
  uint32_t box_size = polynomial_size / modulus_sup;
  auto nbits = sizeof(Torus) * 8;
  Torus delta = (static_cast<Torus>(1) << (nbits - 1)) / modulus_sup;

  memset(
      acc, 0,
      safe_mul_sizeof<Torus>((size_t)glwe_dimension, (size_t)polynomial_size));

  auto body = &acc[glwe_dimension * polynomial_size];

  size_t fn_counts = functions.size();

  if (fn_counts > modulus_sup / 2)
    PANIC("Cuda error: invalid number of functions")

  // Space used for each sub lut
  uint32_t single_function_sub_lut_size = (modulus_sup / fn_counts) * box_size;
  uint64_t max_degree = (modulus_sup / fn_counts - 1);
  for (int f = 0; f < fn_counts; f++) {
    degrees[f] = 0;
  }

  // This accumulator extracts the carry bits
  for (int f = 0; f < fn_counts; f++) {
    int lut_offset = f * single_function_sub_lut_size;
    for (int i = 0; i < modulus_sup / fn_counts; i++) {
      int index = i * box_size + lut_offset;
      for (int j = index; j < index + box_size; j++) {
        auto f_eval = functions[f](i);
        degrees[f] = std::max(f_eval, degrees[f]);
        body[j] = f_eval * delta;
      }
    }
  }
  int half_box_size = box_size / 2;

  // Negate the first half_box_size coefficients
  for (int i = 0; i < half_box_size; i++) {
    body[i] = -body[i];
  }

  rotate_left<Torus>(body, half_box_size, polynomial_size);
  return max_degree;
}

template <typename Torus>
void generate_lookup_table_no_encoding(Torus *acc, uint32_t glwe_dimension,
                                       uint32_t polynomial_size,
                                       std::function<Torus(Torus)> f) {

  // accumulator number of elements is (glwe_dimension + 1) * polynomial_size
  memset(
      acc, 0,
      safe_mul_sizeof<Torus>((size_t)glwe_dimension, (size_t)polynomial_size));

  auto body = &acc[glwe_dimension * polynomial_size];

  for (uint32_t i = 0; i < polynomial_size; i++) {
    body[i] = f(i);
  }
}

template <typename Torus>
void generate_device_accumulator_no_encoding(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc, uint64_t *degree,
    uint32_t message_modulus, uint32_t carry_modulus, uint32_t glwe_dimension,
    uint32_t polynomial_size, std::function<Torus(Torus)> f,
    bool gpu_memory_allocated) {

  Torus *h_lut = (Torus *)malloc(
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size));

  generate_lookup_table_no_encoding<Torus>(h_lut, glwe_dimension,
                                           polynomial_size, f);

  *degree = (uint64_t)message_modulus * (uint64_t)carry_modulus * 2;

  VERIFICATION_TRACE_HOOK(verification::record_lut_def<Torus>(
      __func__, acc, h_lut, glwe_dimension, polynomial_size, message_modulus,
      carry_modulus, message_modulus, carry_modulus, false,
      gpu_memory_allocated));
  cuda_memcpy_with_size_tracking_async_to_gpu(
      acc, h_lut, safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size),
      stream, gpu_index, gpu_memory_allocated);
  cuda_synchronize_stream(stream, gpu_index);
  free(h_lut);
}

template <typename Torus>
uint64_t generate_lookup_table_bivariate(Torus *acc, uint32_t glwe_dimension,
                                         uint32_t polynomial_size,
                                         uint32_t message_modulus,
                                         uint32_t carry_modulus,
                                         std::function<Torus(Torus, Torus)> f) {

  Torus factor_u64 = message_modulus;
  auto wrapped_f = [factor_u64, message_modulus, f](Torus input) -> Torus {
    Torus lhs = (input / factor_u64) % message_modulus;
    Torus rhs = (input % factor_u64) % message_modulus;

    return f(lhs, rhs);
  };

  return generate_lookup_table<Torus>(acc, glwe_dimension, polynomial_size,
                                      message_modulus, carry_modulus,
                                      wrapped_f);
}

template <typename Torus>
uint64_t generate_lookup_table_bivariate_with_factor(
    Torus *acc, uint32_t glwe_dimension, uint32_t polynomial_size,
    uint32_t message_modulus, uint32_t carry_modulus,
    std::function<Torus(Torus, Torus)> f, int factor) {

  Torus factor_u64 = factor;
  auto wrapped_f = [factor_u64, message_modulus, f](Torus input) -> Torus {
    Torus lhs = (input / factor_u64) % message_modulus;
    Torus rhs = (input % factor_u64) % message_modulus;

    return f(lhs, rhs);
  };

  return generate_lookup_table<Torus>(acc, glwe_dimension, polynomial_size,
                                      message_modulus, carry_modulus,
                                      wrapped_f);
}

/*
 *  generate bivariate accumulator for device pointer
 *    stream - cuda stream
 *    acc - device pointer for bivariate accumulator
 *    ...
 *    f - wrapping function with two Torus inputs
 */
template <typename Torus>
void generate_device_accumulator_bivariate(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc_bivariate,
    uint64_t *degree, uint64_t *max_degree, uint32_t glwe_dimension,
    uint32_t polynomial_size, uint32_t message_modulus, uint32_t carry_modulus,
    std::function<Torus(Torus, Torus)> f, bool gpu_memory_allocated) {
  PUSH_RANGE("gen bivar lut acc")

  // host lut
  Torus *h_lut = (Torus *)malloc(
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size));
  *max_degree = message_modulus * carry_modulus - 1;
  // fill bivariate accumulator
  *degree = generate_lookup_table_bivariate<Torus>(
      h_lut, glwe_dimension, polynomial_size, message_modulus, carry_modulus,
      f);

  // copy host lut and lut_indexes_vec to device
  VERIFICATION_TRACE_HOOK(verification::record_lut_def<Torus>(
      __func__, acc_bivariate, h_lut, glwe_dimension, polynomial_size,
      message_modulus, carry_modulus, message_modulus, carry_modulus, true,
      gpu_memory_allocated));
  cuda_memcpy_with_size_tracking_async_to_gpu(
      acc_bivariate, h_lut,
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size), stream,
      gpu_index, gpu_memory_allocated);

  cuda_synchronize_stream(stream, gpu_index);
  free(h_lut);
  POP_RANGE()
}

/*
 *  generate bivariate accumulator with factor scaling for device pointer
 *    v_stream - cuda stream
 *    acc - device pointer for bivariate accumulator
 *    ...
 *    f - wrapping function with two Torus inputs
 */
template <typename Torus>
void generate_device_accumulator_bivariate_with_factor(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc_bivariate,
    uint64_t *degree, uint64_t *max_degree, uint32_t glwe_dimension,
    uint32_t polynomial_size, uint32_t message_modulus, uint32_t carry_modulus,
    std::function<Torus(Torus, Torus)> f, int factor,
    bool gpu_memory_allocated) {

  // host lut
  Torus *h_lut = (Torus *)malloc(
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size));

  *max_degree = message_modulus * carry_modulus - 1;
  // fill bivariate accumulator
  *degree = generate_lookup_table_bivariate_with_factor<Torus>(
      h_lut, glwe_dimension, polynomial_size, message_modulus, carry_modulus, f,
      factor);

  //  copy host lut and lut_indexes_vec to device
  VERIFICATION_TRACE_HOOK(verification::record_lut_def<Torus>(
      __func__, acc_bivariate, h_lut, glwe_dimension, polynomial_size,
      message_modulus, carry_modulus, message_modulus, carry_modulus, true,
      gpu_memory_allocated));
  cuda_memcpy_with_size_tracking_async_to_gpu(
      acc_bivariate, h_lut,
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size), stream,
      gpu_index, gpu_memory_allocated);

  cuda_synchronize_stream(stream, gpu_index);
  free(h_lut);
}
/*
 *  generate bivariate accumulator for device pointer
 *  using preallocated host lut to avoid blocking the cpu thread
 *  with the stream synchronization (required to free the host lut).
 *  This enables concurrent execution of multiple streams when using
 *  a single cpu thread.
 *    stream - cuda stream
 *    acc - device pointer for bivariate accumulator
 *    ...
 *    f - wrapping function with two Torus inputs
 *    h_lut - preallocated host lut to be used
 *
 */
template <typename Torus>
void generate_device_accumulator_bivariate_with_cpu_prealloc(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc_bivariate,
    uint64_t *degree, uint64_t *max_degree, uint32_t glwe_dimension,
    uint32_t polynomial_size, uint32_t message_modulus, uint32_t carry_modulus,
    std::function<Torus(Torus, Torus)> f, bool gpu_memory_allocated,
    Torus *h_lut) {
  PUSH_RANGE("gen bivar lut acc")

  *max_degree = message_modulus * carry_modulus - 1;
  // fill bivariate accumulator
  *degree = generate_lookup_table_bivariate<Torus>(
      h_lut, glwe_dimension, polynomial_size, message_modulus, carry_modulus,
      f);

  // copy host lut and lut_indexes_vec to device
  VERIFICATION_TRACE_HOOK(verification::record_lut_def<Torus>(
      __func__, acc_bivariate, h_lut, glwe_dimension, polynomial_size,
      message_modulus, carry_modulus, message_modulus, carry_modulus, true,
      gpu_memory_allocated));
  cuda_memcpy_with_size_tracking_async_to_gpu(
      acc_bivariate, h_lut,
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size), stream,
      gpu_index, gpu_memory_allocated);
  POP_RANGE()
}

template <typename Torus>
void generate_device_accumulator_with_encoding(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc, uint64_t *degree,
    uint64_t *max_degree, uint32_t glwe_dimension, uint32_t polynomial_size,
    uint32_t input_message_modulus, uint32_t input_carry_modulus,
    uint32_t output_message_modulus, uint32_t output_carry_modulus,
    std::function<Torus(Torus)> f, bool gpu_memory_allocated) {

  // host lut
  Torus *h_lut = (Torus *)malloc(
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size));

  *max_degree = input_message_modulus * input_carry_modulus - 1;
  // fill accumulator
  *degree = generate_lookup_table_with_encoding<Torus>(
      h_lut, glwe_dimension, polynomial_size, input_message_modulus,
      input_carry_modulus, output_message_modulus, output_carry_modulus, f);

  // copy host lut and lut_indexes_vec to device
  VERIFICATION_TRACE_HOOK(verification::record_lut_def<Torus>(
      __func__, acc, h_lut, glwe_dimension, polynomial_size,
      input_message_modulus, input_carry_modulus, output_message_modulus,
      output_carry_modulus, true, gpu_memory_allocated));
  cuda_memcpy_with_size_tracking_async_to_gpu(
      acc, h_lut, safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size),
      stream, gpu_index, gpu_memory_allocated);
  cuda_synchronize_stream(stream, gpu_index);
  free(h_lut);
}
template <typename Torus>
void generate_device_accumulator_with_encoding_with_cpu_prealloc(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc, uint64_t *degree,
    uint64_t *max_degree, uint32_t glwe_dimension, uint32_t polynomial_size,
    uint32_t input_message_modulus, uint32_t input_carry_modulus,
    uint32_t output_message_modulus, uint32_t output_carry_modulus,
    std::function<Torus(Torus)> f, bool gpu_memory_allocated,
    Torus *preallocated_h_lut) {

  *max_degree = input_message_modulus * input_carry_modulus - 1;
  // fill accumulator
  *degree = generate_lookup_table_with_encoding<Torus>(
      preallocated_h_lut, glwe_dimension, polynomial_size,
      input_message_modulus, input_carry_modulus, output_message_modulus,
      output_carry_modulus, f);

  // copy host lut and lut_indexes_vec to device
  VERIFICATION_TRACE_HOOK(verification::record_lut_def<Torus>(
      __func__, acc, preallocated_h_lut, glwe_dimension, polynomial_size,
      input_message_modulus, input_carry_modulus, output_message_modulus,
      output_carry_modulus, true, gpu_memory_allocated));
  cuda_memcpy_with_size_tracking_async_to_gpu(
      acc, preallocated_h_lut,
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size), stream,
      gpu_index, gpu_memory_allocated);
}

/*
 *  generate accumulator for device pointer
 *    v_stream - cuda stream
 *    acc - device pointer for accumulator
 *    ...
 *    f - evaluating function with one Torus input
 */
template <typename Torus>
void generate_device_accumulator(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc, uint64_t *degree,
    uint64_t *max_degree, uint32_t glwe_dimension, uint32_t polynomial_size,
    uint32_t message_modulus, uint32_t carry_modulus,
    std::function<Torus(Torus)> f, bool gpu_memory_allocated) {

  PUSH_RANGE("gen lut acc")
  generate_device_accumulator_with_encoding(
      stream, gpu_index, acc, degree, max_degree, glwe_dimension,
      polynomial_size, message_modulus, carry_modulus, message_modulus,
      carry_modulus, f, gpu_memory_allocated);
  POP_RANGE()
}

/*
 *  generate accumulator for device pointer using preallocated
 *  host lut to avoid blocking the cpu thread with the stream
 *  synchronization (required to free the host lut).
 *  This enables concurrent execution of multiple streams when using
 *  a single cpu thread.
 *    v_stream - cuda stream
 *    acc - device pointer for accumulator
 *    ...
 *    f - evaluating function with one Torus input
 *   h_lut - preallocated host lut to be used
 */
template <typename Torus>
void generate_device_accumulator_with_cpu_prealloc(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc, uint64_t *degree,
    uint64_t *max_degree, uint32_t glwe_dimension, uint32_t polynomial_size,
    uint32_t message_modulus, uint32_t carry_modulus,
    std::function<Torus(Torus)> f, bool gpu_memory_allocated,
    Torus *preallocated_h_lut) {

  PUSH_RANGE("gen lut acc")
  generate_device_accumulator_with_encoding_with_cpu_prealloc(
      stream, gpu_index, acc, degree, max_degree, glwe_dimension,
      polynomial_size, message_modulus, carry_modulus, message_modulus,
      carry_modulus, f, gpu_memory_allocated, preallocated_h_lut);
  POP_RANGE()
}
/*
 *  generate many lut accumulator for device pointer
 *    v_stream - cuda stream
 *    acc - device pointer for accumulator
 *    ...
 *    vector<f> - evaluating functions with one Torus input
 */
template <typename Torus>
void generate_many_lut_device_accumulator(
    cudaStream_t stream, uint32_t gpu_index, Torus *acc, uint64_t *degrees,
    uint64_t *max_degree, uint32_t glwe_dimension, uint32_t polynomial_size,
    uint32_t message_modulus, uint32_t carry_modulus,
    std::vector<std::function<Torus(Torus)>> &functions,
    bool gpu_memory_allocated) {

  PUSH_RANGE("gen many lut acc")
  // host lut
  Torus *h_lut = (Torus *)malloc(
      safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size));

  // fill accumulator
  *max_degree = generate_many_lookup_table<Torus>(
      h_lut, degrees, glwe_dimension, polynomial_size, message_modulus,
      carry_modulus, functions);

  // copy host lut and lut_indexes_vec to device
  VERIFICATION_TRACE_HOOK(verification::record_lut_def<Torus>(
      __func__, acc, h_lut, glwe_dimension, polynomial_size, message_modulus,
      carry_modulus, message_modulus, carry_modulus, true,
      gpu_memory_allocated));
  cuda_memcpy_with_size_tracking_async_to_gpu(
      acc, h_lut, safe_mul_sizeof<Torus>(glwe_dimension + 1, polynomial_size),
      stream, gpu_index, gpu_memory_allocated);

  cuda_synchronize_stream(stream, gpu_index);
  free(h_lut);
  POP_RANGE()
}

// This function is used to perform step 1 of Thomas' new carry propagation
// algorithm It uses a many lut to calculate two luts in parallel
// shifted_blocks: contains (block % message modulus) << 1
// block states: contains the propagation states for the different blocks
// depending on the group it belongs to and the internal position within the
// block.
template <typename Torus, typename KSTorus>
void host_compute_shifted_blocks_and_states(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array,
    int_shifted_blocks_and_states_memory<Torus> *mem, void *const *bsks,
    KSTorus *const *ksks, uint32_t lut_stride, uint32_t num_many_lut) {

  auto num_radix_blocks = lwe_array->num_radix_blocks;

  auto shifted_blocks_and_states = mem->shifted_blocks_and_states;
  auto luts_array_first_step = mem->luts_array_first_step;

  integer_radix_apply_many_univariate_lookup_table<Torus>(
      streams, shifted_blocks_and_states, lwe_array, bsks, ksks,
      luts_array_first_step, num_many_lut, lut_stride);

  auto shifted_blocks = mem->shifted_blocks;
  auto block_states = mem->block_states;
  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), block_states, 0,
      num_radix_blocks, shifted_blocks_and_states, 0, num_radix_blocks);
  // This works because num_many_lut is hard coded to 2
  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), shifted_blocks, 0,
      num_radix_blocks, shifted_blocks_and_states, num_radix_blocks,
      2 * num_radix_blocks);
}

template <typename Torus, typename KSTorus>
void host_resolve_group_carries_sequentially(
    CudaStreams streams, CudaRadixCiphertextFFI *resolved_carries,
    CudaRadixCiphertextFFI *grouping_pgns, int_radix_params params,
    int_seq_group_prop_memory<Torus> *mem, void *const *bsks,
    KSTorus *const *ksks, uint32_t num_groups) {

  auto group_resolved_carries = mem->group_resolved_carries;
  if (num_groups > 1) {
    // First carry is just copied
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), resolved_carries, 1, 2,
        grouping_pgns, 0, 1);
    uint32_t solve_per_iter = mem->grouping_size - 1;
    uint32_t remaining_carries =
        num_groups -
        2; // the first one has been resolved and we ignore the last one
    uint32_t num_loops =
        ceil(double(remaining_carries) / (double)(solve_per_iter));
    uint32_t last_resolved_pos = 1;

    for (int i = 0; i < num_loops; i++) {
      uint32_t loop_offset = i * solve_per_iter;
      uint32_t blocks_to_solve = solve_per_iter;
      // In case the last iteration has to solve less
      if (loop_offset + blocks_to_solve > num_groups - 2) {
        blocks_to_solve = remaining_carries - loop_offset;
      }

      // The group_resolved carries is used as an intermediate array
      // First we need to copy the last resolved carry
      copy_radix_ciphertext_slice_async<Torus>(
          streams.stream(0), streams.gpu_index(0), group_resolved_carries, 0, 1,
          resolved_carries, last_resolved_pos, last_resolved_pos + 1);

      // The array is filled with the blocks_to_solve
      copy_radix_ciphertext_slice_async<Torus>(
          streams.stream(0), streams.gpu_index(0), group_resolved_carries, 1,
          blocks_to_solve + 1, grouping_pgns, last_resolved_pos,
          last_resolved_pos + blocks_to_solve);

      // Perform one group cumulative sum
      host_radix_cumulative_sum_in_groups<Torus>(
          streams.stream(0), streams.gpu_index(0), group_resolved_carries,
          group_resolved_carries, blocks_to_solve + 1, mem->grouping_size);

      // Apply the lut
      auto luts_sequential = mem->lut_sequential_algorithm;
      CudaRadixCiphertextFFI shifted_group_resolved_carries;
      as_radix_ciphertext_slice<Torus>(&shifted_group_resolved_carries,
                                       group_resolved_carries, 1,
                                       blocks_to_solve + 1);
      integer_radix_apply_univariate_lookup_table<Torus>(
          streams, &shifted_group_resolved_carries,
          &shifted_group_resolved_carries, bsks, ksks, luts_sequential,
          blocks_to_solve);

      // Copy the result to the resolved carries array
      copy_radix_ciphertext_slice_async<Torus>(
          streams.stream(0), streams.gpu_index(0), resolved_carries,
          last_resolved_pos + 1, last_resolved_pos + blocks_to_solve + 1,
          group_resolved_carries, 1, blocks_to_solve + 1);

      last_resolved_pos += blocks_to_solve;
    }
  }
}

// Sklansky prefix network for n = 8. | is the position a level reads, ^ the
// positions absorbing it. log2(n) levels of about n / 2 pairs each.
//
//   q          0    1    2    3    4    5    6    7
//   half=1     |    ^    |    ^    |    ^    |    ^    4 pairs
//              +----+    +----+    +----+    +----+
//   half=2          |    ^    ^         |    ^    ^    4
//                   +----+----+         +----+----+
//   half=4                    |    ^    ^    ^    ^    4
//                             +----+----+----+----+
//                                                      == 12 bootstraps
//
// Hillis-Steele needs 7 + 6 + 4 = 17 for the same depth. The usual catch of
// Sklansky, the fan-out, is just a memcpy here.

/** @brief Start of the run pair t belongs to.
 *
 * Each run of half positions absorbs the position just below it, here 1
 * feeds 2 and 3 and 5 feeds 6 and 7 (half = 2, n = 8)
 *
 *   q          0    1    2    3    4    5    6    7
 *                   |    ^    ^         |    ^    ^
 *                   +----+----+         +----+----+
 *   t                    0    1              2    3
 *
 * This and the two helpers below are the only definition of the network,
 * read by the kernels and by the host loops tracking degree and noise.
 *
 * @param t Pair index inside the level
 * @param half Level width
 * @return Start of the run, in q space
 */
__host__ __device__ __forceinline__ uint32_t sklansky_run_base(uint32_t t,
                                                               uint32_t half) {
  return (2 * (t / half) + 1) * half;
}

/** @brief Position pair t rewrites.
 *
 * @param t Pair index inside the level
 * @param half Level width
 * @param num_positions Scanned positions
 * @param forward True for a forward prefix, false mirrors it to scan from the
 * other end
 * @return Position the level rewrites
 */
__host__ __device__ __forceinline__ uint32_t sklansky_target(
    uint32_t t, uint32_t half, uint32_t num_positions, bool forward) {
  uint32_t q = sklansky_run_base(t, half) + (t % half);
  return forward ? q : num_positions - 1 - q;
}

/** @brief Position pair t reads, one below the run and shared by the whole
 * run.
 *
 * @param t Pair index inside the level
 * @param half Level width
 * @param num_positions Scanned positions
 * @param forward See sklansky_target
 * @return Position the level reads
 */
__host__ __device__ __forceinline__ uint32_t sklansky_source(
    uint32_t t, uint32_t half, uint32_t num_positions, bool forward) {
  uint32_t q = sklansky_run_base(t, half) - 1;
  return forward ? q : num_positions - 1 - q;
}

/** @brief Stages the operand pairs of a level, step 2a of
 * host_prefix_scan_sklansky_inplace. The source is copied once per target,
 * that's all the fan-out costs.
 *
 * @param targets_out Absorbing positions, one slot per target and scan
 * @param sources_out Read positions, duplicated per target
 * @param scan Scanned positions, position major
 * @param lwe_size lwe_dimension + 1
 * @param half Level width
 * @param count Targets in this level, see sklansky_level_count
 * @param batch_size Interleaved scans per position
 * @param num_positions Scanned positions
 * @param forward See sklansky_target
 */
template <typename Torus>
static __global__ void
device_sklansky_gather_level(Torus *targets_out, Torus *sources_out,
                             Torus const *scan, uint32_t lwe_size,
                             uint32_t half, uint32_t count, uint32_t batch_size,
                             uint32_t num_positions, bool forward) {
  size_t tid = (size_t)threadIdx.x + (size_t)blockIdx.x * blockDim.x;
  if (tid >= (size_t)count * batch_size * lwe_size)
    return;
  size_t slot = tid / lwe_size;
  uint32_t c = (uint32_t)(tid % lwe_size);
  uint32_t b = (uint32_t)(slot % batch_size);
  uint32_t t = (uint32_t)(slot / batch_size);

  uint32_t p_target = sklansky_target(t, half, num_positions, forward);
  uint32_t p_source = sklansky_source(t, half, num_positions, forward);

  targets_out[slot * lwe_size + c] =
      scan[((size_t)p_target * batch_size + b) * lwe_size + c];
  sources_out[slot * lwe_size + c] =
      scan[((size_t)p_source * batch_size + b) * lwe_size + c];
}

/** @brief Writes a level back into scan, targets only, step 4a of
 * host_prefix_scan_sklansky_inplace.
 *
 * @param scan Scanned positions, rewritten at the targets
 * @param src Bootstrapped level, one slot per target and scan
 * @param lwe_size lwe_dimension + 1
 * @param half Level width
 * @param count Targets in this level
 * @param batch_size Interleaved scans per position
 * @param num_positions Scanned positions
 * @param forward See sklansky_target
 */
template <typename Torus>
static __global__ void device_sklansky_scatter_level(
    Torus *scan, Torus const *src, uint32_t lwe_size, uint32_t half,
    uint32_t count, uint32_t batch_size, uint32_t num_positions, bool forward) {
  size_t tid = (size_t)threadIdx.x + (size_t)blockIdx.x * blockDim.x;
  if (tid >= (size_t)count * batch_size * lwe_size)
    return;
  size_t slot = tid / lwe_size;
  uint32_t c = (uint32_t)(tid % lwe_size);
  uint32_t b = (uint32_t)(slot % batch_size);
  uint32_t t = (uint32_t)(slot / batch_size);

  uint32_t p_target = sklansky_target(t, half, num_positions, forward);

  scan[((size_t)p_target * batch_size + b) * lwe_size + c] =
      src[slot * lwe_size + c];
}

/** @brief Targets in a level, the width of its PBS batch. The last run can
 * be clipped
 *
 *   n = 6, half = 1   |0||1||2||3||4||5|    3 targets: 1, 3, 5
 *   n = 6, half = 2   |0 1||2 3||4 5|       2 targets: 2, 3
 *   n = 6, half = 4   |0 1 2 3||4 5|        2 targets: 4, 5
 *
 * @param num_positions Scanned positions
 * @param half Level width
 * @return Targets of the level
 */
__host__ inline uint32_t sklansky_level_count(uint32_t num_positions,
                                              uint32_t half) {
  uint32_t count = 0;
  for (uint32_t s = half; s < num_positions; s += 2 * half)
    count += std::min(half, num_positions - s);
  return count;
}

/** @brief Runs the network above, rewriting scan in place.
 *
 * One turn of the loop, n = 8 and half = 2
 *
 *   scan       p0   p1   p2   p3   p4   p5   p6   p7     state in
 *
 *   1  pick         |    ^    ^         |    ^    ^      sklansky_target
 *                   +----+----+         +----+----+      count = 4 targets
 *
 *   2a gather   slot            0    1    2    3         gather_level
 *                sk_targets     p2   p3   p6   p7
 *                sk_sources     p1   p1   p5   p5        source, duplicated
 *   2b host     degrees and noise_levels follow          host loop
 *
 *   3  pbs      sk_targets = f(sk_targets, sk_sources)   num_slots at once
 *
 *   4a scatter  scan[target] = sk_targets                scatter_level
 *   4b host     the same, targets only                   host loop
 *
 *   scan       p0   p1   P2   P3   p4   p5   P6   P7     state out
 *
 * @param scan Scanned positions, rewritten in place
 * @param sk_targets Staging for the absorbing positions, at least
 * ceil(num_positions / 2) * batch_size blocks
 * @param sk_sources Staging for the read positions, same size
 * @param luts Bivariate LUT applied at every level
 * @param num_positions Scanned positions
 * @param batch_size Interleaved scans per position
 * @param forward See sklansky_target
 */
template <typename Torus, typename KSTorus>
void host_prefix_scan_sklansky_inplace(
    CudaStreams streams, CudaRadixCiphertextFFI *scan,
    CudaRadixCiphertextFFI *sk_targets, CudaRadixCiphertextFFI *sk_sources,
    int_radix_lut<Torus> *luts, void *const *bsks, KSTorus *const *ksks,
    uint32_t num_positions, uint32_t batch_size = 1, bool forward = true) {

  if (num_positions < 2)
    return;

  auto stream = streams.stream(0);
  auto gpu_index = streams.gpu_index(0);
  uint32_t lwe_size = scan->lwe_dimension + 1;

  for (uint32_t half = 1; half < num_positions; half <<= 1) {
    // Step 1 of the diagram above
    uint32_t count = sklansky_level_count(num_positions, half);
    if (count == 0)
      continue;
    uint32_t num_slots = count * batch_size;
    if (num_slots > sk_targets->num_radix_blocks ||
        num_slots > sk_sources->num_radix_blocks)
      PANIC("Cuda error: Sklansky staging buffers are too small")

    int num_blocks = 0, num_threads = 0;
    getNumBlocksAndThreads(num_slots * lwe_size, 512, num_blocks, num_threads);
    cuda_set_device(gpu_index);

    // Step 2a
    device_sklansky_gather_level<Torus><<<num_blocks, num_threads, 0, stream>>>(
        (Torus *)sk_targets->ptr, (Torus *)sk_sources->ptr, (Torus *)scan->ptr,
        lwe_size, half, count, batch_size, num_positions, forward);
    check_cuda_error(cudaGetLastError());

    // Step 2b
    for (uint32_t slot = 0; slot < num_slots; slot++) {
      uint32_t b = slot % batch_size;
      uint32_t t = slot / batch_size;
      uint32_t p_target = sklansky_target(t, half, num_positions, forward);
      uint32_t p_source = sklansky_source(t, half, num_positions, forward);
      sk_targets->degrees[slot] = scan->degrees[p_target * batch_size + b];
      sk_targets->noise_levels[slot] =
          scan->noise_levels[p_target * batch_size + b];
      sk_sources->degrees[slot] = scan->degrees[p_source * batch_size + b];
      sk_sources->noise_levels[slot] =
          scan->noise_levels[p_source * batch_size + b];
    }

    // Step 3
    integer_radix_apply_bivariate_lookup_table<Torus>(
        streams, sk_targets, sk_targets, sk_sources, bsks, ksks, luts,
        num_slots, luts->params.message_modulus);

    // Step 4a
    device_sklansky_scatter_level<Torus>
        <<<num_blocks, num_threads, 0, stream>>>(
            (Torus *)scan->ptr, (Torus *)sk_targets->ptr, lwe_size, half, count,
            batch_size, num_positions, forward);
    check_cuda_error(cudaGetLastError());

    // Step 4b
    for (uint32_t slot = 0; slot < num_slots; slot++) {
      uint32_t b = slot % batch_size;
      uint32_t t = slot / batch_size;
      uint32_t p_target = sklansky_target(t, half, num_positions, forward);
      scan->degrees[p_target * batch_size + b] = sk_targets->degrees[slot];
      scan->noise_levels[p_target * batch_size + b] =
          sk_targets->noise_levels[slot];
    }
  }
}

template <typename Torus, typename KSTorus>
void host_compute_prefix_sum_hillis_steele(
    CudaStreams streams, CudaRadixCiphertextFFI *step_output,
    CudaRadixCiphertextFFI *generates_or_propagates, int_radix_lut<Torus> *luts,
    void *const *bsks, KSTorus *const *ksks, uint32_t num_radix_blocks) {

  if (step_output->lwe_dimension != generates_or_propagates->lwe_dimension)
    PANIC("Cuda error: input lwe dimensions must be the same")

  int num_steps = ceil(log2((double)num_radix_blocks));
  int space = 1;
  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), step_output, 0, num_radix_blocks,
      generates_or_propagates, 0, num_radix_blocks);

  CudaRadixCiphertextFFI cur_blocks;
  for (int step = 0; step < num_steps; step++) {
    if (space > num_radix_blocks - 1)
      PANIC("Cuda error: step output is going out of bounds in Hillis Steele "
            "propagation")
    as_radix_ciphertext_slice<Torus>(&cur_blocks, step_output, space,
                                     num_radix_blocks);
    auto prev_blocks = generates_or_propagates;
    int cur_total_blocks = num_radix_blocks - space;

    integer_radix_apply_bivariate_lookup_table<Torus>(
        streams, &cur_blocks, &cur_blocks, prev_blocks, bsks, ksks, luts,
        cur_total_blocks, luts->params.message_modulus);

    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), generates_or_propagates, space,
        num_radix_blocks, &cur_blocks, 0, cur_total_blocks);
    space *= 2;
  }
}

// This function is used to perform step 2 of Thomas' new propagation algorithm
// Consists of three steps:
// - propagates the carry within each group with cheap LWE operations stored in
// simulators
// - calculates the propagation state of each group
// - resolves the carries between groups, either sequentially or with hillis
// steele
template <typename Torus, typename KSTorus>
void host_compute_propagation_simulators_and_group_carries(
    CudaStreams streams, CudaRadixCiphertextFFI *block_states,
    int_radix_params params, int_prop_simu_group_carries_memory<Torus> *mem,
    void *const *bsks, KSTorus *const *ksks, uint32_t num_radix_blocks,
    uint32_t num_groups) {

  if (num_radix_blocks > block_states->num_radix_blocks)
    PANIC("Cuda error: input does not have enough radix blocks")

  auto message_modulus = params.message_modulus;
  auto carry_modulus = params.carry_modulus;

  auto propagation_cum_sums = mem->propagation_cum_sums;
  auto group_size = mem->group_size;
  host_radix_cumulative_sum_in_groups<Torus>(
      streams.stream(0), streams.gpu_index(0), propagation_cum_sums,
      block_states, num_radix_blocks, group_size);

  auto luts_array_second_step = mem->luts_array_second_step;
  integer_radix_apply_univariate_lookup_table<Torus>(
      streams, propagation_cum_sums, propagation_cum_sums, bsks, ksks,
      luts_array_second_step, num_radix_blocks);

  host_scalar_addition_inplace<Torus>(
      streams, propagation_cum_sums, mem->scalar_array_cum_sum,
      mem->h_scalar_array_cum_sum, num_radix_blocks, message_modulus,
      carry_modulus);

  uint32_t modulus_sup = message_modulus * carry_modulus;
  auto nbits = sizeof(Torus) * 8;
  Torus delta = (static_cast<Torus>(1) << (nbits - 1)) / modulus_sup;
  auto simulators = mem->simulators;
  auto grouping_pgns = mem->grouping_pgns;
  host_radix_split_simulators_and_grouping_pgns<Torus>(
      streams.stream(0), streams.gpu_index(0), simulators, grouping_pgns,
      propagation_cum_sums, num_radix_blocks, group_size, delta);

  auto resolved_carries = mem->resolved_carries;
  if (mem->use_sequential_algorithm_to_resolve_group_carries) {
    // Resolve group carries sequentially
    host_resolve_group_carries_sequentially(
        streams, resolved_carries, grouping_pgns, params,
        mem->seq_group_prop_mem, bsks, ksks, num_groups);
  } else {
    // Resolve group carries with hillis steele
    auto luts_carry_propagation_sum = mem->hs_group_prop_mem->lut_hillis_steele;
    CudaRadixCiphertextFFI shifted_resolved_carries;
    as_radix_ciphertext_slice<Torus>(&shifted_resolved_carries,
                                     resolved_carries, 1, num_groups);
    host_compute_prefix_sum_hillis_steele<Torus>(
        streams, &shifted_resolved_carries, grouping_pgns,
        luts_carry_propagation_sum, bsks, ksks, num_groups - 1);
  }
}

// This function is used to perform step 1 of Thomas' new borrow propagation
// algorithm It uses a many lut to calculate two luts in parallel
// shifted_blocks: contains (block % message modulus) << 1
// block states: contains the propagation states for the different blocks
// depending on the group it belongs to and the internal position within the
// block.
template <typename Torus, typename KSTorus>
void host_compute_shifted_blocks_and_borrow_states(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array,
    int_shifted_blocks_and_borrow_states_memory<Torus> *mem, void *const *bsks,
    KSTorus *const *ksks, uint32_t lut_stride, uint32_t num_many_lut) {
  auto num_radix_blocks = lwe_array->num_radix_blocks;

  auto shifted_blocks_and_borrow_states = mem->shifted_blocks_and_borrow_states;
  auto luts_array_first_step = mem->luts_array_first_step;

  integer_radix_apply_many_univariate_lookup_table<Torus>(
      streams, shifted_blocks_and_borrow_states, lwe_array, bsks, ksks,
      luts_array_first_step, num_many_lut, lut_stride);

  auto shifted_blocks = mem->shifted_blocks;
  auto borrow_states = mem->borrow_states;
  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), borrow_states, 0,
      num_radix_blocks, shifted_blocks_and_borrow_states, 0, num_radix_blocks);
  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), shifted_blocks, 0,
      num_radix_blocks, shifted_blocks_and_borrow_states, num_radix_blocks,
      2 * num_radix_blocks);
}

// (lwe_dimension+1) threads
// (num_radix_blocks / 2) thread blocks
/// @brief Packs each pair of consecutive blocks into one:
/// out[i] = in[2 * i] + factor * in[2 * i + 1]. An unpaired last block is
/// copied.
/// @param lwe_array_out Destination blocks.
/// @param lwe_array_in Source blocks.
/// @param lwe_dimension LWE dimension of the blocks.
/// @param num_radix_blocks Number of source blocks.
/// @param factor Scaling factor applied to the second block of each pair.
template <typename Torus>
static __global__ void
device_pack_blocks(Torus *lwe_array_out, Torus const *lwe_array_in,
                   uint32_t lwe_dimension, uint32_t num_radix_blocks,
                   uint32_t factor) {
  int tid = threadIdx.x + blockIdx.x * blockDim.x;

  if (tid < (lwe_dimension + 1)) {
    for (int bid = 0; bid < (num_radix_blocks / 2); bid++) {
      Torus *lsb_block =
          (Torus *)lwe_array_in + (2 * bid) * (lwe_dimension + 1);
      Torus *msb_block = lsb_block + (lwe_dimension + 1);

      Torus *packed_block = lwe_array_out + bid * (lwe_dimension + 1);

      packed_block[tid] = lsb_block[tid] + factor * msb_block[tid];
    }

    if (num_radix_blocks % 2 == 1) {
      // We couldn't host_pack the last block, so we just copy it
      Torus *lsb_block =
          (Torus *)lwe_array_in + (num_radix_blocks - 1) * (lwe_dimension + 1);
      Torus *last_block =
          lwe_array_out + (num_radix_blocks / 2) * (lwe_dimension + 1);

      last_block[tid] = lsb_block[tid];
    }
  }
}

// Packs the low ciphertext in the message parts of the high ciphertext
// and moves the high ciphertext into the carry part.
//
// This requires the block parameters to have enough room for two ciphertexts,
// so at least as many carry modulus as the message modulus
//
// Expects the carry buffer to be empty
template <typename Torus>
__host__ void pack_blocks(cudaStream_t stream, uint32_t gpu_index,
                          CudaRadixCiphertextFFI *lwe_array_out,
                          CudaRadixCiphertextFFI const *lwe_array_in,
                          uint32_t num_radix_blocks, uint32_t factor,
                          uint32_t message_modulus, uint32_t carry_modulus) {
  if (lwe_array_in->lwe_dimension != lwe_array_out->lwe_dimension)
    PANIC("Cuda error: the input and output should have the same lwe dimension")
  if (lwe_array_in->num_radix_blocks < num_radix_blocks)
    PANIC("Cuda error: the number of blocks to pack should be lower or equal "
          "to the number of blocks of the input")
  if (lwe_array_out->num_radix_blocks < num_packed_pairs(num_radix_blocks))
    PANIC("Cuda error: the number of output blocks should be greater or equal "
          "to the number of packed blocks")
  if (num_radix_blocks == 0)
    return;
  auto lwe_dimension = lwe_array_in->lwe_dimension;
  cuda_set_device(gpu_index);
  int num_blocks = 0, num_threads = 0;
  int num_entries = (lwe_dimension + 1);
  getNumBlocksAndThreads(num_entries, 1024, num_blocks, num_threads);
  device_pack_blocks<Torus><<<num_blocks, num_threads, 0, stream>>>(
      (Torus *)lwe_array_out->ptr, (Torus *)lwe_array_in->ptr, lwe_dimension,
      num_radix_blocks, factor);
  check_cuda_error(cudaGetLastError());

  for (uint bid = 0; bid < num_radix_blocks / 2; bid++) {
    lwe_array_out->degrees[bid] = lwe_array_in->degrees[2 * bid] +
                                  factor * lwe_array_in->degrees[2 * bid + 1];
    lwe_array_out->noise_levels[bid] =
        lwe_array_in->noise_levels[2 * bid] +
        factor * lwe_array_in->noise_levels[2 * bid + 1];
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[bid], message_modulus,
                      carry_modulus);
  }
  if (num_radix_blocks % 2 == 1) {
    lwe_array_out->degrees[num_radix_blocks / 2] =
        lwe_array_in->degrees[num_radix_blocks - 1];
    lwe_array_out->noise_levels[num_radix_blocks / 2] =
        lwe_array_in->noise_levels[num_radix_blocks - 1];
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[num_radix_blocks / 2],
                      message_modulus, carry_modulus);
  }
}

template <typename Torus>
__host__ void scalar_pack_blocks(cudaStream_t stream, uint32_t gpu_index,
                                 CudaRadixCiphertextFFI *lwe_array_out,
                                 Torus const *scalar_array_in,
                                 uint32_t num_radix_blocks, uint32_t factor) {
  if (lwe_array_out->num_radix_blocks < num_packed_pairs(num_radix_blocks))
    PANIC("Cuda error: the number of output blocks should be greater or equal "
          "to the number of packed blocks")
  if (num_radix_blocks == 0)
    return;
  cuda_set_device(gpu_index);
  int num_blocks = 0, num_threads = 0;
  int num_entries = 1;
  getNumBlocksAndThreads(num_entries, 1024, num_blocks, num_threads);
  device_pack_blocks<Torus><<<num_blocks, num_threads, 0, stream>>>(
      (Torus *)lwe_array_out->ptr, scalar_array_in, 0, num_radix_blocks,
      factor);
  check_cuda_error(cudaGetLastError());
}

/**
 * Each bit in lwe_array_in becomes a lwe ciphertext in lwe_array_out
 * Thus, lwe_array_out must be allocated with num_radix_blocks * bits_per_block
 * * (lwe_dimension+1) * sizeeof(Torus) bytes
 */
template <typename Torus, typename KSTorus>
__host__ void
extract_n_bits(CudaStreams streams, CudaRadixCiphertextFFI *lwe_array_out,
               const CudaRadixCiphertextFFI *lwe_array_in, void *const *bsks,
               KSTorus *const *ksks, uint32_t effective_num_radix_blocks,
               uint32_t num_radix_blocks,
               int_bit_extract_luts_buffer<Torus> *bit_extract) {

  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), lwe_array_out, 0,
      num_radix_blocks, lwe_array_in, 0, num_radix_blocks);
  if (effective_num_radix_blocks / num_radix_blocks > 0) {
    for (uint i = 1; i < effective_num_radix_blocks / num_radix_blocks; i++) {
      copy_radix_ciphertext_slice_async<Torus>(
          streams.stream(0), streams.gpu_index(0), lwe_array_out,
          i * num_radix_blocks, (i + 1) * num_radix_blocks, lwe_array_in, 0,
          num_radix_blocks);
    }
  }
  integer_radix_apply_univariate_lookup_table<Torus>(
      streams, lwe_array_out, lwe_array_out, bsks, ksks, bit_extract->lut,
      effective_num_radix_blocks);
}

template <typename Torus, typename KSTorus>
__host__ void
reduce_signs(CudaStreams streams, CudaRadixCiphertextFFI *signs_array_out,
             CudaRadixCiphertextFFI *signs_array_in,
             int_comparison_buffer<Torus> *mem_ptr,
             std::function<Torus(Torus)> sign_handler_f, void *const *bsks,
             KSTorus *const *ksks, uint32_t num_sign_blocks) {

  if (signs_array_out->lwe_dimension != signs_array_in->lwe_dimension)
    PANIC("Cuda error: input lwe dimensions must be the same")
  if (signs_array_in->num_radix_blocks < num_sign_blocks)
    PANIC("Cuda error: input num radix blocks should not be lower "
          "than the number of blocks to operate on")

  auto diff_buffer = mem_ptr->diff_buffer;
  //  auto active_streams = mem_ptr->active_streams;

  auto params = mem_ptr->params;
  auto glwe_dimension = params.glwe_dimension;
  auto polynomial_size = params.polynomial_size;
  auto message_modulus = params.message_modulus;
  auto carry_modulus = params.carry_modulus;

  auto num_bits_in_message = log2_int(message_modulus);
  std::function<Torus(Torus)> reduce_two_orderings_function =
      [diff_buffer, sign_handler_f, num_bits_in_message,
       message_modulus](Torus x) -> Torus {
    Torus msb = (x >> num_bits_in_message) & (message_modulus - 1);
    Torus lsb = x & (message_modulus - 1);

    return diff_buffer->tree_buffer->block_selector_f(msb, lsb);
  };

  auto signs_a = diff_buffer->tmp_signs_a;
  auto signs_b = diff_buffer->tmp_signs_b;

  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), signs_a, 0, num_sign_blocks,
      signs_array_in, 0, num_sign_blocks);
  if (num_sign_blocks > 2) {
    auto lut = diff_buffer->reduce_signs_lut;
    lut->generate_and_broadcast_lut(
        lut->active_streams, {0}, {reduce_two_orderings_function},
        LUT_0_FOR_ALL_BLOCKS, true, {diff_buffer->preallocated_h_lut1});

    while (num_sign_blocks > 2) {
      pack_blocks<Torus>(streams.stream(0), streams.gpu_index(0), signs_b,
                         signs_a, num_sign_blocks, message_modulus,
                         message_modulus, carry_modulus);
      integer_radix_apply_univariate_lookup_table<Torus>(
          streams, signs_a, signs_b, bsks, ksks, lut, num_sign_blocks / 2);

      if (num_sign_blocks % 2 == 1)
        copy_radix_ciphertext_slice_async<Torus>(
            streams.stream(0), streams.gpu_index(0), signs_a,
            num_sign_blocks / 2, num_sign_blocks / 2 + 1, signs_b,
            num_sign_blocks / 2, num_sign_blocks / 2 + 1);

      num_sign_blocks = num_packed_pairs(num_sign_blocks);
    }
  }

  if (num_sign_blocks == 2) {
    std::function<Torus(Torus)> final_lut_f =
        [reduce_two_orderings_function, sign_handler_f](Torus x) -> Torus {
      Torus final_sign = reduce_two_orderings_function(x);
      return sign_handler_f(final_sign);
    };

    auto lut = diff_buffer->reduce_signs_lut;

    lut->generate_and_broadcast_lut(lut->active_streams, {0}, {final_lut_f},
                                    LUT_0_FOR_ALL_BLOCKS, true,
                                    {diff_buffer->preallocated_h_lut2});

    pack_blocks<Torus>(streams.stream(0), streams.gpu_index(0), signs_b,
                       signs_a, num_sign_blocks, message_modulus,
                       message_modulus, carry_modulus);
    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, signs_array_out, signs_b, bsks, ksks, lut, 1);

  } else {

    std::function<Torus(Torus)> final_lut_f =
        [mem_ptr, sign_handler_f, message_modulus](Torus x) -> Torus {
      return sign_handler_f(x & (message_modulus - 1));
    };

    auto lut = mem_ptr->diff_buffer->reduce_signs_lut;
    lut->generate_and_broadcast_lut(lut->active_streams, {0}, {final_lut_f},
                                    LUT_0_FOR_ALL_BLOCKS, true,
                                    {diff_buffer->preallocated_h_lut2});

    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, signs_array_out, signs_a, bsks, ksks, lut, 1);
  }
}

template <typename Torus>
uint64_t scratch_cuda_apply_univariate_lut(
    CudaStreams streams, int_radix_lut<Torus> **mem_ptr, Torus const *input_lut,
    uint32_t num_radix_blocks, int_radix_params params, uint64_t lut_degree,
    bool allocate_gpu_memory) {
  PUSH_RANGE("scratch univar lut")
  uint64_t size_tracker = 0;
  *mem_ptr = new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                      allocate_gpu_memory, size_tracker);
  // It is safe to do this copy on GPU 0, because all LUTs always reside on GPU
  // 0
  cuda_memcpy_with_size_tracking_async_to_gpu(
      (*mem_ptr)->get_lut(0, 0), (void *)input_lut,
      safe_mul_sizeof<Torus>(params.glwe_dimension + 1, params.polynomial_size),
      streams.stream(0), streams.gpu_index(0), allocate_gpu_memory);
  *(*mem_ptr)->get_degree(0) = lut_degree;
  auto active_streams =
      streams.active_gpu_subset(num_radix_blocks, params.pbs_type());
  (*mem_ptr)->broadcast_lut(active_streams);
  POP_RANGE()
  return size_tracker;
}

template <typename Torus, typename KSTorus>
void host_apply_univariate_lut(CudaStreams streams,
                               CudaRadixCiphertextFFI *radix_lwe_out,
                               CudaRadixCiphertextFFI const *radix_lwe_in,
                               int_radix_lut<Torus> *mem, KSTorus *const *ksks,
                               void *const *bsks) {

  integer_radix_apply_univariate_lookup_table<Torus>(
      streams, radix_lwe_out, radix_lwe_in, bsks, ksks, mem,
      radix_lwe_out->num_radix_blocks);
}

template <typename Torus>
uint64_t scratch_cuda_apply_many_univariate_lut(
    CudaStreams streams, int_radix_lut<Torus> **mem_ptr, Torus const *input_lut,
    uint32_t num_radix_blocks, int_radix_params params, uint32_t num_many_lut,
    uint64_t lut_degree, bool allocate_gpu_memory) {
  PUSH_RANGE("scratch many lut")
  uint64_t size_tracker = 0;
  *mem_ptr =
      new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                               num_many_lut, allocate_gpu_memory, size_tracker);
  // It is safe to do this copy on GPU 0, because all LUTs always reside on GPU
  // 0
  cuda_memcpy_with_size_tracking_async_to_gpu(
      (*mem_ptr)->get_lut(0, 0), (void *)input_lut,
      safe_mul_sizeof<Torus>(params.glwe_dimension + 1, params.polynomial_size),
      streams.stream(0), streams.gpu_index(0), allocate_gpu_memory);
  *(*mem_ptr)->get_degree(0) = lut_degree;
  auto active_streams =
      streams.active_gpu_subset(num_radix_blocks, params.pbs_type());
  (*mem_ptr)->broadcast_lut(active_streams);
  POP_RANGE()
  return size_tracker;
}

template <typename Torus, typename KSTorus>
void host_apply_many_univariate_lut(CudaStreams streams,
                                    CudaRadixCiphertextFFI *radix_lwe_out,
                                    CudaRadixCiphertextFFI const *radix_lwe_in,
                                    int_radix_lut<Torus> *mem,
                                    KSTorus *const *ksks, void *const *bsks,
                                    uint32_t num_many_lut,
                                    uint32_t lut_stride) {

  integer_radix_apply_many_univariate_lookup_table<Torus>(
      streams, radix_lwe_out, radix_lwe_in, bsks, ksks, mem, num_many_lut,
      lut_stride);
}

template <typename Torus>
uint64_t scratch_cuda_apply_bivariate_lut(
    CudaStreams streams, int_radix_lut<Torus> **mem_ptr, Torus const *input_lut,
    uint32_t num_radix_blocks, int_radix_params params, uint64_t lut_degree,
    bool allocate_gpu_memory) {
  PUSH_RANGE("scratch bivar lut")
  uint64_t size_tracker = 0;
  *mem_ptr = new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                      allocate_gpu_memory, size_tracker);
  // It is safe to do this copy on GPU 0, because all LUTs always reside on GPU
  // 0
  cuda_memcpy_with_size_tracking_async_to_gpu(
      (*mem_ptr)->get_lut(0, 0), (void *)input_lut,
      safe_mul_sizeof<Torus>(params.glwe_dimension + 1, params.polynomial_size),
      streams.stream(0), streams.gpu_index(0), allocate_gpu_memory);
  *(*mem_ptr)->get_degree(0) = lut_degree;
  auto active_streams =
      streams.active_gpu_subset(num_radix_blocks, params.pbs_type());
  (*mem_ptr)->broadcast_lut(active_streams);
  POP_RANGE()
  return size_tracker;
}

template <typename Torus, typename KSTorus>
void host_apply_bivariate_lut(CudaStreams streams,
                              CudaRadixCiphertextFFI *radix_lwe_out,
                              CudaRadixCiphertextFFI const *radix_lwe_in_1,
                              CudaRadixCiphertextFFI const *radix_lwe_in_2,
                              int_radix_lut<Torus> *mem, KSTorus *const *ksks,
                              void *const *bsks, uint32_t num_radix_blocks,
                              uint32_t shift) {

  integer_radix_apply_bivariate_lookup_table<Torus>(
      streams, radix_lwe_out, radix_lwe_in_1, radix_lwe_in_2, bsks, ksks, mem,
      num_radix_blocks, shift);
}

template <typename Torus>
uint64_t scratch_cuda_propagate_single_carry_inplace(
    CudaStreams streams, int_sc_prop_memory<Torus> **mem_ptr,
    uint32_t num_radix_blocks, int_radix_params params, uint32_t requested_flag,
    bool allocate_gpu_memory) {
  PUSH_RANGE("scratch add & propagate sc")
  uint64_t size_tracker = 0;
  *mem_ptr = new int_sc_prop_memory<Torus>(streams, params, num_radix_blocks,
                                           requested_flag, allocate_gpu_memory,
                                           size_tracker);
  POP_RANGE()
  return size_tracker;
}
// This function perform the three steps of Thomas' new carry propagation
// includes the logic to extract overflow when requested
template <typename Torus, typename KSTorus>
void host_propagate_single_carry(CudaStreams streams,
                                 CudaRadixCiphertextFFI *lwe_array,
                                 CudaRadixCiphertextFFI *carry_out,
                                 const CudaRadixCiphertextFFI *input_carries,
                                 int_sc_prop_memory<Torus> *mem,
                                 void *const *bsks, KSTorus *const *ksks,
                                 uint32_t requested_flag, uint32_t uses_carry) {
  PUSH_RANGE("propagate sc")
  auto num_radix_blocks = lwe_array->num_radix_blocks;
  auto params = mem->params;
  auto lut_stride = mem->lut_stride;
  auto num_many_lut = mem->num_many_lut;
  CudaRadixCiphertextFFI output_flag;
  as_radix_ciphertext_slice<Torus>(&output_flag, mem->output_flag,
                                   num_radix_blocks, num_radix_blocks + 1);
  if (requested_flag == outputFlag::FLAG_OVERFLOW)
    PANIC("Cuda error: single carry propagation is not supported for overflow, "
          "try using add_and_propagate_single_carry");
  if (requested_flag == outputFlag::FLAG_CARRY && carry_out == nullptr)
    PANIC("Cuda error: when requesting FLAG_CARRY, carry_out must be a valid "
          "pointer")
  if (uses_carry == 1) {
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0), lwe_array,
                         lwe_array, input_carries, 1, params.message_modulus,
                         params.carry_modulus);
  }

  // Step 1
  host_compute_shifted_blocks_and_states<Torus>(
      streams, lwe_array, mem->shifted_blocks_state_mem, bsks, ksks, lut_stride,
      num_many_lut);
  auto block_states = mem->shifted_blocks_state_mem->block_states;

  if (requested_flag == outputFlag::FLAG_CARRY) {
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), &output_flag, 0, 1,
        block_states, num_radix_blocks - 1, num_radix_blocks);
  }
  // Step 2
  host_compute_propagation_simulators_and_group_carries<Torus>(
      streams, block_states, params, mem->prop_simu_group_carries_mem, bsks,
      ksks, num_radix_blocks, mem->num_groups);

  auto group_size = mem->prop_simu_group_carries_mem->group_size;

  auto prepared_blocks = mem->prop_simu_group_carries_mem->prepared_blocks;
  auto shifted_blocks = mem->shifted_blocks_state_mem->shifted_blocks;
  host_addition<Torus>(
      streams.stream(0), streams.gpu_index(0), prepared_blocks, shifted_blocks,
      mem->prop_simu_group_carries_mem->simulators, num_radix_blocks,
      params.message_modulus, params.carry_modulus);

  if (requested_flag == outputFlag::FLAG_OVERFLOW ||
      requested_flag == outputFlag::FLAG_CARRY) {
    CudaRadixCiphertextFFI shifted_simulators;
    as_radix_ciphertext_slice<Torus>(
        &shifted_simulators, mem->prop_simu_group_carries_mem->simulators,
        num_radix_blocks - 1, num_radix_blocks);
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0), &output_flag,
                         &output_flag, &shifted_simulators, 1,
                         params.message_modulus, params.carry_modulus);
  }

  host_radix_sum_in_groups<Torus>(
      streams.stream(0), streams.gpu_index(0), prepared_blocks, prepared_blocks,
      mem->prop_simu_group_carries_mem->resolved_carries, num_radix_blocks,
      group_size);
  if (requested_flag == outputFlag::FLAG_CARRY) {
    CudaRadixCiphertextFFI shifted_resolved_carries;
    as_radix_ciphertext_slice<Torus>(
        &shifted_resolved_carries,
        mem->prop_simu_group_carries_mem->resolved_carries, mem->num_groups - 1,
        mem->num_groups);
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0), &output_flag,
                         &output_flag, &shifted_resolved_carries, 1,
                         params.message_modulus, params.carry_modulus);

    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), prepared_blocks,
        num_radix_blocks, num_radix_blocks + 1, &output_flag, 0, 1);
    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, mem->output_flag, prepared_blocks, bsks, ksks,
        mem->lut_message_extract, num_radix_blocks + 1);

    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), lwe_array, 0, num_radix_blocks,
        mem->output_flag, 0, num_radix_blocks);
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), carry_out, 0, 1,
        mem->output_flag, num_radix_blocks, num_radix_blocks + 1);
  } else {
    auto message_extract = mem->lut_message_extract;
    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, lwe_array, prepared_blocks, bsks, ksks, message_extract,
        num_radix_blocks);
  }
  POP_RANGE()
}

// This function perform the three steps of Thomas' new carry propagation
// includes the logic to extract overflow when requested
template <typename Torus, typename KSTorus>
void host_add_and_propagate_single_carry(
    CudaStreams streams, CudaRadixCiphertextFFI *lhs_array,
    const CudaRadixCiphertextFFI *rhs_array, CudaRadixCiphertextFFI *carry_out,
    const CudaRadixCiphertextFFI *input_carries, int_sc_prop_memory<Torus> *mem,
    void *const *bsks, KSTorus *const *ksks, uint32_t requested_flag,
    uint32_t uses_carry) {
  PUSH_RANGE("add & propagate sc")
  if (lhs_array->num_radix_blocks != rhs_array->num_radix_blocks)
    PANIC("Cuda error: input and output num radix blocks must be the same")

  // Check input carries if used
  if (uses_carry == 1) {
    if (input_carries == nullptr)
      PANIC("Cuda error: if uses_carry is enabled, input_carries cannot be a "
            "null pointer");
    if (lhs_array->lwe_dimension != input_carries->lwe_dimension)
      PANIC(
          "Cuda error: input and input_carries lwe dimension must be the same");
  }

  // Allow nullptr for carry_out if FLAG_NONE is requested
  if ((requested_flag == outputFlag::FLAG_OVERFLOW ||
       requested_flag == outputFlag::FLAG_CARRY)) {
    if (carry_out == nullptr)
      PANIC("Cuda error: when requesting FLAG_CARRY or FLAG_OVERFLOW, "
            "carry_out must be a valid pointer")
    if (lhs_array->lwe_dimension != carry_out->lwe_dimension)
      PANIC("Cuda error: input and carry_out lwe dimension must be the same")
  }

  auto num_radix_blocks = lhs_array->num_radix_blocks;
  auto params = mem->params;
  auto lut_stride = mem->lut_stride;
  auto num_many_lut = mem->num_many_lut;
  CudaRadixCiphertextFFI output_flag;
  as_radix_ciphertext_slice<Torus>(&output_flag, mem->output_flag,
                                   num_radix_blocks, num_radix_blocks + 1);

  if (requested_flag == outputFlag::FLAG_OVERFLOW) {
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), mem->last_lhs, 0, 1, lhs_array,
        num_radix_blocks - 1, num_radix_blocks);
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), mem->last_rhs, 0, 1, rhs_array,
        num_radix_blocks - 1, num_radix_blocks);
  }

  host_addition<Torus>(streams.stream(0), streams.gpu_index(0), lhs_array,
                       lhs_array, rhs_array, num_radix_blocks,
                       params.message_modulus, params.carry_modulus);

  if (uses_carry == 1) {
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0), lhs_array,
                         lhs_array, input_carries, 1, params.message_modulus,
                         params.carry_modulus);
  }
  // Step 1
  host_compute_shifted_blocks_and_states<Torus>(
      streams, lhs_array, mem->shifted_blocks_state_mem, bsks, ksks, lut_stride,
      num_many_lut);
  auto block_states = mem->shifted_blocks_state_mem->block_states;
  if (requested_flag == outputFlag::FLAG_OVERFLOW) {
    auto lut_overflow_prep = mem->lut_overflow_flag_prep;
    integer_radix_apply_bivariate_lookup_table<Torus>(
        streams, &output_flag, mem->last_lhs, mem->last_rhs, bsks, ksks,
        lut_overflow_prep, 1, lut_overflow_prep->params.message_modulus);
  } else if (requested_flag == outputFlag::FLAG_CARRY) {
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), &output_flag, 0, 1,
        block_states, num_radix_blocks - 1, num_radix_blocks);
  }

  // Step 2
  host_compute_propagation_simulators_and_group_carries<Torus>(
      streams, block_states, params, mem->prop_simu_group_carries_mem, bsks,
      ksks, num_radix_blocks, mem->num_groups);

  auto group_size = mem->prop_simu_group_carries_mem->group_size;

  auto prepared_blocks = mem->prop_simu_group_carries_mem->prepared_blocks;
  auto shifted_blocks = mem->shifted_blocks_state_mem->shifted_blocks;
  host_addition<Torus>(
      streams.stream(0), streams.gpu_index(0), prepared_blocks, shifted_blocks,
      mem->prop_simu_group_carries_mem->simulators, num_radix_blocks,
      params.message_modulus, params.carry_modulus);

  if (requested_flag == outputFlag::FLAG_OVERFLOW ||
      requested_flag == outputFlag::FLAG_CARRY) {
    CudaRadixCiphertextFFI shifted_simulators;
    as_radix_ciphertext_slice<Torus>(
        &shifted_simulators, mem->prop_simu_group_carries_mem->simulators,
        num_radix_blocks - 1, num_radix_blocks);
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0), &output_flag,
                         &output_flag, &shifted_simulators, 1,
                         params.message_modulus, params.carry_modulus);
  }

  // Step 3
  //  Add carries and cleanup OutputFlag::None
  host_radix_sum_in_groups<Torus>(
      streams.stream(0), streams.gpu_index(0), prepared_blocks, prepared_blocks,
      mem->prop_simu_group_carries_mem->resolved_carries, num_radix_blocks,
      group_size);

  if (requested_flag == outputFlag::FLAG_OVERFLOW ||
      requested_flag == outputFlag::FLAG_CARRY) {
    if (num_radix_blocks == 1 && requested_flag == outputFlag::FLAG_OVERFLOW &&
        uses_carry == 1) {
      host_addition<Torus>(streams.stream(0), streams.gpu_index(0),
                           &output_flag, &output_flag, input_carries, 1,
                           params.message_modulus, params.carry_modulus);

    } else {
      CudaRadixCiphertextFFI shifted_resolved_carries;
      as_radix_ciphertext_slice<Torus>(
          &shifted_resolved_carries,
          mem->prop_simu_group_carries_mem->resolved_carries,
          mem->num_groups - 1, mem->num_groups);
      host_addition<Torus>(streams.stream(0), streams.gpu_index(0),
                           &output_flag, &output_flag,
                           &shifted_resolved_carries, 1, params.message_modulus,
                           params.carry_modulus);
    }
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), prepared_blocks,
        num_radix_blocks, num_radix_blocks + 1, &output_flag, 0, 1);
    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, mem->output_flag, prepared_blocks, bsks, ksks,
        mem->lut_message_extract, num_radix_blocks + 1);

    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), lhs_array, 0, num_radix_blocks,
        mem->output_flag, 0, num_radix_blocks);

    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), carry_out, 0, 1,
        mem->output_flag, num_radix_blocks, num_radix_blocks + 1);
  } else {
    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, lhs_array, prepared_blocks, bsks, ksks,
        mem->lut_message_extract, num_radix_blocks);
  }
  POP_RANGE()
}

/// @brief Extracts the carries of blocks so that each block ends up holding
/// at most a message plus the carry of the block below it: block 0 becomes its
/// message, and block i becomes message_i + carry_{i-1}. The carry of the last
/// block is dropped and never computed.
/// @tparam Torus Integer type of the ciphertexts.
/// @tparam KSTorus Integer type of the keyswitch keys.
/// @param streams Streams the computation runs on.
/// @param blocks Radix ciphertext updated in place, at least 2 blocks.
/// @param mem_ptr Full propagation buffer holding the message / carry LUTs and
/// the temporary blocks.
/// @param ksks Keyswitch keys, one per GPU.
/// @param bsks Bootstrapping keys, one per GPU.
template <typename Torus, typename KSTorus>
void host_full_propagate_extract_carries(CudaStreams streams,
                                         CudaRadixCiphertextFFI *blocks,
                                         int_fullprop_buffer<Torus> *mem_ptr,
                                         KSTorus *const *ksks,
                                         void *const *bsks) {
  auto params = mem_ptr->params;
  auto num_blocks = blocks->num_radix_blocks;
  auto tmp = mem_ptr->tmp_message_carry;
  PANIC_IF_FALSE(num_blocks >= 2,
                 "Cuda error: carry extraction needs at least 2 blocks");

  copy_radix_ciphertext_slice_async<Torus>(streams.stream(0),
                                           streams.gpu_index(0), tmp, 0,
                                           num_blocks, blocks, 0, num_blocks);
  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), tmp, num_blocks,
      2 * num_blocks - 1, blocks, 0, num_blocks - 1);
  integer_radix_apply_univariate_lookup_table<Torus>(
      streams, tmp, tmp, bsks, ksks, mem_ptr->lut_message_carry,
      2 * num_blocks - 1);

  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), blocks, 0, 1, tmp, 0, 1);
  CudaRadixCiphertextFFI blocks_except_first, messages_except_first,
      carries_except_last;
  as_radix_ciphertext_slice<Torus>(&blocks_except_first, blocks, 1, num_blocks);
  as_radix_ciphertext_slice<Torus>(&messages_except_first, tmp, 1, num_blocks);
  as_radix_ciphertext_slice<Torus>(&carries_except_last, tmp, num_blocks,
                                   2 * num_blocks - 1);
  host_addition<Torus>(streams.stream(0), streams.gpu_index(0),
                       &blocks_except_first, &messages_except_first,
                       &carries_except_last, num_blocks - 1,
                       params.message_modulus, params.carry_modulus);
}

/// @brief Propagates the carries of input_blocks in place and cleans their
/// noise, so that every block ends with an empty carry and a nominal noise.
/// Follows the following algorithm:
///  - if no block has a carry, only a message extraction on all blocks, and
///    only if some block has a noise above nominal
///  - with at least 4 bits per block, a parallel single carry propagation,
///    preceded by a carry extraction if some block is too big for it
///  - otherwise, a carry extraction then a sequential propagation, one block
///    after the other
/// @tparam Torus Integer type of the ciphertexts.
/// @tparam KSTorus Integer type of the keyswitch keys.
/// @param streams Streams the computation runs on.
/// @param input_blocks Radix ciphertext propagated in place. It must have as
/// many blocks as mem_ptr was created for.
/// @param mem_ptr Full propagation buffer created for the input's block count.
/// @param ksks Keyswitch keys, one per GPU.
/// @param bsks Bootstrapping keys, one per GPU.
template <typename Torus, typename KSTorus>
void host_full_propagate_inplace(CudaStreams streams,
                                 CudaRadixCiphertextFFI *input_blocks,
                                 int_fullprop_buffer<Torus> *mem_ptr,
                                 KSTorus *const *ksks, void *const *bsks) {

  auto params = mem_ptr->params;
  auto message_modulus = params.message_modulus;
  auto num_blocks = mem_ptr->num_radix_blocks;
  PANIC_IF_FALSE(num_blocks == input_blocks->num_radix_blocks,
                 "Cuda error: full propagation memory was created for %u "
                 "blocks, not %u",
                 num_blocks, input_blocks->num_radix_blocks);

  CudaRadixCiphertextFFI blocks;
  as_radix_ciphertext_slice<Torus>(&blocks, input_blocks, 0, num_blocks);

  uint64_t max_degree = 0;
  bool has_noisy_block = false;
  for (uint32_t i = 0; i < num_blocks; i++) {
    max_degree = std::max(max_degree, blocks.degrees[i]);
    has_noisy_block |= blocks.noise_levels[i] > NoiseLevel::NOMINAL;
  }

  // Without carries, or with a single block whose carry would be dropped, a
  // message extraction is enough. The first n LUT indexes are message ones.
  bool has_carries = max_degree >= message_modulus;
  if (!has_carries || num_blocks == 1) {
    if (has_carries || has_noisy_block)
      integer_radix_apply_univariate_lookup_table<Torus>(
          streams, &blocks, &blocks, bsks, ksks, mem_ptr->lut_message_carry,
          num_blocks);
    return;
  }

  if (mem_ptr->use_single_carry_propagation) {
    // The CPU extracts from degree 2 * (message_modulus - 1), which the single
    // carry propagation still supports, e.g. right after an unchecked add.
    if (max_degree >= mem_ptr->single_carry_degree_limit)
      host_full_propagate_extract_carries<Torus>(streams, &blocks, mem_ptr,
                                                 ksks, bsks);
    for (uint32_t i = 0; i < num_blocks; i++)
      PANIC_IF_FALSE(blocks.degrees[i] < mem_ptr->single_carry_degree_limit,
                     "Cuda error: block %u has degree %lu, too high for the "
                     "single carry propagation",
                     i, (unsigned long)blocks.degrees[i]);
    host_propagate_single_carry<Torus>(streams, &blocks, nullptr, nullptr,
                                       mem_ptr->sc_prop_mem, bsks, ksks,
                                       outputFlag::FLAG_NONE, 0);
    return;
  }

  // Unlike the CPU, the extraction is always done first: it costs the same
  // number of PBS rounds, as the sequential propagation then starts one block
  // later, and it guarantees each block can receive a carry without
  // overflowing its degree or noise.
  host_full_propagate_extract_carries<Torus>(streams, &blocks, mem_ptr, ksks,
                                             bsks);
  auto tmp = mem_ptr->tmp_message_carry;
  CudaRadixCiphertextFFI carry;
  as_radix_ciphertext_slice<Torus>(&carry, tmp, 1, 2);
  for (uint32_t i = 1; i < num_blocks; i++) {
    // The carry of the last block would be dropped: only its message is
    // computed
    bool is_last_block = i + 1 == num_blocks;
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp, 0, 1, &blocks, i, i + 1);
    if (!is_last_block)
      copy_radix_ciphertext_slice_async<Torus>(streams.stream(0),
                                               streams.gpu_index(0), tmp, 1, 2,
                                               &blocks, i, i + 1);
    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, tmp, tmp, bsks, ksks, mem_ptr->lut_sequential,
        is_last_block ? 1 : 2);
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), &blocks, i, i + 1, tmp, 0, 1);

    if (!is_last_block) {
      CudaRadixCiphertextFFI next_block;
      as_radix_ciphertext_slice<Torus>(&next_block, &blocks, i + 1, i + 2);
      host_addition<Torus>(streams.stream(0), streams.gpu_index(0), &next_block,
                           &next_block, &carry, 1, params.message_modulus,
                           params.carry_modulus);
    }
  }
}

template <typename Torus>
uint64_t scratch_cuda_full_propagation(CudaStreams streams,
                                       int_fullprop_buffer<Torus> **mem_ptr,
                                       int_radix_params params,
                                       uint32_t num_radix_blocks,
                                       bool allocate_gpu_memory) {

  uint64_t size_tracker = 0;
  *mem_ptr = new int_fullprop_buffer<Torus>(streams, params, num_radix_blocks,
                                            allocate_gpu_memory, size_tracker);
  return size_tracker;
}

/** @brief Subtracts the first num_radix_blocks blocks of input_2 (rhs) from
 * input_1 (lhs) using wrapping LWE subtraction. Degrees and noise levels are
 * updated accordingly. This is a fully levelled subtraction and no PBS is
 * performed.
 * @param output destination radix-ciphertext
 * @param input_1 lhs radix-ciphertext
 * @param input_2 rhs radix-ciphertext
 * @param num_radix_blocks number of blocks to subtract
 */
template <typename T>
__host__ void host_subtraction(cudaStream_t stream, uint32_t gpu_index,
                               CudaRadixCiphertextFFI *output,
                               CudaRadixCiphertextFFI const *input_1,
                               CudaRadixCiphertextFFI const *input_2,
                               uint32_t num_radix_blocks,
                               uint32_t message_modulus,
                               uint32_t carry_modulus) {

  GPU_ASSERT(output->lwe_dimension == input_1->lwe_dimension &&
                 output->lwe_dimension == input_2->lwe_dimension,
             "Cuda error: input and output lwe_dimensions must be the same");
  cuda_set_device(gpu_index);
  int lwe_size = output->lwe_dimension + 1;
  int num_blocks = 0, num_threads = 0;
  int num_entries = num_radix_blocks * lwe_size;
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  subtraction<T>
      <<<grid, thds, 0, stream>>>((T *)output->ptr, (T const *)input_1->ptr,
                                  (T const *)input_2->ptr, num_entries);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < num_radix_blocks; i++) {
    // This degree can overflow the input PBS maximum degree
    // so we set the worst case degree on the output
    output->degrees[i] = carry_modulus * message_modulus * 2 - 1;
    output->noise_levels[i] =
        input_1->noise_levels[i] + input_2->noise_levels[i];
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
}

template <typename Torus>
uint64_t scratch_cuda_integer_overflowing_sub(
    CudaStreams streams, int_borrow_prop_memory<Torus> **mem_ptr,
    uint32_t num_radix_blocks, int_radix_params params,
    uint32_t compute_overflow, bool allocate_gpu_memory) {
  PUSH_RANGE("scratch overflow sub")
  uint64_t size_tracker = 0;
  *mem_ptr = new int_borrow_prop_memory<Torus>(
      streams, params, num_radix_blocks, compute_overflow, allocate_gpu_memory,
      size_tracker);
  POP_RANGE()
  return size_tracker;
}

// This function perform the three steps of Thomas' new borrow propagation
// includes the logic to extract overflow when requested
template <typename Torus, typename KSTorus>
void host_single_borrow_propagate(CudaStreams streams,
                                  CudaRadixCiphertextFFI *lwe_array,
                                  CudaRadixCiphertextFFI *overflow_block,
                                  const CudaRadixCiphertextFFI *input_borrow,
                                  int_borrow_prop_memory<Torus> *mem,
                                  void *const *bsks, KSTorus *const *ksks,
                                  uint32_t num_groups,
                                  uint32_t compute_overflow,
                                  uint32_t uses_input_borrow) {
  auto num_radix_blocks = lwe_array->num_radix_blocks;
  auto params = mem->params;
  auto glwe_dimension = params.glwe_dimension;
  auto polynomial_size = params.polynomial_size;
  auto message_modulus = params.message_modulus;
  auto carry_modulus = params.carry_modulus;
  uint32_t big_lwe_size = glwe_dimension * polynomial_size + 1;
  auto big_lwe_dimension = big_lwe_size - 1;
  auto lut_stride = mem->lut_stride;
  auto num_many_lut = mem->num_many_lut;

  if (mem->num_groups < num_groups)
    PANIC("Cuda error: inconsistency in num_groups")
  if (uses_input_borrow == 1) {
    host_unchecked_sub_with_correcting_term<Torus>(
        streams.stream(0), streams.gpu_index(0), lwe_array, lwe_array,
        input_borrow, 1, message_modulus, carry_modulus);
  }
  // Step 1
  host_compute_shifted_blocks_and_borrow_states<Torus>(
      streams, lwe_array, mem->shifted_blocks_borrow_state_mem, bsks, ksks,
      lut_stride, num_many_lut);

  auto borrow_states = mem->shifted_blocks_borrow_state_mem->borrow_states;
  copy_radix_ciphertext_slice_async<Torus>(
      streams.stream(0), streams.gpu_index(0), mem->overflow_block, 0, 1,
      borrow_states, num_radix_blocks - 1, num_radix_blocks);

  // Step 2
  host_compute_propagation_simulators_and_group_carries<Torus>(
      streams, borrow_states, params, mem->prop_simu_group_carries_mem, bsks,
      ksks, num_radix_blocks, num_groups);

  auto prepared_blocks = mem->prop_simu_group_carries_mem->prepared_blocks;

  GPU_ASSERT(
      big_lwe_dimension == prepared_blocks->lwe_dimension,
      "Cuda error: big_lwe_dimension must match ciphertexts' lwe_dimension");
  host_subtraction<Torus>(streams.stream(0), streams.gpu_index(0),
                          prepared_blocks,
                          mem->shifted_blocks_borrow_state_mem->shifted_blocks,
                          mem->prop_simu_group_carries_mem->simulators,
                          num_radix_blocks, message_modulus, carry_modulus);

  host_add_scalar_one_inplace<Torus>(streams, prepared_blocks, message_modulus,
                                     carry_modulus);

  if (compute_overflow == outputFlag::FLAG_OVERFLOW) {
    CudaRadixCiphertextFFI shifted_simulators;
    as_radix_ciphertext_slice<Torus>(
        &shifted_simulators, mem->prop_simu_group_carries_mem->simulators,
        num_radix_blocks - 1, num_radix_blocks);
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0),
                         mem->overflow_block, mem->overflow_block,
                         &shifted_simulators, 1, params.message_modulus,
                         params.carry_modulus);
  }
  CudaRadixCiphertextFFI resolved_borrows;
  as_radix_ciphertext_slice<Torus>(
      &resolved_borrows, mem->prop_simu_group_carries_mem->resolved_carries,
      num_groups - 1, num_groups);

  // Step 3
  //  This needs to be done before because in next step we modify the resolved
  //  borrows
  if (compute_overflow == outputFlag::FLAG_OVERFLOW) {
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0),
                         mem->overflow_block, mem->overflow_block,
                         &resolved_borrows, 1, params.message_modulus,
                         params.carry_modulus);
  }

  mem->internal_streams.internal_streams_wait_for_main_stream_0(streams);

  CudaStreams sub_streams_1 = mem->internal_streams[0];
  CudaStreams sub_streams_2 = mem->internal_streams[1];

  if (compute_overflow == outputFlag::FLAG_OVERFLOW) {
    auto borrow_flag = mem->lut_borrow_flag;
    integer_radix_apply_univariate_lookup_table<Torus>(
        sub_streams_1, overflow_block, mem->overflow_block, bsks, ksks,
        borrow_flag, 1);
  }

  auto resolved_carries = mem->prop_simu_group_carries_mem->resolved_carries;
  GPU_ASSERT(
      big_lwe_dimension == resolved_carries->lwe_dimension,
      "Cuda error: big_lwe_dimension must match ciphertexts' lwe_dimension");
  host_negation<Torus>(sub_streams_2.stream(0), sub_streams_2.gpu_index(0),
                       resolved_carries, resolved_carries, num_groups,
                       message_modulus, carry_modulus);

  host_radix_sum_in_groups<Torus>(
      sub_streams_2.stream(0), sub_streams_2.gpu_index(0), prepared_blocks,
      prepared_blocks, resolved_carries, num_radix_blocks, mem->group_size);

  auto message_extract = mem->lut_message_extract;
  integer_radix_apply_univariate_lookup_table<Torus>(
      sub_streams_2, lwe_array, prepared_blocks, bsks, ksks, message_extract,
      num_radix_blocks);

  mem->internal_streams.main_stream_0_wait_for_internal_streams(streams);
}

/// Brings blocks to the noise squashing parameters, with a keyswitch then a
/// 128-bit PBS per output block.
///
/// pack_by_pairs, given to the scratch, selects what each PBS takes. Example
/// with 4 input blocks b0..b3 of 2 message bits and 2 carry bits:
///
///   pack_by_pairs | output blocks  | input of each PBS         | input needs
///   true          | 2 (half, ceil) | b0 + 4 * b1, b2 + 4 * b3  | empty carries
///   false         | 4 (as many)    | b0, b1, b2, b3            | nothing more
///
/// false is for blocks that hold data in their carry bits, which leaves no
/// room to pack them by pairs. Any other number of output blocks is refused.
template <typename InputTorus, typename KSTorus>
__host__ void
integer_radix_apply_noise_squashing(CudaStreams streams,
                                    CudaRadixCiphertextFFI *lwe_array_out,
                                    CudaRadixCiphertextFFI const *lwe_array_in,
                                    int_noise_squashing_lut<InputTorus> *lut,
                                    void *const *bsks, KSTorus *const *ksks) {

  PUSH_RANGE("apply noise squashing")
  auto params = lut->params;
  auto big_lwe_dimension = params.big_lwe_dimension;
  auto small_lwe_dimension = params.small_lwe_dimension;
  auto ks_level = params.ks_level;
  auto ks_base_log = params.ks_base_log;

  if (lut->pack_by_pairs) {
    if (lwe_array_out->num_radix_blocks !=
        (lwe_array_in->num_radix_blocks + 1) / 2)
      PANIC("Cuda error: num output radix blocks should be "
            "half ceil the number input radix blocks")
  } else if (lwe_array_out->num_radix_blocks != lwe_array_in->num_radix_blocks)
    PANIC("Cuda error: num output radix blocks should be the number input "
          "radix blocks when they are not packed by pairs")

  /// For multi GPU execution we create vectors of pointers for inputs and
  /// outputs
  auto lwe_array_pbs_in =
      lut->pack_by_pairs ? lut->tmp_lwe_before_ks : lwe_array_in;
  std::vector<InputTorus *> lwe_array_in_vec = lut->lwe_array_in_vec;
  std::vector<InputTorus *> lwe_after_ks_vec = lut->lwe_after_ks_vec;
  std::vector<__uint128_t *> lwe_after_pbs_vec = lut->lwe_after_pbs_vec;
  std::vector<InputTorus *> lwe_trivial_indexes_vec =
      lut->lwe_trivial_indexes_vec;

  if (lut->pack_by_pairs)
    // We know carry is empty so we can pack two blocks in one
    pack_blocks<InputTorus>(
        streams.stream(0), streams.gpu_index(0), lut->tmp_lwe_before_ks,
        lwe_array_in, lwe_array_in->num_radix_blocks, params.message_modulus,
        params.message_modulus, params.carry_modulus);

  // Since the radix ciphertexts are packed, we have to use the num_radix_blocks
  // from the output ct
  auto active_streams = streams.active_gpu_subset_u128(
      lwe_array_out->num_radix_blocks, params.pbs_type());
  if (active_streams.count() == 1) {
    execute_keyswitch_async<InputTorus>(
        streams.get_ith(0), lwe_after_ks_vec[0], lwe_trivial_indexes_vec[0],
        (InputTorus *)lwe_array_pbs_in->ptr, lut->lwe_indexes_in, ksks,
        lut->input_big_lwe_dimension, small_lwe_dimension, ks_base_log,
        ks_level, lwe_array_out->num_radix_blocks,
        lut->using_trivial_lwe_indexes);

    /// Apply PBS to apply a LUT, reduce the noise and go from a small LWE
    /// dimension to a big LWE dimension
    ///
    /// int_noise_squashing_lut doesn't support a different output or lut
    /// indexing than the trivial
    execute_pbs_async<uint64_t, __uint128_t>(
        streams.get_ith(0), (__uint128_t *)lwe_array_out->ptr,
        lwe_trivial_indexes_vec[0], lut->lut_vec, lwe_trivial_indexes_vec,
        lwe_after_ks_vec[0], lwe_trivial_indexes_vec[0], bsks, lut->buffer,
        params.bsk_params(), lwe_array_out->num_radix_blocks, 0, 0);
  } else {
    /// Make sure all data that should be on GPU 0 is indeed there
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));

    /// With multiple GPUs we push to the vectors on each GPU then when we
    /// gather data to GPU 0 we can copy back to the original indexing
    multi_gpu_scatter_lwe_async<InputTorus>(
        active_streams, lwe_array_in_vec, (InputTorus *)lwe_array_pbs_in->ptr,
        lut->lwe_indexes_in, lut->using_trivial_lwe_indexes,
        lut->lwe_aligned_scatter_vec, lut->event_pool,
        lut->active_streams.count(), lwe_array_out->num_radix_blocks,
        lut->input_big_lwe_dimension + 1);

    execute_keyswitch_async<InputTorus>(
        active_streams, lwe_after_ks_vec, lwe_trivial_indexes_vec,
        lwe_array_in_vec, lwe_trivial_indexes_vec, ksks,
        lut->input_big_lwe_dimension, small_lwe_dimension, ks_base_log,
        ks_level, lwe_array_out->num_radix_blocks, true);

    /// int_noise_squashing_lut doesn't support a different output or lut
    /// indexing than the trivial
    execute_pbs_async<uint64_t, __uint128_t>(
        active_streams, lwe_after_pbs_vec, lwe_trivial_indexes_vec,
        lut->lut_vec, lwe_trivial_indexes_vec, lwe_after_ks_vec,
        lwe_trivial_indexes_vec, bsks, lut->buffer, params.bsk_params(),
        lwe_array_out->num_radix_blocks, 0, 0);

    /// Copy data back to GPU 0 and release vecs
    /// In apply noise squashing we always use trivial indexes
    multi_gpu_gather_lwe_async<__uint128_t>(
        active_streams, (__uint128_t *)lwe_array_out->ptr, lwe_after_pbs_vec,
        nullptr, lut->using_trivial_lwe_indexes, lut->lwe_aligned_gather_vec,
        lut->event_pool, lwe_array_out->num_radix_blocks,
        big_lwe_dimension + 1);

    /// Synchronize all GPUs
    streams.synchronize();
  }
  for (uint i = 0; i < lut->num_blocks; i++) {
    lwe_array_out->degrees[i] = lut->degrees[0];
    lwe_array_out->noise_levels[i] = NoiseLevel::NOMINAL;
    CHECK_NOISE_LEVEL(lwe_array_out->noise_levels[i], params.message_modulus,
                      params.carry_modulus);
  }
  POP_RANGE()
}

/** @brief Adds a vector of plaintexts to a radix-ciphertext by modifying only
 * the body of each block. Noise levels are propagated unchanged. This is a
 * fully levelled addition and no PBS is performed.
 * @param output destination radix-ciphertext
 * @param lwe_input input radix-ciphertext
 * @param d_plaintext_input GPU array of plaintexts, one per ciphertext block
 * @param h_plaintext_degrees CPU copy of the plaintexts, one per block, used as
 * degrees
 * @param lwe_dimension number of mask elements in each LWE ciphertext
 * @param lwe_ciphertext_count number of ciphertext blocks
 */
template <typename T>
__host__ void host_addition_plaintext(
    cudaStream_t stream, uint32_t gpu_index, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI const *lwe_input, T const *d_plaintext_input,
    uint64_t const *h_plaintext_degrees, const uint32_t lwe_dimension,
    const uint32_t lwe_ciphertext_count, const uint32_t message_modulus,
    const uint32_t carry_modulus) {

  cuda_set_device(gpu_index);
  int num_blocks = 0, num_threads = 0;
  int num_entries = lwe_ciphertext_count;
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  cuda_memcpy_async_gpu_to_gpu((T *)output->ptr, (T const *)lwe_input->ptr,
                               safe_mul_sizeof<T>((size_t)(lwe_dimension + 1),
                                                  (size_t)lwe_ciphertext_count),
                               stream, gpu_index);
  plaintext_addition<T><<<grid, thds, 0, stream>>>(
      (T *)output->ptr, (T const *)lwe_input->ptr, d_plaintext_input,
      lwe_dimension, num_entries);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < lwe_ciphertext_count; i++) {
    output->noise_levels[i] = lwe_input->noise_levels[i];
    // The plaintext is decomposed rust-side
    // along with its degrees
    output->degrees[i] = lwe_input->degrees[i] + h_plaintext_degrees[i];
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
}

/** @brief Adds a single plaintext scalar to all blocks of a radix-ciphertext
 * by modifying only the body of each block. Noise levels are propagated
 * unchanged. This is a fully levelled addition and no PBS is performed.
 * @param output destination radix-ciphertext
 * @param lwe_input input radix-ciphertext
 * @param plaintext_input scalar plaintext added to every block body
 * @param plaintext_degree degree of the plaintext scalar
 * @param lwe_dimension number of mask elements in each LWE ciphertext
 * @param lwe_ciphertext_count number of ciphertext blocks
 */
template <typename T>
__host__ void host_addition_plaintext_scalar(
    cudaStream_t stream, uint32_t gpu_index, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI const *lwe_input, const T plaintext_input,
    const uint64_t plaintext_degree, const uint32_t lwe_dimension,
    const uint32_t lwe_ciphertext_count, const uint32_t message_modulus,
    const uint32_t carry_modulus) {

  cuda_set_device(gpu_index);
  int num_blocks = 0, num_threads = 0;
  int num_entries = lwe_ciphertext_count;
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  cuda_memcpy_async_gpu_to_gpu((T *)output->ptr, (T const *)lwe_input->ptr,
                               safe_mul_sizeof<T>((size_t)(lwe_dimension + 1),
                                                  (size_t)lwe_ciphertext_count),
                               stream, gpu_index);
  plaintext_addition_scalar<T>
      <<<grid, thds, 0, stream>>>((T *)output->ptr, (T const *)lwe_input->ptr,
                                  plaintext_input, lwe_dimension, num_entries);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < lwe_ciphertext_count; i++) {
    output->noise_levels[i] = lwe_input->noise_levels[i];
    output->degrees[i] = lwe_input->degrees[i] + plaintext_degree;
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
}

/** @brief Multiplies each block of a radix-ciphertext by a corresponding
 * cleartext scalar from a vector. This is a fully levelled multiplication and
 * no PBS is performed.
 * @param output destination radix-ciphertext
 * @param lwe_input input radix-ciphertext
 * @param d_cleartext_input GPU array of cleartext scalars, one per block
 * @param h_cleartext_degrees CPU array of cleartext degrees, one per block
 * @param lwe_dimension number of mask elements in each LWE ciphertext
 * @param lwe_ciphertext_count number of ciphertext blocks
 */
template <typename T>
__host__ void host_cleartext_vec_multiplication(
    cudaStream_t stream, uint32_t gpu_index, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI const *lwe_input, T const *d_cleartext_input,
    uint64_t const *h_cleartext_degrees, const uint32_t lwe_dimension,
    const uint32_t lwe_ciphertext_count, const uint32_t message_modulus,
    const uint32_t carry_modulus) {

  cuda_set_device(gpu_index);
  int lwe_size = lwe_dimension + 1;
  int num_blocks = 0, num_threads = 0;
  int num_entries = lwe_ciphertext_count * lwe_size;
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  cleartext_vec_multiplication<T><<<grid, thds, 0, stream>>>(
      (T *)output->ptr, (T const *)lwe_input->ptr, d_cleartext_input,
      lwe_dimension, num_entries);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < lwe_ciphertext_count; i++) {
    output->noise_levels[i] =
        lwe_input->noise_levels[i] * h_cleartext_degrees[i];
    output->degrees[i] = lwe_input->degrees[i] * h_cleartext_degrees[i];
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
}

/** @brief Multiplies all blocks of a radix-ciphertext by a single cleartext
 * scalar. This is a fully levelled multiplication and no PBS is performed.
 * @param output destination radix-ciphertext
 * @param lwe_input input radix-ciphertext
 * @param cleartext_input scalar cleartext multiplied with every block
 */
template <typename T>
__host__ void host_cleartext_multiplication(
    cudaStream_t stream, uint32_t gpu_index, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI const *lwe_input, T cleartext_input,
    const uint32_t message_modulus, const uint32_t carry_modulus) {

  cuda_set_device(gpu_index);
  int num_blocks = 0, num_threads = 0;
  uint32_t num_entries =
      lwe_input->num_radix_blocks * (lwe_input->lwe_dimension + 1);
  getNumBlocksAndThreads(num_entries, 512, num_blocks, num_threads);
  dim3 grid(num_blocks, 1, 1);
  dim3 thds(num_threads, 1, 1);

  cleartext_multiplication<T>
      <<<grid, thds, 0, stream>>>((T *)output->ptr, (T const *)lwe_input->ptr,
                                  cleartext_input, num_entries);
  check_cuda_error(cudaGetLastError());
  for (uint i = 0; i < lwe_input->num_radix_blocks; i++) {
    output->noise_levels[i] = lwe_input->noise_levels[i] * cleartext_input;
    output->degrees[i] = lwe_input->degrees[i] * cleartext_input;
    CHECK_NOISE_LEVEL(output->noise_levels[i], message_modulus, carry_modulus);
  }
}

/// @brief Pairwise in-place addition for one level of a binary tree fold.
///
/// Each thread adds data[idx + right_offset] onto data[idx] using a
/// grid-stride loop, where the caller precomputes right_offset and
/// total_elements so no per-element division is needed.
///
/// @param data            Flattened [entry][block][lwe_coeff] array (modified
/// in place)
/// @param right_offset    Offset in Torus words from left to right operand
/// @param total_elements  Number of Torus words to process (left half only)
template <typename Torus>
__global__ void device_binary_tree_fold(Torus *__restrict__ data,
                                        uint32_t right_offset,
                                        uint32_t total_elements) {
  uint32_t idx = threadIdx.x + blockIdx.x * blockDim.x;
  uint32_t stride = blockDim.x * gridDim.x;
  for (; idx < total_elements; idx += stride) {
    data[idx] += data[idx + right_offset];
  }
}

/// @brief Reduces num_entries one-hot radix ciphertexts into one via pairwise
/// addition with identity PBS noise resets between rounds.
///
/// Uses a reserve-tail-and-absorb schedule to reach the full factor-M
/// reduction per PBS round (M = max_degree), where plain binary folding
/// would only achieve 2^floor(log2(M)).
///
/// @param output           Destination radix ciphertext (num_blocks blocks)
/// @param input            Contiguous array of num_entries radix ciphertexts
/// (modified in place)
/// @param num_entries      Number of one-hot entries to reduce
/// @param num_blocks       Number of radix blocks per entry
/// @param identity_lut     Identity LUT used to reset noise after each round
template <typename Torus>
__host__ void host_binary_tree_fold_sum(
    CudaStreams streams, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI *input, uint32_t num_entries, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, void *const *bsks,
    Torus *const *ksks, int_radix_lut<Torus> *identity_lut) {

  auto stream = streams.stream(0);
  auto gpu_index = streams.gpu_index(0);

  if (num_entries == 0) {
    set_zero_radix_ciphertext_slice_async<Torus>(stream, gpu_index, output, 0,
                                                 num_blocks);
    return;
  }

  cuda_set_device(gpu_index);

  auto lwe_size = input->lwe_dimension + 1;
  size_t entry_size_sz =
      safe_mul(static_cast<size_t>(num_blocks), static_cast<size_t>(lwe_size));
  // entry_size feeds the signed-int element count of getNumBlocksAndThreads
  // (via total_elements), so it must fit in int.
  bool entry_size_fits = entry_size_sz <= std::numeric_limits<int>::max();
  PANIC_IF_FALSE(entry_size_fits,
                 "Cuda error (binary_tree_fold_sum): entry size exceeds "
                 "uint32_t range");
  uint32_t entry_size = static_cast<uint32_t>(entry_size_sz);
  auto *data = static_cast<Torus *>(input->ptr);

  uint32_t max_noise =
      (message_modulus * carry_modulus - 1) / (message_modulus - 1);
  uint32_t fold_levels = log2_int(max_noise);
  uint32_t extra = max_noise - (1u << fold_levels);

  // Adds count entries starting at right_entry_start onto entries starting at
  // 0.
  auto fold = [&](uint32_t count, uint32_t right_entry_start) {
    size_t total_elements_sz =
        safe_mul(static_cast<size_t>(count), static_cast<size_t>(entry_size));
    size_t right_offset_sz = safe_mul(static_cast<size_t>(right_entry_start),
                                      static_cast<size_t>(entry_size));
    // total_elements is the signed-int count for getNumBlocksAndThreads (must
    // fit in int); right_offset only indexes uint32_t kernel addressing.
    bool total_elements_fits =
        total_elements_sz <= std::numeric_limits<int>::max();
    bool right_offset_fits =
        right_offset_sz <= std::numeric_limits<uint32_t>::max();
    PANIC_IF_FALSE(total_elements_fits,
                   "Cuda error (binary_tree_fold_sum): fold element count "
                   "exceeds int range");
    PANIC_IF_FALSE(right_offset_fits,
                   "Cuda error (binary_tree_fold_sum): fold right offset "
                   "exceeds uint32_t range");
    uint32_t total_elements = static_cast<uint32_t>(total_elements_sz);
    uint32_t right_offset = static_cast<uint32_t>(right_offset_sz);

    int num_cuda_blocks = 0, num_threads = 0;
    getNumBlocksAndThreads(total_elements, 512, num_cuda_blocks, num_threads);

    device_binary_tree_fold<Torus><<<num_cuda_blocks, num_threads, 0, stream>>>(
        data, right_offset, total_elements);
    check_cuda_error(cudaGetLastError());
  };

  // Adds the right entry's per-block degree and noise onto the left entry and
  // validates the resulting noise, mirroring the device-side fold.
  auto update_metadata = [&](uint32_t left_entry, uint32_t right_entry) {
    for (uint32_t b = 0; b < num_blocks; b++) {
      uint32_t left_block = left_entry * num_blocks + b;
      uint32_t right_block = right_entry * num_blocks + b;
      input->degrees[left_block] += input->degrees[right_block];
      input->noise_levels[left_block] += input->noise_levels[right_block];
      CHECK_NOISE_LEVEL(input->noise_levels[left_block], message_modulus,
                        carry_modulus);
    }
  };

  uint32_t remaining = num_entries;

  while (remaining > 1) {
    uint32_t group_size = remaining / max_noise;
    uint32_t reserved_tail = group_size * extra;
    uint32_t front = remaining - reserved_tail;

    uint32_t survivors = front;
    for (uint32_t level = 0; level < fold_levels && survivors > 1; level++) {
      uint32_t half = survivors / 2;
      // Ceil semantics: the last entry of an odd front is left untouched at
      // lower noise, which is strictly within budget.
      uint32_t right_start = survivors - half;
      for (uint32_t p = 0; p < half; p++)
        update_metadata(p, right_start + p);
      fold(half, right_start);
      survivors = right_start;
    }

    // Fold each tail group onto the first group_size survivors.
    // The guard skips the no-tail and power-of-two cases.
    if (group_size > 0) {
      for (uint32_t k = 0; k < extra; k++) {
        uint32_t tail_start = front + k * group_size;
        for (uint32_t p = 0; p < group_size; p++)
          update_metadata(p, tail_start + p);
        fold(group_size, tail_start);
      }
    }

    remaining = survivors;

    if (remaining > 1) {
      uint32_t total_surviving_blocks = remaining * num_blocks;
      CudaRadixCiphertextFFI survivors_slice;
      as_radix_ciphertext_slice<Torus>(&survivors_slice, input, 0,
                                       total_surviving_blocks);

      integer_radix_apply_univariate_lookup_table<Torus>(
          streams, &survivors_slice, &survivors_slice, bsks, ksks, identity_lut,
          total_surviving_blocks);
    }
  }

  CudaRadixCiphertextFFI final_slice;
  as_radix_ciphertext_slice<Torus>(&final_slice, input, 0, num_blocks);
  integer_radix_apply_univariate_lookup_table<Torus>(
      streams, output, &final_slice, bsks, ksks, identity_lut, num_blocks);
}

/// @brief Reduces num_entries one-hot radix ciphertexts into a single sum.
///
/// @param output           Destination radix ciphertext
/// @param input            Contiguous array of num_entries radix ciphertexts
/// @param num_entries      Number of one-hot entries to reduce
/// @param num_blocks       Number of radix blocks per entry
/// @param identity_lut     Identity LUT for noise resets
template <typename Torus>
__host__ void host_binary_tree_fold_sum_dispatch(
    CudaStreams streams, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI *input, uint32_t num_entries, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, void *const *bsks,
    Torus *const *ksks, int_radix_lut<Torus> *identity_lut) {
  host_binary_tree_fold_sum<Torus>(streams, output, input, num_entries,
                                   num_blocks, message_modulus, carry_modulus,
                                   bsks, ksks, identity_lut);
}

#endif // TFHE_RS_INTERNAL_INTEGER_CUH
