#ifndef CUDA_INTEGER_MULT_CUH
#define CUDA_INTEGER_MULT_CUH

#ifdef __CDT_PARSER__
#undef __CUDA_RUNTIME_H__
#include <cuda_runtime.h>
#endif

#include "crypto/keyswitch.cuh"
#include "device.h"
#include "helper_multi_gpu.h"
#include "integer/cmux.cuh"
#include "integer/integer.cuh"
#include "integer/integer_utilities.h"
#include "integer/mul_add_fixed_point.h"
#include "integer/multiplication.h"
#include "utils/helper.cuh"
#include <fstream>
#include <sstream>
#include <string>
#include <vector>

template <typename Torus, class params>
__global__ void
all_shifted_lhs_rhs(Torus const *radix_lwe_left, Torus *lsb_ciphertext,
                    Torus *msb_ciphertext, Torus const *radix_lwe_right,
                    Torus *lsb_rhs, Torus *msb_rhs, int num_blocks) {

  size_t block_id = blockIdx.x;
  double D = sqrt((2 * num_blocks + 1) * (2 * num_blocks + 1) - 8 * block_id);
  size_t radix_id = int((2 * num_blocks + 1 - D) / 2.);
  size_t local_block_id =
      block_id - (2 * num_blocks - radix_id + 1) / 2. * radix_id;
  bool process_msb = (local_block_id < (num_blocks - radix_id - 1));
  auto cur_lsb_block = &lsb_ciphertext[block_id * (params::degree + 1)];
  auto cur_msb_block =
      (process_msb)
          ? &msb_ciphertext[(block_id - radix_id) * (params::degree + 1)]
          : nullptr;

  auto cur_lsb_rhs_block = &lsb_rhs[block_id * (params::degree + 1)];
  auto cur_msb_rhs_block =
      (process_msb) ? &msb_rhs[(block_id - radix_id) * (params::degree + 1)]
                    : nullptr;

  auto cur_ct_right = &radix_lwe_right[radix_id * (params::degree + 1)];
  auto cur_src = &radix_lwe_left[local_block_id * (params::degree + 1)];

  size_t tid = threadIdx.x;

  for (int i = 0; i < params::opt; i++) {
    Torus value = cur_src[tid];
    if (process_msb) {
      cur_lsb_block[tid] = cur_msb_block[tid] = value;
      cur_lsb_rhs_block[tid] = cur_msb_rhs_block[tid] = cur_ct_right[tid];
    } else {
      cur_lsb_block[tid] = value;
      cur_lsb_rhs_block[tid] = cur_ct_right[tid];
    }
    tid += params::degree / params::opt;
  }
  if (threadIdx.x == 0) {
    Torus value = cur_src[params::degree];
    if (process_msb) {
      cur_lsb_block[params::degree] = cur_msb_block[params::degree] = value;
      cur_lsb_rhs_block[params::degree] = cur_msb_rhs_block[params::degree] =
          cur_ct_right[params::degree];
    } else {
      cur_lsb_block[params::degree] = value;
      cur_lsb_rhs_block[params::degree] = cur_ct_right[params::degree];
    }
  }
}

static __global__ void radix_vec_to_columns(uint32_t *const *const columns,
                                            uint32_t *const columns_counter,
                                            const uint64_t *const degrees,
                                            const uint32_t num_radix_blocks,
                                            const uint32_t num_radix_in_vec) {

  const uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
  if (idx < num_radix_blocks) {
    size_t cnt = 0;
    for (int i = 0; i < num_radix_in_vec; i++) {
      size_t ct_id = i * num_radix_blocks + idx;
      if (degrees[ct_id] != 0) {
        columns[idx][cnt] = ct_id;
        ++cnt;
      }
    }
    columns_counter[idx] = cnt;
  }
}

// Runs in a single CUDA block: all message PBS indexes must be assigned
// (through the shared counter) before the carry ones. Each thread handles the
// columns threadIdx.x, threadIdx.x + blockDim.x, ... so that more than 1024
// columns are supported.
template <typename Torus>
static __global__ void prepare_new_columns_and_pbs_indexes(
    uint32_t *const *const new_columns, uint32_t *const new_columns_counter,
    Torus *const pbs_indexes_in, Torus *const pbs_indexes_out,
    Torus *const lut_indexes, const uint32_t *const *const columns,
    const uint32_t *const columns_counter, const uint32_t chunk_size,
    const uint32_t num_radix_blocks) {
  __shared__ uint32_t counter;

  if (threadIdx.x == 0) {
    counter = 0;
  }
  __syncthreads();

  for (uint32_t base_id = threadIdx.x; base_id < num_radix_blocks;
       base_id += blockDim.x) {
    const uint32_t column_len = columns_counter[base_id];
    uint32_t ct_count = 0;
    for (uint32_t i = 0; i + chunk_size <= column_len; i += chunk_size) {
      // those indexes are for message ciphertexts
      // for message ciphertexts in and out index should be same
      const uint32_t in_index = columns[base_id][i];
      new_columns[base_id][ct_count] = in_index;
      const uint32_t pbs_index = atomicAdd(&counter, 1);
      pbs_indexes_in[pbs_index] = in_index;
      pbs_indexes_out[pbs_index] = in_index;
      lut_indexes[pbs_index] = 0;
      ++ct_count;
    }
  }
  __syncthreads();

  for (uint32_t base_id = threadIdx.x; base_id < num_radix_blocks;
       base_id += blockDim.x) {
    const uint32_t column_len = columns_counter[base_id];
    // number of message ciphertexts written to this column above
    uint32_t ct_count = column_len / chunk_size;
    if (base_id > 0) {
      const uint32_t prev_base_id = base_id - 1;
      const uint32_t prev_column_len = columns_counter[prev_base_id];

      for (uint32_t i = 0; i + chunk_size <= prev_column_len; i += chunk_size) {
        // those indexes are for carry ciphertexts
        // for carry ciphertexts input is same as for message
        // output will be placed to next block in the column
        const uint32_t in_index = columns[prev_base_id][i];
        const uint32_t out_index = columns[prev_base_id][i + 1];
        new_columns[base_id][ct_count] = out_index;
        const uint32_t pbs_index = atomicAdd(&counter, 1);
        pbs_indexes_in[pbs_index] = in_index;
        pbs_indexes_out[pbs_index] = out_index;
        lut_indexes[pbs_index] = 1;
        ++ct_count;
      }
    }

    const uint32_t start_index = column_len - column_len % chunk_size;
    for (uint32_t i = start_index; i < column_len; ++i) {
      new_columns[base_id][ct_count] = columns[base_id][i];
      ++ct_count;
    }

    new_columns_counter[base_id] = ct_count;
  }
}

template <typename Torus>
static __global__ void prepare_final_pbs_indexes(
    Torus *const pbs_indexes_in, Torus *const pbs_indexes_out,
    Torus *const lut_indexes, const uint32_t num_radix_blocks) {
  const uint32_t idx = blockIdx.x * blockDim.x + threadIdx.x;
  if (idx < 2 * num_radix_blocks) {
    pbs_indexes_in[idx] = idx % num_radix_blocks;
    pbs_indexes_out[idx] = idx + idx / num_radix_blocks;
    lut_indexes[idx] = idx / num_radix_blocks;
  }
}

/// @brief Sums, for each column, every full chunk of blocks into the first
/// block of the chunk.
/// @param input_blocks Blocks summed in place.
/// @param columns Block indexes of each column.
/// @param columns_counter Number of blocks in each column.
/// @param chunk_size Number of blocks per chunk.
/// @param block_size Torus elements per LWE block.
template <typename Torus>
static __global__ void calculate_chunks(Torus *const input_blocks,
                                        const uint32_t *const *const columns,
                                        const uint32_t *const columns_counter,
                                        const uint32_t chunk_size,
                                        const uint32_t block_size) {

  const uint32_t part_size = blockDim.x;
  const uint32_t base_id = blockIdx.x;
  const uint32_t part_id = blockIdx.y;
  const uint32_t coef_id = part_id * part_size + threadIdx.x;

  if (coef_id >= block_size)
    return;

  const uint32_t column_len = columns_counter[base_id];

  if (column_len >= chunk_size) {
    const uint32_t num_chunks = column_len / chunk_size;
    Torus result = 0;

    for (uint32_t chunk_id = 0; chunk_id < num_chunks; ++chunk_id) {
      const uint32_t first_ct_id = columns[base_id][chunk_id * chunk_size];
      result = input_blocks[first_ct_id * block_size + coef_id];

      for (uint32_t ct_id = 1; ct_id < chunk_size; ++ct_id) {
        const uint32_t cur_ct_id =
            columns[base_id][chunk_id * chunk_size + ct_id];
        result += input_blocks[cur_ct_id * block_size + coef_id];
      }

      input_blocks[first_ct_id * block_size + coef_id] = result;
    }
  }
}

/// @brief Sums all the blocks of each column into the matching block of
/// out_radix. Empty columns give zero.
/// @param out_radix Destination blocks, one per column.
/// @param input_blocks Source blocks.
/// @param columns Block indexes of each column.
/// @param columns_counter Number of blocks in each column.
/// @param chunk_size Unused.
/// @param block_size Torus elements per LWE block.
template <typename Torus>
static __global__ void calculate_final_chunk_into_radix(
    Torus *const out_radix, const Torus *const input_blocks,
    const uint32_t *const *const columns, const uint32_t *const columns_counter,
    const uint32_t chunk_size, const uint32_t block_size) {

  const uint32_t part_size = blockDim.x;
  const uint32_t base_id = blockIdx.x;
  const uint32_t part_id = blockIdx.y;
  const uint32_t coef_id = part_id * part_size + threadIdx.x;

  if (coef_id >= block_size)
    return;

  const uint32_t column_len = columns_counter[base_id];

  Torus result = 0;
  if (column_len) {
    const uint32_t first_ct_id = columns[base_id][0];
    result = input_blocks[first_ct_id * block_size + coef_id];

    for (uint32_t i = 1; i < column_len; ++i) {
      const uint32_t cur_ct_it = columns[base_id][i];
      result += input_blocks[cur_ct_it * block_size + coef_id];
    }
  }
  out_radix[base_id * block_size + coef_id] = result;
}

template <typename Torus, class params>
__global__ void fill_radix_from_lsb_msb(Torus *result_blocks, Torus *lsb_blocks,
                                        Torus *msb_blocks,
                                        uint32_t big_lwe_size,
                                        uint32_t num_blocks) {
  size_t big_lwe_id = blockIdx.x;
  size_t radix_id = big_lwe_id / num_blocks;
  size_t block_id = big_lwe_id % num_blocks;
  size_t lsb_block_id = block_id - radix_id;
  size_t msb_block_id = block_id - radix_id - 1;

  bool process_lsb = (radix_id <= block_id);
  bool process_msb = (radix_id + 1 <= block_id);

  auto cur_res_lsb_ct = &result_blocks[big_lwe_id * big_lwe_size];
  auto cur_res_msb_ct = &result_blocks[num_blocks * num_blocks * big_lwe_size +
                                       big_lwe_id * big_lwe_size];
  Torus *cur_lsb_radix = &lsb_blocks[(2 * num_blocks - radix_id + 1) *
                                     radix_id / 2 * (params::degree + 1)];
  Torus *cur_msb_radix = (process_msb)
                             ? &msb_blocks[(2 * num_blocks - radix_id - 1) *
                                           radix_id / 2 * (params::degree + 1)]
                             : nullptr;
  Torus *cur_lsb_ct = (process_lsb)
                          ? &cur_lsb_radix[lsb_block_id * (params::degree + 1)]
                          : nullptr;
  Torus *cur_msb_ct = (process_msb)
                          ? &cur_msb_radix[msb_block_id * (params::degree + 1)]
                          : nullptr;
  size_t tid = threadIdx.x;

  for (int i = 0; i < params::opt; i++) {
    cur_res_lsb_ct[tid] = (process_lsb) ? cur_lsb_ct[tid] : 0;
    cur_res_msb_ct[tid] = (process_msb) ? cur_msb_ct[tid] : 0;
    tid += params::degree / params::opt;
  }

  if (threadIdx.x == 0) {
    cur_res_lsb_ct[params::degree] =
        (process_lsb) ? cur_lsb_ct[params::degree] : 0;
    cur_res_msb_ct[params::degree] =
        (process_msb) ? cur_msb_ct[params::degree] : 0;
  }
}

template <typename Torus>
__host__ uint64_t scratch_cuda_integer_partial_sum_ciphertexts_vec(
    CudaStreams streams, int_sum_ciphertexts_vec_memory<Torus> **mem_ptr,
    uint32_t num_blocks_in_radix, uint32_t max_num_radix_in_vec,
    bool reduce_degrees_for_single_carry_propagation, int_radix_params params,
    bool allocate_gpu_memory) {

  uint64_t size_tracker = 0;
  *mem_ptr = new int_sum_ciphertexts_vec_memory<Torus>(
      streams, params, num_blocks_in_radix, max_num_radix_in_vec,
      reduce_degrees_for_single_carry_propagation, allocate_gpu_memory,
      size_tracker);
  return size_tracker;
}

template <typename Torus>
__host__ void host_integer_partial_sum_ciphertexts_vec(
    CudaStreams streams, CudaRadixCiphertextFFI *radix_lwe_out,
    CudaRadixCiphertextFFI *terms, void *const *bsks, uint64_t *const *ksks,
    int_sum_ciphertexts_vec_memory<uint64_t> *mem_ptr,
    uint32_t num_radix_blocks, uint32_t num_radix_in_vec) {
  constexpr uint32_t MAX_THREADS_PER_BLOCK = 1024;
  constexpr uint32_t THREADS_PER_WARP = 32;
  auto big_lwe_dimension = mem_ptr->params.big_lwe_dimension;
  auto big_lwe_size = big_lwe_dimension + 1;

  if (terms->lwe_dimension != radix_lwe_out->lwe_dimension)
    PANIC("Cuda error: output and input radix ciphertexts should have the same "
          "lwe dimension")
  if (num_radix_in_vec >
      terms->num_radix_blocks / radix_lwe_out->num_radix_blocks)
    PANIC("Cuda error: input vector does not have enough blocks")
  if (num_radix_blocks > radix_lwe_out->num_radix_blocks)
    PANIC("Cuda error: output does not have enough blocks")
  if (num_radix_in_vec == 0)
    return;

  auto current_blocks = mem_ptr->current_blocks;
  auto small_lwe_vector = mem_ptr->small_lwe_vector;
  auto d_degrees = mem_ptr->d_degrees;
  auto d_columns = mem_ptr->d_columns;
  auto d_columns_counter = mem_ptr->d_columns_counter;
  auto d_new_columns = mem_ptr->d_new_columns;
  auto d_new_columns_counter = mem_ptr->d_new_columns_counter;

  auto small_lwe_dimension = mem_ptr->params.small_lwe_dimension;
  auto chunk_size = mem_ptr->params.max_degree();

  size_t total_blocks_in_vec = num_radix_blocks * num_radix_in_vec;

  // In the case of extracting a single LWE this parameters are dummy
  uint32_t num_many_lut = 1;
  uint32_t lut_stride = 0;

  if (terms->num_radix_blocks == 0) {
    return;
  }
  if (num_radix_in_vec == 1) {
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), radix_lwe_out, 0,
        num_radix_blocks, terms, 0, num_radix_blocks);
    return;
  }

  if (num_radix_in_vec == 2) {
    CudaRadixCiphertextFFI terms_slice;
    as_radix_ciphertext_slice<Torus>(&terms_slice, terms, num_radix_blocks,
                                     2 * num_radix_blocks);
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0), radix_lwe_out,
                         terms, &terms_slice, num_radix_blocks,
                         mem_ptr->params.message_modulus,
                         mem_ptr->params.carry_modulus);
    return;
  }

  // Without the final reduction, the output metadata is computed from the
  // terms one, before the accumulation below overwrites it
  std::vector<uint64_t> out_degrees, out_noise_levels;
  if (!mem_ptr->reduce_degrees_for_single_carry_propagation) {
    out_degrees.resize(num_radix_blocks);
    out_noise_levels.resize(num_radix_blocks);
    calculate_final_metadata_without_reduction(
        out_degrees.data(), out_noise_levels.data(), terms->degrees,
        terms->noise_levels, num_radix_blocks, num_radix_in_vec, chunk_size,
        mem_ptr->params.message_modulus, mem_ptr->params.carry_modulus);
  }

  if (current_blocks != terms) {
    copy_radix_ciphertext_async<Torus>(streams.stream(0), streams.gpu_index(0),
                                       current_blocks, terms);
  }

  cuda_memcpy_async_to_gpu(d_degrees, current_blocks->degrees,
                           safe_mul_sizeof<uint64_t>(total_blocks_in_vec),
                           streams.stream(0), streams.gpu_index(0));

  cuda_set_device(streams.gpu_index(0));
  int num_blocks_columns = 0, num_threads_columns = 0;
  getNumBlocksAndThreads(static_cast<int>(num_radix_blocks),
                         static_cast<int>(MAX_THREADS_PER_BLOCK),
                         num_blocks_columns, num_threads_columns);
  radix_vec_to_columns<<<num_blocks_columns, num_threads_columns, 0,
                         streams.stream(0)>>>(d_columns, d_columns_counter,
                                              d_degrees, num_radix_blocks,
                                              num_radix_in_vec);
  check_cuda_error(cudaGetLastError());

  bool needs_processing = false;
  radix_columns current_columns(current_blocks->degrees, num_radix_blocks,
                                num_radix_in_vec, chunk_size, needs_processing);
  int number_of_threads = std::min(256, (int)mem_ptr->params.polynomial_size);
  int part_count = CEIL_DIV(big_lwe_size, number_of_threads);
  const dim3 number_of_blocks_2d(num_radix_blocks, part_count, 1);
  // Round up to a full warp: the kernel's loop bounds guard the extra threads
  const uint32_t num_threads_new_columns =
      std::min(CEIL_DIV(num_radix_blocks, THREADS_PER_WARP) * THREADS_PER_WARP,
               MAX_THREADS_PER_BLOCK);

  mem_ptr->setup_lookup_tables(streams, num_radix_in_vec,
                               current_blocks->degrees);

  while (needs_processing) {
    auto luts_message_carry = mem_ptr->luts_message_carry;
    auto d_pbs_indexes_in = mem_ptr->luts_message_carry->lwe_indexes_in;
    auto d_pbs_indexes_out = mem_ptr->luts_message_carry->lwe_indexes_out;
    calculate_chunks<Torus>
        <<<number_of_blocks_2d, number_of_threads, 0, streams.stream(0)>>>(
            (Torus *)(current_blocks->ptr), d_columns, d_columns_counter,
            chunk_size, big_lwe_size);
    check_cuda_error(cudaGetLastError());

    prepare_new_columns_and_pbs_indexes<<<1, num_threads_new_columns, 0,
                                          streams.stream(0)>>>(
        d_new_columns, d_new_columns_counter, d_pbs_indexes_in,
        d_pbs_indexes_out, luts_message_carry->get_lut_indexes(0, 0), d_columns,
        d_columns_counter, chunk_size, num_radix_blocks);
    check_cuda_error(cudaGetLastError());

    uint32_t total_ciphertexts;
    uint32_t total_messages;
    current_columns.next_accumulation(total_ciphertexts, total_messages,
                                      needs_processing);

    auto active_streams = streams.active_gpu_subset(total_ciphertexts,
                                                    mem_ptr->params.pbs_type());
    GPU_ASSERT(total_ciphertexts <= mem_ptr->luts_message_carry->num_blocks,
               "SUM CT");

    if (active_streams.count() == 1) {
      execute_keyswitch_async<Torus>(
          streams.get_ith(0), (Torus *)small_lwe_vector->ptr, d_pbs_indexes_in,
          (Torus *)current_blocks->ptr, d_pbs_indexes_in, ksks,
          big_lwe_dimension, small_lwe_dimension, mem_ptr->params.ks_base_log,
          mem_ptr->params.ks_level, total_messages, false);

      execute_pbs_async<Torus, Torus>(
          streams.get_ith(0), (Torus *)current_blocks->ptr, d_pbs_indexes_out,
          luts_message_carry->lut_vec, luts_message_carry->lut_indexes_vec,
          (Torus *)small_lwe_vector->ptr, d_pbs_indexes_in, bsks,
          luts_message_carry->buffer, mem_ptr->params.bsk_params(),
          total_ciphertexts, num_many_lut, lut_stride);
    } else {

      // we just need to broadcast the indexes
      luts_message_carry->broadcast_lut(active_streams, false);
      luts_message_carry->using_trivial_lwe_indexes = false;

      integer_radix_apply_univariate_lookup_table<Torus>(
          streams, current_blocks, current_blocks, bsks, ksks,
          luts_message_carry, total_ciphertexts, true);
    }
    cuda_set_device(streams.gpu_index(0));
    std::swap(d_columns, d_new_columns);
    std::swap(d_columns_counter, d_new_columns_counter);
  }

  calculate_final_chunk_into_radix<Torus>
      <<<number_of_blocks_2d, number_of_threads, 0, streams.stream(0)>>>(
          (Torus *)(radix_lwe_out->ptr), (Torus *)(current_blocks->ptr),
          d_columns, d_columns_counter, chunk_size, big_lwe_size);
  check_cuda_error(cudaGetLastError());

  if (mem_ptr->reduce_degrees_for_single_carry_propagation) {
    auto luts_message_carry = mem_ptr->luts_message_carry;
    auto d_pbs_indexes_in = mem_ptr->luts_message_carry->lwe_indexes_in;
    auto d_pbs_indexes_out = mem_ptr->luts_message_carry->lwe_indexes_out;
    int num_blocks_final = 0, num_threads_final = 0;
    getNumBlocksAndThreads(static_cast<int>(2 * num_radix_blocks),
                           static_cast<int>(MAX_THREADS_PER_BLOCK),
                           num_blocks_final, num_threads_final);
    prepare_final_pbs_indexes<Torus>
        <<<num_blocks_final, num_threads_final, 0, streams.stream(0)>>>(
            d_pbs_indexes_in, d_pbs_indexes_out,
            luts_message_carry->get_lut_indexes(0, 0), num_radix_blocks);
    check_cuda_error(cudaGetLastError());

    set_zero_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), current_blocks,
        num_radix_blocks, num_radix_blocks + 1);

    auto active_streams = streams.active_gpu_subset(2 * num_radix_blocks,
                                                    mem_ptr->params.pbs_type());

    if (active_streams.count() == 1) {
      execute_keyswitch_async<Torus>(
          streams.get_ith(0), (Torus *)small_lwe_vector->ptr, d_pbs_indexes_in,
          (Torus *)radix_lwe_out->ptr, d_pbs_indexes_in, ksks,
          big_lwe_dimension, small_lwe_dimension, mem_ptr->params.ks_base_log,
          mem_ptr->params.ks_level, num_radix_blocks, false);

      execute_pbs_async<Torus, Torus>(
          streams.get_ith(0), (Torus *)current_blocks->ptr, d_pbs_indexes_out,
          luts_message_carry->lut_vec, luts_message_carry->lut_indexes_vec,
          (Torus *)small_lwe_vector->ptr, d_pbs_indexes_in, bsks,
          luts_message_carry->buffer, mem_ptr->params.bsk_params(),
          2 * num_radix_blocks, num_many_lut, lut_stride);
    } else {
      uint32_t num_blocks_in_apply_lut = 2 * num_radix_blocks;
      // we just need to broadcast the indexes
      luts_message_carry->broadcast_lut(active_streams, false);
      luts_message_carry->using_trivial_lwe_indexes = false;

      integer_radix_apply_univariate_lookup_table<Torus>(
          active_streams, current_blocks, radix_lwe_out, bsks, ksks,
          luts_message_carry, num_blocks_in_apply_lut, true);
    }
    // The PBS above wrote the messages to [0, n) and the carries to
    // [n + 1, 2n], block n stays zero: set the CPU metadata to match, as the
    // addition below computes the output degrees and noise levels from it
    for (uint32_t i = 0; i < num_radix_blocks; i++) {
      current_blocks->degrees[i] = luts_message_carry->degrees[0];
      current_blocks->noise_levels[i] = NoiseLevel::NOMINAL;
      current_blocks->degrees[num_radix_blocks + i] =
          (i == 0) ? 0 : luts_message_carry->degrees[1];
      current_blocks->noise_levels[num_radix_blocks + i] =
          (i == 0) ? NoiseLevel::ZERO : NoiseLevel::NOMINAL;
    }
    cuda_set_device(streams.gpu_index(0));
    CudaRadixCiphertextFFI current_blocks_slice;
    as_radix_ciphertext_slice<Torus>(&current_blocks_slice, current_blocks,
                                     num_radix_blocks, 2 * num_radix_blocks);

    host_addition<Torus>(streams.stream(0), streams.gpu_index(0), radix_lwe_out,
                         current_blocks, &current_blocks_slice,
                         num_radix_blocks, mem_ptr->params.message_modulus,
                         mem_ptr->params.carry_modulus);
  } else {
    std::copy(out_degrees.begin(), out_degrees.end(), radix_lwe_out->degrees);
    std::copy(out_noise_levels.begin(), out_noise_levels.end(),
              radix_lwe_out->noise_levels);
  }
}

template <typename Torus, class params>
__host__ void host_integer_mult_radix(
    CudaStreams streams, CudaRadixCiphertextFFI *radix_lwe_out,
    CudaRadixCiphertextFFI const *radix_lwe_left, bool const is_bool_left,
    CudaRadixCiphertextFFI const *radix_lwe_right, bool const is_bool_right,
    void *const *bsks, uint64_t *const *ksks, int_mul_memory<Torus> *mem_ptr,
    uint32_t num_blocks) {

  if (radix_lwe_out->lwe_dimension != radix_lwe_left->lwe_dimension ||
      radix_lwe_right->lwe_dimension != radix_lwe_left->lwe_dimension)
    PANIC("Cuda error: input and output lwe dimensions should be the same")
  if (radix_lwe_out->num_radix_blocks < num_blocks && !is_bool_left &&
          !is_bool_right ||
      radix_lwe_left->num_radix_blocks < num_blocks && !is_bool_left ||
      radix_lwe_right->num_radix_blocks < num_blocks && !is_bool_right)
    PANIC("Cuda error: input or output does not have enough radix blocks")
  auto message_modulus = mem_ptr->params.message_modulus;

  int big_lwe_dimension = radix_lwe_left->lwe_dimension;
  int big_lwe_size = big_lwe_dimension + 1;

  if (is_bool_right) {
    zero_out_if<Torus>(streams, radix_lwe_out, radix_lwe_left, radix_lwe_right,
                       mem_ptr->zero_out_mem, mem_ptr->zero_out_predicate_lut,
                       bsks, ksks, num_blocks);
    return;
  }

  if (is_bool_left) {
    zero_out_if<Torus>(streams, radix_lwe_out, radix_lwe_right, radix_lwe_left,
                       mem_ptr->zero_out_mem, mem_ptr->zero_out_predicate_lut,
                       bsks, ksks, num_blocks);
    return;
  }

  // 'vector_result_lsb' contains blocks from all possible right shifts of
  // radix_lwe_left, only nonzero blocks are kept
  int lsb_vector_block_count = num_blocks * (num_blocks + 1) / 2;

  // 'vector_result_msb' contains blocks from all possible shifts of
  // radix_lwe_left except the last blocks of each shift. Only nonzero blocks
  // are kept
  int msb_vector_block_count = num_blocks * (num_blocks - 1) / 2;

  // total number of blocks msb and lsb
  int total_block_count = lsb_vector_block_count + msb_vector_block_count;

  // buffer to keep all lsb and msb shifts
  // for lsb all nonzero blocks of each right shifts are kept
  // for 0 shift num_blocks blocks
  // for 1 shift num_blocks - 1 blocks
  // for num_blocks - 1 shift 1 block
  // (num_blocks + 1) * num_blocks / 2 blocks
  // for msb we don't keep track for last blocks so
  // for 0 shift num_blocks - 1 blocks
  // for 1 shift num_blocks - 2 blocks
  // for num_blocks - 1 shift  0 blocks
  // (num_blocks - 1) * num_blocks / 2 blocks
  // in total num_blocks^2 blocks
  // in each block three is big polynomial with
  // glwe_dimension * polynomial_size + 1 coefficients
  auto vector_result_sb = mem_ptr->vector_result_sb;

  // buffer to keep lsb_vector + msb_vector
  // addition will happen in full terms so there will be
  // num_blocks terms and each term will have num_blocks block
  // num_blocks^2 blocks in total
  // and each blocks has big lwe ciphertext with
  // glwe_dimension * polynomial_size + 1 coefficients
  auto block_mul_res = mem_ptr->block_mul_res;

  // it contains two lut, first for lsb extraction,
  // second for msb extraction, with total length =
  // 2 * (glwe_dimension + 1) * polynomial_size
  auto luts_array = mem_ptr->luts_array;

  auto vector_result_lsb = vector_result_sb;
  CudaRadixCiphertextFFI vector_result_msb;
  as_radix_ciphertext_slice<Torus>(&vector_result_msb, vector_result_lsb,
                                   lsb_vector_block_count,
                                   vector_result_lsb->num_radix_blocks);

  auto vector_lsb_rhs = block_mul_res;
  CudaRadixCiphertextFFI vector_msb_rhs;
  as_radix_ciphertext_slice<Torus>(&vector_msb_rhs, block_mul_res,
                                   lsb_vector_block_count,
                                   block_mul_res->num_radix_blocks);

  dim3 grid(lsb_vector_block_count, 1, 1);
  dim3 thds(params::degree / params::opt, 1, 1);

  cuda_set_device(streams.gpu_index(0));
  all_shifted_lhs_rhs<Torus, params><<<grid, thds, 0, streams.stream(0)>>>(
      (Torus *)radix_lwe_left->ptr, (Torus *)vector_result_lsb->ptr,
      (Torus *)vector_result_msb.ptr, (Torus *)radix_lwe_right->ptr,
      (Torus *)vector_lsb_rhs->ptr, (Torus *)vector_msb_rhs.ptr, num_blocks);
  check_cuda_error(cudaGetLastError());

  integer_radix_apply_bivariate_lookup_table<Torus>(
      streams, block_mul_res, block_mul_res, vector_result_sb, bsks, ksks,
      luts_array, total_block_count, luts_array->params.message_modulus);

  vector_result_lsb = block_mul_res;
  as_radix_ciphertext_slice<Torus>(&vector_result_msb, block_mul_res,
                                   lsb_vector_block_count,
                                   block_mul_res->num_radix_blocks);

  cuda_set_device(streams.gpu_index(0));
  fill_radix_from_lsb_msb<Torus, params>
      <<<num_blocks * num_blocks, params::degree / params::opt, 0,
         streams.stream(0)>>>(
          (Torus *)vector_result_sb->ptr, (Torus *)vector_result_lsb->ptr,
          (Torus *)vector_result_msb.ptr, big_lwe_size, num_blocks);
  check_cuda_error(cudaGetLastError());

  for (int i = 0; i < num_blocks * num_blocks; i++) {
    size_t r_id = i / num_blocks;
    size_t b_id = i % num_blocks;
    vector_result_sb->degrees[i] = (b_id >= r_id) ? message_modulus - 1 : 0;
  }
  auto terms_degree_msb = &vector_result_sb->degrees[num_blocks * num_blocks];
  for (int i = 0; i < num_blocks * num_blocks; i++) {
    size_t r_id = i / num_blocks;
    size_t b_id = i % num_blocks;
    terms_degree_msb[i] = (b_id > r_id) ? message_modulus - 2 : 0;
  }
  host_integer_partial_sum_ciphertexts_vec<Torus>(
      streams, radix_lwe_out, vector_result_sb, bsks, ksks,
      mem_ptr->sum_ciphertexts_mem, num_blocks, 2 * num_blocks);

  auto scp_mem_ptr = mem_ptr->sc_prop_mem;
  uint32_t requested_flag = outputFlag::FLAG_NONE;
  uint32_t uses_carry = 0;
  host_propagate_single_carry<Torus>(streams, radix_lwe_out, nullptr, nullptr,
                                     scp_mem_ptr, bsks, ksks, requested_flag,
                                     uses_carry);
}

template <typename Torus>
__host__ uint64_t scratch_cuda_integer_mult_radix_ciphertext(
    CudaStreams streams, int_mul_memory<Torus> **mem_ptr,
    bool const is_boolean_left, bool const is_boolean_right,
    uint32_t num_radix_blocks, int_radix_params params,
    bool allocate_gpu_memory) {
  PUSH_RANGE("scratch mul")
  uint64_t size_tracker = 0;
  *mem_ptr = new int_mul_memory<Torus>(streams, params, is_boolean_left,
                                       is_boolean_right, num_radix_blocks,
                                       allocate_gpu_memory, size_tracker);
  POP_RANGE()
  return size_tracker;
}

// ---------------------------------------------------------------------------
// Fixed-point fused multiply-add with an asymmetric right operand
// ---------------------------------------------------------------------------

/// @brief Packs the surviving (lhs block, rhs block) pairs into two compact
/// arrays, so that a single bivariate bootstrap covers the whole block-product
/// matrix. The index maps come from int_mul_add_fixed_point_memory and depend
/// only on the shape, never on the data.
/// @param lhs_out Gathered left operand blocks, one per pair.
/// @param rhs_out Gathered right operand blocks, one per pair.
/// @param lhs Left operand.
/// @param rhs Right operand.
/// @param lhs_idx Left operand block index of each pair.
/// @param rhs_idx Right operand block index of each pair.
/// @param block_size Torus elements per LWE block.
template <typename Torus>
static __global__ void mul_add_gather_pairs(
    Torus *__restrict__ lhs_out, Torus *__restrict__ rhs_out,
    const Torus *__restrict__ lhs, const Torus *__restrict__ rhs,
    const uint32_t *__restrict__ lhs_idx, const uint32_t *__restrict__ rhs_idx,
    uint32_t block_size) {
  const size_t pair_id = blockIdx.x;
  const Torus *src_lhs = &lhs[(size_t)lhs_idx[pair_id] * block_size];
  const Torus *src_rhs = &rhs[(size_t)rhs_idx[pair_id] * block_size];
  Torus *dst_lhs = &lhs_out[pair_id * block_size];
  Torus *dst_rhs = &rhs_out[pair_id * block_size];

  for (uint32_t tid = threadIdx.x; tid < block_size; tid += blockDim.x) {
    dst_lhs[tid] = src_lhs[tid];
    dst_rhs[tid] = src_rhs[tid];
  }
}

/// @brief Places each bootstrapped block product at its shifted position in
/// the dense term vector the column sum consumes.
///
/// Blocks nobody writes keep whatever they held, which is safe because the sum
/// reads a block only when its degree is non-zero, and empty columns are
/// emitted as zero by calculate_final_chunk_into_radix. The degrees are reset
/// separately, by host_mul_add_scatter_products.
/// @param terms Term matrix written in place.
/// @param products Bootstrapped block products, one per pair.
/// @param dst_idx Destination slot in the term matrix for each pair.
/// @param block_size Torus elements per LWE block.
template <typename Torus>
static __global__ void mul_add_scatter_products(
    Torus *__restrict__ terms, const Torus *__restrict__ products,
    const uint32_t *__restrict__ dst_idx, uint32_t block_size) {
  const size_t pair_id = blockIdx.x;
  const Torus *src = &products[pair_id * block_size];
  Torus *dst = &terms[(size_t)dst_idx[pair_id] * block_size];

  for (uint32_t tid = threadIdx.x; tid < block_size; tid += blockDim.x)
    dst[tid] = src[tid];
}

/// @brief Gathers the two operand blocks of every surviving pair into the
/// contiguous pair buffers the bivariate LUT consumes, carrying each block's
/// degree and noise level across with it.
/// @param gpu_index GPU the gather runs on.
/// @param mem Scratch holding the index maps and the pair buffers.
/// @param lhs Left operand.
/// @param rhs Right operand.
/// @param block_size Torus elements per LWE block.
template <typename Torus>
__host__ void
host_mul_add_gather_pairs(cudaStream_t stream, uint32_t gpu_index,
                          int_mul_add_fixed_point_memory<Torus> *mem,
                          CudaRadixCiphertextFFI const *lhs,
                          CudaRadixCiphertextFFI const *rhs,
                          uint32_t block_size) {
  cuda_set_device(gpu_index);
  mul_add_gather_pairs<Torus><<<mem->num_pairs, 256, 0, stream>>>(
      (Torus *)mem->pair_lhs->ptr, (Torus *)mem->pair_products->ptr,
      (Torus const *)lhs->ptr, (Torus const *)rhs->ptr, mem->d_pair_lhs_idx,
      mem->d_pair_rhs_idx, block_size);
  check_cuda_error(cudaGetLastError());

  for (uint32_t j = 0; j < mem->num_pairs; j++) {
    mem->pair_lhs->degrees[j] = lhs->degrees[mem->h_pair_lhs_idx[j]];
    mem->pair_lhs->noise_levels[j] = lhs->noise_levels[mem->h_pair_lhs_idx[j]];
    mem->pair_products->degrees[j] = rhs->degrees[mem->h_pair_rhs_idx[j]];
    mem->pair_products->noise_levels[j] =
        rhs->noise_levels[mem->h_pair_rhs_idx[j]];
  }
}

/// @brief Scatters each bootstrapped pair product into its slot of the term
/// matrix and resets the whole term metadata: slots holding a product take the
/// degree their bootstrap guarantees, every other slot goes back to a trivial
/// zero. Resetting all of it matters because the term buffer is reused across
/// calls, and a slot that held an accumulator or an extra term last time must
/// not keep that degree when this call leaves it empty.
/// @param gpu_index GPU the scatter runs on.
/// @param mem Scratch holding the index map, the products and the term matrix.
/// @param block_size Torus elements per LWE block.
template <typename Torus>
__host__ void
host_mul_add_scatter_products(cudaStream_t stream, uint32_t gpu_index,
                              int_mul_add_fixed_point_memory<Torus> *mem,
                              uint32_t block_size) {
  cuda_set_device(gpu_index);
  mul_add_scatter_products<Torus><<<mem->num_pairs, 256, 0, stream>>>(
      (Torus *)mem->terms->ptr, (Torus const *)mem->pair_products->ptr,
      mem->d_pair_dst_idx, block_size);
  check_cuda_error(cudaGetLastError());

  size_t term_blocks = (size_t)mem->num_terms * mem->window;
  std::memcpy(mem->terms->degrees, mem->h_product_degrees,
              safe_mul_sizeof<uint64_t>(term_blocks));
  std::memcpy(mem->terms->noise_levels, mem->h_product_noise_levels,
              safe_mul_sizeof<uint64_t>(term_blocks));
}

/// @brief Computes
/// result[L] = trunc( lhs[L] * rhs[R] + added[L] * beta^s + sum(extra_terms) ).
///
/// See int_mul_add_fixed_point_memory for the two supported shapes.
/// @param result Output, L blocks.
/// @param lhs Left operand, at least L blocks.
/// @param rhs Right operand, at least R blocks.
/// @param added Accumulator addend, or null.
/// @param extra_terms Radix list of num_extra_terms * L blocks, or null.
/// @param num_extra_terms Number of addends in extra_terms.
/// @param propagate_carries When false the result is the raw column sum, which
/// is what the Goldschmidt remainder step wants since it inverts message and
/// carry itself.
/// @param mem Scratch scratched for this exact shape.
template <typename Torus>
__host__ void host_mul_add_fixed_point_core(
    CudaStreams streams, CudaRadixCiphertextFFI *result,
    CudaRadixCiphertextFFI const *lhs, CudaRadixCiphertextFFI const *rhs,
    CudaRadixCiphertextFFI const *added,
    CudaRadixCiphertextFFI const *extra_terms, uint32_t num_extra_terms,
    bool propagate_carries, int_mul_add_fixed_point_memory<Torus> *mem,
    void *const *bsks, uint64_t *const *ksks) {
  PUSH_RANGE("mul_add_fixed_point")

  auto stream = streams.stream(0);
  auto gpu_index = streams.gpu_index(0);
  auto message_modulus = mem->params.message_modulus;
  uint32_t L = mem->lhs_blocks;
  uint32_t R = mem->rhs_blocks;
  uint32_t window = mem->window;

  PANIC_IF_FALSE(lhs->num_radix_blocks >= L,
                 "Cuda error (mul_add_fixed_point): left operand is narrower "
                 "than the shape this buffer was scratched for");
  PANIC_IF_FALSE(rhs->num_radix_blocks >= R,
                 "Cuda error (mul_add_fixed_point): right operand is narrower "
                 "than the shape this buffer was scratched for");
  PANIC_IF_FALSE(result->num_radix_blocks >= L,
                 "Cuda error (mul_add_fixed_point): output is narrower than "
                 "the left operand");
  PANIC_IF_FALSE(num_extra_terms <= mem->max_extra_terms,
                 "Cuda error (mul_add_fixed_point): more extra terms than the "
                 "buffer was scratched for");
  PANIC_IF_FALSE(num_extra_terms == 0 || extra_terms != nullptr,
                 "Cuda error (mul_add_fixed_point): extra term count is "
                 "non-zero but no extra terms were given");
  if (mem->mode == MUL_ADD_MODE_MUL_LOW)
    PANIC_IF_FALSE(added == nullptr,
                   "Cuda error (mul_add_fixed_point): the mul-low shape takes "
                   "its addends through extra_terms");

  // Both operands feed one bivariate LUT, so their degrees have to fit the
  // packing lhs_degree + message_modulus * rhs_degree.
  for (uint32_t a = 0; a < L; a++)
    PANIC_IF_FALSE(lhs->degrees[a] < message_modulus,
                   "Cuda error (mul_add_fixed_point): left operand carries a "
                   "block with a non-empty carry");
  for (uint32_t r = 0; r < R; r++)
    PANIC_IF_FALSE(rhs->degrees[r] < message_modulus,
                   "Cuda error (mul_add_fixed_point): right operand carries a "
                   "block with a non-empty carry");

  // ---- block products: gather, one bootstrap per surviving pair, scatter ----
  uint32_t block_size = mem->params.big_lwe_dimension + 1;
  host_mul_add_gather_pairs<Torus>(stream, gpu_index, mem, lhs, rhs,
                                   block_size);

  integer_radix_apply_bivariate_lookup_table<Torus>(
      streams, mem->pair_products, mem->pair_products, mem->pair_lhs, bsks,
      ksks, mem->luts_array, mem->num_pairs, message_modulus);

  host_mul_add_scatter_products<Torus>(stream, gpu_index, mem, block_size);

  // ---- the accumulator term and any caller-supplied terms ----
  uint32_t extra_base = 2 * R;
  if (mem->mode == MUL_ADD_MODE_FIXED_POINT) {
    uint32_t added_slot = 2 * R * window + (mem->out_shift - mem->skip);
    extra_base = 2 * R + 1;
    if (added != nullptr) {
      PANIC_IF_FALSE(added->num_radix_blocks >= L,
                     "Cuda error (mul_add_fixed_point): accumulator operand is "
                     "narrower than the left operand");
      copy_radix_ciphertext_slice_async<Torus>(stream, gpu_index, mem->terms,
                                               added_slot, added_slot + L,
                                               added, 0, L);
    }
  }
  for (uint32_t e = 0; e < num_extra_terms; e++) {
    uint32_t slot = (extra_base + e) * window;
    copy_radix_ciphertext_slice_async<Torus>(stream, gpu_index, mem->terms,
                                             slot, slot + L, extra_terms, e * L,
                                             (e + 1) * L);
  }

  // ---- column sum, then optionally finish the carries ----
  host_integer_partial_sum_ciphertexts_vec<Torus>(
      streams, mem->sum_result, mem->terms, bsks, ksks, mem->sum_mem, window,
      mem->num_terms);

  if (propagate_carries) {
    host_propagate_single_carry<Torus>(streams, mem->sum_result, nullptr,
                                       nullptr, mem->sc_prop_mem, bsks, ksks,
                                       outputFlag::FLAG_NONE, 0);
  }

  uint32_t out_start = mem->out_shift - mem->skip;
  copy_radix_ciphertext_slice_async<Torus>(stream, gpu_index, result, 0, L,
                                           mem->sum_result, out_start,
                                           out_start + L);
  POP_RANGE()
}

/// @brief Computes
/// result[L] = trunc_beta^(R+|rescaling|)( lhs[L] * rhs[R] ) + added[L].
/// @param result Output, L blocks.
/// @param lhs Left operand, at least L blocks.
/// @param rhs Right operand, at least R blocks.
/// @param added Accumulator addend, or null.
/// @param mem Scratch scratched for the fixed-point shape.
template <typename Torus>
__host__ void host_mul_add_fixed_point_with_rescaling(
    CudaStreams streams, CudaRadixCiphertextFFI *result,
    CudaRadixCiphertextFFI const *lhs, CudaRadixCiphertextFFI const *rhs,
    CudaRadixCiphertextFFI const *added,
    int_mul_add_fixed_point_memory<Torus> *mem, void *const *bsks,
    uint64_t *const *ksks) {
  PANIC_IF_FALSE(mem->mode == MUL_ADD_MODE_FIXED_POINT,
                 "Cuda error (mul_add_fixed_point): buffer was scratched for "
                 "the mul-low shape");
  host_mul_add_fixed_point_core<Torus>(streams, result, lhs, rhs, added,
                                       nullptr, 0, true, mem, bsks, ksks);
}

/// @brief Low half of lhs[n] * rhs[n], plus num_extra_terms addends of n
/// blocks each.
/// @param result Output, n blocks.
/// @param lhs Left operand.
/// @param rhs Right operand.
/// @param extra_terms Radix list of num_extra_terms * n blocks, or null.
/// @param num_extra_terms Number of addends in extra_terms.
/// @param propagate_carries Leaves the carries alone unless set.
/// @param mem Scratch scratched for the mul-low shape.
template <typename Torus>
__host__ void host_mul_low_partial_sum(
    CudaStreams streams, CudaRadixCiphertextFFI *result,
    CudaRadixCiphertextFFI const *lhs, CudaRadixCiphertextFFI const *rhs,
    CudaRadixCiphertextFFI const *extra_terms, uint32_t num_extra_terms,
    bool propagate_carries, int_mul_add_fixed_point_memory<Torus> *mem,
    void *const *bsks, uint64_t *const *ksks) {
  PANIC_IF_FALSE(mem->mode == MUL_ADD_MODE_MUL_LOW,
                 "Cuda error (mul_add_fixed_point): buffer was scratched for "
                 "the fixed-point shape");
  host_mul_add_fixed_point_core<Torus>(streams, result, lhs, rhs, nullptr,
                                       extra_terms, num_extra_terms,
                                       propagate_carries, mem, bsks, ksks);
}

template <typename Torus>
__host__ uint64_t scratch_cuda_mul_add_fixed_point(
    CudaStreams streams, int_mul_add_fixed_point_memory<Torus> **mem_ptr,
    uint32_t mode, uint32_t lhs_blocks, uint32_t rhs_blocks, uint32_t rescaling,
    uint32_t precision, uint32_t max_extra_terms, int_radix_params params,
    bool allocate_gpu_memory) {
  PUSH_RANGE("scratch mul_add_fixed_point")
  uint64_t size_tracker = 0;
  *mem_ptr = new int_mul_add_fixed_point_memory<Torus>(
      streams, params, mode, lhs_blocks, rhs_blocks, rescaling, precision,
      max_extra_terms, allocate_gpu_memory, size_tracker);
  POP_RANGE()
  return size_tracker;
}

#endif
