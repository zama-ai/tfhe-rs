#pragma once
#include "affine.h"
#include "integer_utilities.h"

template <typename Torus> struct int_zero_out_if_buffer {

  int_radix_params params;

  CudaRadixCiphertextFFI *tmp;

  bool gpu_memory_allocated;

  int_zero_out_if_buffer(CudaStreams streams, int_radix_params params,
                         uint32_t num_radix_blocks, bool allocate_gpu_memory,
                         uint64_t &size_tracker) {
    gpu_memory_allocated = allocate_gpu_memory;
    this->params = params;
    auto active_streams =
        streams.active_gpu_subset(num_radix_blocks, params.pbs_type());

    tmp = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp, num_radix_blocks,
        params.big_lwe_dimension, size_tracker, allocate_gpu_memory);
  }
  void release(CudaStreams streams) {
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0), tmp,
                                   gpu_memory_allocated);
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    delete tmp;
    tmp = nullptr;
  }
};

/// @brief GPU scratch buffer for batched zero_out_if.
///
/// Holds the packed intermediate ciphertext used to combine each input block
/// with its per-entry boolean condition before a single batched PBS call.
template <typename Torus> struct int_zero_out_if_batch_buffer {

  int_radix_params params;

  /// Packed bivariate input for the predicate PBS
  CudaRadixCiphertextFFI *tmp;

  bool gpu_memory_allocated;

  /// @brief Allocates the packed intermediate ciphertext for batched
  /// zero_out_if.
  ///
  /// @param num_entries        Number of ciphertexts in the batch
  /// @param num_blocks_per_ct  Number of radix blocks per ciphertext
  int_zero_out_if_batch_buffer(CudaStreams streams, int_radix_params params,
                               uint32_t num_entries, uint32_t num_blocks_per_ct,
                               bool allocate_gpu_memory,
                               uint64_t &size_tracker) {
    gpu_memory_allocated = allocate_gpu_memory;
    this->params = params;
    uint32_t total_num_blocks =
        static_cast<uint32_t>(safe_mul((size_t)num_entries, num_blocks_per_ct));

    tmp = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp, total_num_blocks,
        params.big_lwe_dimension, size_tracker, allocate_gpu_memory);
  }
  void release(CudaStreams streams) {
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0), tmp,
                                   gpu_memory_allocated);
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    delete tmp;
    tmp = nullptr;
  }
};

template <typename Torus> struct int_cmux_buffer {
  int_radix_lut<Torus> *predicate_lut;
  /// Univariate LUT for message extraction after addition
  int_radix_lut<Torus> *message_extract_lut;

  /// [true blocks | false blocks | condition]: 2 * num_radix_blocks + 1 blocks
  CudaRadixCiphertextFFI *buffer_in;
  /// Predicate PBS outputs: [kept true blocks | kept false blocks]
  CudaRadixCiphertextFFI *buffer_out;
  /// PBS inputs written by the affine launches: the packed blocks of
  /// buffer_in, then the sums of the two halves of buffer_out in its first
  /// half
  CudaRadixCiphertextFFI *buffer_packed;

  /// buffer_packed[i] = message_modulus * buffer_in[i] + condition
  affine_rows pack_rows;
  /// buffer_packed[i] = buffer_out[i] + buffer_out[num_radix_blocks + i]
  affine_rows sum_rows;

  int_radix_params params;
  bool allocate_gpu_memory;
  bool gpu_memory_allocated;
  int_cmux_buffer(CudaStreams streams,
                  std::function<Torus(Torus)> predicate_lut_f,
                  int_radix_params params, uint32_t num_radix_blocks,
                  bool allocate_gpu_memory, uint64_t &size_tracker) {
    gpu_memory_allocated = allocate_gpu_memory;

    this->params = params;
    this->allocate_gpu_memory = allocate_gpu_memory;

    buffer_in = new CudaRadixCiphertextFFI;
    buffer_out = new CudaRadixCiphertextFFI;
    buffer_packed = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), buffer_in,
        2 * num_radix_blocks + 1, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), buffer_out,
        2 * num_radix_blocks, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), buffer_packed,
        2 * num_radix_blocks, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);

    // The condition is the last block of buffer_in: every row reads it there,
    // so it is not replicated
    const uint64_t condition_index = 2 * num_radix_blocks;
    for (uint64_t i = 0; i < 2 * num_radix_blocks; i++)
      pack_rows.add_row(i,
                        {{i, params.message_modulus}, {condition_index, 1}});
    for (uint64_t i = 0; i < num_radix_blocks; i++)
      sum_rows.add_row(i, {{i, 1}, {num_radix_blocks + i, 1}});
    pack_rows.upload(streams.stream(0), streams.gpu_index(0), size_tracker,
                     allocate_gpu_memory);
    sum_rows.upload(streams.stream(0), streams.gpu_index(0), size_tracker,
                    allocate_gpu_memory);

    auto lut_f = [predicate_lut_f](Torus block, Torus condition) -> Torus {
      return predicate_lut_f(condition) ? 0 : block;
    };
    auto inverted_lut_f = [predicate_lut_f](Torus block,
                                            Torus condition) -> Torus {
      return predicate_lut_f(condition) ? block : 0;
    };
    auto message_extract_lut_f = [params](Torus x) -> Torus {
      return x % params.message_modulus;
    };

    predicate_lut =
        new int_radix_lut<Torus>(streams, params, 2, 2 * num_radix_blocks,
                                 allocate_gpu_memory, size_tracker);

    message_extract_lut =
        new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                 allocate_gpu_memory, size_tracker);

    auto active_streams_pred =
        streams.active_gpu_subset(2 * num_radix_blocks, params.pbs_type());
    auto lut_index_generator = [num_radix_blocks](Torus *h_lut_indexes,
                                                  uint32_t num_indexes) {
      for (int index = 0; index < 2 * num_radix_blocks; index++) {
        if (index < num_radix_blocks) {
          h_lut_indexes[index] = 0;
        } else {
          h_lut_indexes[index] = 1;
        }
      }
    };

    predicate_lut->generate_and_broadcast_bivariate_lut(
        active_streams_pred, {0, 1}, {inverted_lut_f, lut_f},
        lut_index_generator);

    auto active_streams_msg =
        streams.active_gpu_subset(num_radix_blocks, params.pbs_type());

    message_extract_lut->generate_and_broadcast_lut(
        active_streams_msg, {0}, {message_extract_lut_f}, LUT_0_FOR_ALL_BLOCKS);
  }

  void release(CudaStreams streams) {
    predicate_lut->release(streams);
    delete predicate_lut;
    message_extract_lut->release(streams);
    delete message_extract_lut;

    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   buffer_in, gpu_memory_allocated);
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   buffer_out, gpu_memory_allocated);
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   buffer_packed, gpu_memory_allocated);
    pack_rows.release(streams.stream(0), streams.gpu_index(0));
    sum_rows.release(streams.stream(0), streams.gpu_index(0));
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    delete buffer_in;
    delete buffer_out;
    delete buffer_packed;
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
  }
};

/// @brief GPU scratch buffer for batched CMUX.
///
/// Preallocates LUTs and intermediate ciphertext buffers needed to evaluate
/// N independent CMUX selections in a single batched PBS pass.
template <typename Torus> struct int_cmux_batch_buffer {
  /// Bivariate LUT that zeroes the non-selected branch
  int_radix_lut<Torus> *predicate_lut;
  /// Univariate LUT for message extraction after addition
  int_radix_lut<Torus> *message_extract_lut;

  /// Packed bivariate input (true + false regions)
  CudaRadixCiphertextFFI *tmp_packed;
  /// PBS output for both branches before addition
  CudaRadixCiphertextFFI *buffer_out;

  int_radix_params params;
  bool allocate_gpu_memory;
  bool gpu_memory_allocated;

  /// @brief Allocates LUTs and intermediate buffers for batched CMUX.
  ///
  /// @param predicate_lut_f    Predicate function used to build the CMUX
  /// selection LUT
  /// @param num_entries        Number of CMUX entries in the batch
  /// @param num_blocks_per_ct  Number of radix blocks per ciphertext
  int_cmux_batch_buffer(CudaStreams streams,
                        std::function<Torus(Torus)> predicate_lut_f,
                        int_radix_params params, uint32_t num_entries,
                        uint32_t num_blocks_per_ct, bool allocate_gpu_memory,
                        uint64_t &size_tracker) {
    gpu_memory_allocated = allocate_gpu_memory;

    this->params = params;
    this->allocate_gpu_memory = allocate_gpu_memory;

    uint32_t total_num_blocks =
        static_cast<uint32_t>(safe_mul(static_cast<size_t>(num_entries),
                                       static_cast<size_t>(num_blocks_per_ct)));

    tmp_packed = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_packed,
        2 * total_num_blocks, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);

    buffer_out = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), buffer_out,
        2 * total_num_blocks, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);

    auto lut_f = [predicate_lut_f](Torus block, Torus condition) -> Torus {
      return predicate_lut_f(condition) ? 0 : block;
    };
    auto inverted_lut_f = [predicate_lut_f](Torus block,
                                            Torus condition) -> Torus {
      return predicate_lut_f(condition) ? block : 0;
    };
    auto message_extract_lut_f = [params](Torus x) -> Torus {
      return x % params.message_modulus;
    };

    predicate_lut =
        new int_radix_lut<Torus>(streams, params, 2, 2 * total_num_blocks,
                                 allocate_gpu_memory, size_tracker);

    message_extract_lut =
        new int_radix_lut<Torus>(streams, params, 1, total_num_blocks,
                                 allocate_gpu_memory, size_tracker);

    auto active_streams_pred =
        streams.active_gpu_subset(2 * total_num_blocks, params.pbs_type());
    auto lut_index_generator = [total_num_blocks](Torus *h_lut_indexes,
                                                  uint32_t num_indexes) {
      for (uint32_t index = 0; index < 2 * total_num_blocks; index++) {
        h_lut_indexes[index] = (index < total_num_blocks) ? 0 : 1;
      }
    };

    predicate_lut->generate_and_broadcast_bivariate_lut(
        active_streams_pred, {0, 1}, {inverted_lut_f, lut_f},
        lut_index_generator);

    auto active_streams_msg =
        streams.active_gpu_subset(total_num_blocks, params.pbs_type());

    message_extract_lut->generate_and_broadcast_lut(
        active_streams_msg, {0}, {message_extract_lut_f}, LUT_0_FOR_ALL_BLOCKS);
  }

  void release(CudaStreams streams) {
    predicate_lut->release(streams);
    delete predicate_lut;
    message_extract_lut->release(streams);
    delete message_extract_lut;

    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_packed, gpu_memory_allocated);
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   buffer_out, gpu_memory_allocated);
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    delete tmp_packed;
    delete buffer_out;
  }
};
