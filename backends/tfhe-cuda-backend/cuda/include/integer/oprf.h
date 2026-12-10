#pragma once
#include "integer_utilities.h"

template <typename Torus> struct int_scalar_mul_buffer;
template <typename Torus> struct int_logical_scalar_shift_buffer;
/// @brief Scratch buffer for re-randomizing LWE ciphertext blocks (defined in
/// rerand.h).
/// @tparam Torus Unsigned integer type representing a ciphertext torus element.
template <typename Torus> struct int_rerand_mem;

template <typename Torus> struct int_grouped_oprf_memory {
  int_radix_params params;
  bool allocate_gpu_memory;

  int_radix_lut<Torus> *luts;
  CudaRadixCiphertextFFI *plaintext_corrections;
  Torus *h_lut_indexes;

  /// @brief Each block draws random_bits_per_block bits, the last one what
  /// remains of total_random_bits. There is one LUT per number of drawn bits.
  ///
  /// Two examples on 2_2 parameters, both with random_bits_per_block = 2:
  ///
  ///     caller         total_random_bits   bits drawn by each block
  ///     OTP OPRF       64                  2, for the 32 blocks
  ///     integer OPRF   5                   2, 2 and 1
  ///
  /// @param num_blocks_to_process Must be total_random_bits divided by
  /// random_bits_per_block, rounded up: 32 and 3 in the examples
  /// @param total_random_bits Sum of the bits drawn by all the blocks
  /// @param random_bits_per_block From 1 to the number of bits of a block,
  /// padding bit included
  int_grouped_oprf_memory(CudaStreams streams, int_radix_params params,
                          uint32_t num_blocks_to_process,
                          uint64_t total_random_bits,
                          uint32_t random_bits_per_block,
                          bool allocate_gpu_memory, uint64_t &size_tracker) {

    uint64_t message_modulus_log2 = (uint64_t)std::log2(params.message_modulus);
    uint64_t carry_modulus_log2 = (uint64_t)std::log2(params.carry_modulus);
    uint64_t full_bits_count = 1 + carry_modulus_log2 + message_modulus_log2;
    PANIC_IF_FALSE(random_bits_per_block >= 1 &&
                       random_bits_per_block <= full_bits_count,
                   "Cuda error (oprf): random_bits_per_block must be between 1 "
                   "and the number of bits of a block");

    uint32_t calculated_active_blocks =
        total_random_bits == 0
            ? 0
            : CEIL_DIV(total_random_bits, random_bits_per_block);
    if (num_blocks_to_process != calculated_active_blocks) {
      PANIC(
          "num_blocks_to_process should be equal to calculated_active_blocks");
    }

    this->params = params;
    this->allocate_gpu_memory = allocate_gpu_memory;

    this->luts = new int_radix_lut<Torus>(
        streams, params, random_bits_per_block, num_blocks_to_process,
        allocate_gpu_memory, size_tracker);

    this->plaintext_corrections = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), this->plaintext_corrections,
        num_blocks_to_process, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);

    uint64_t delta = 1ULL << (64 - full_bits_count);
    size_t lwe_size = params.big_lwe_dimension + 1;

    // Pre-generate all possible LUTs.
    //
    std::vector<std::function<Torus(Torus)>> lut_funcs;
    std::vector<uint32_t> lut_indices;
    std::vector<uint64_t> lut_degrees;

    for (uint32_t random_bit = 1; random_bit <= random_bits_per_block;
         ++random_bit) {
      uint64_t p = 1ULL << random_bit;
      uint64_t poly_delta =
          2 * static_cast<uint64_t>(params.polynomial_size) / p;

      if (2 * static_cast<uint64_t>(params.polynomial_size) < p) {
        PANIC("2 * static_cast<uint64_t>(params.polynomial_size) should be "
              "smaller than p");
      }

      auto lut_f = [poly_delta, delta](uint32_t x) -> Torus {
        return (2 * (x / poly_delta) + 1) * delta / 2;
      };

      uint64_t degree = 0;
      uint32_t lut_index = random_bit - 1;

      lut_funcs.push_back(lut_f);
      lut_indices.push_back(lut_index);

      // In  OPRF the degree is hard set to p - 1 instead of the LUT degree
      degree = p - 1;
      lut_degrees.push_back(degree);
    }

    // For each block, this loop determines the exact number of bits to generate
    // (handling both bounded and unbounded cases), which pre-computed LUT to
    // use, and the final plaintext correction to add.
    //
    Torus *h_corrections = (Torus *)calloc(
        1, safe_mul_sizeof<Torus>(num_blocks_to_process, lwe_size));
    this->h_lut_indexes =
        (Torus *)calloc(1, safe_mul_sizeof<Torus>(num_blocks_to_process));

    uint64_t bits_processed = 0;
    for (uint32_t i = 0; i < num_blocks_to_process; ++i) {

      if (total_random_bits <= bits_processed) {
        PANIC("total_random_bits should be greater than bits_processed");
      }
      uint64_t bits_remaining = total_random_bits - bits_processed;
      uint32_t bits_for_this_block =
          std::min((uint64_t)random_bits_per_block, bits_remaining);

      uint64_t p = 1ULL << bits_for_this_block;
      Torus plaintext_to_add = (p - 1) * delta / 2;

      h_corrections[i * lwe_size + params.big_lwe_dimension] = plaintext_to_add;

      bits_processed += bits_for_this_block;
    }

    // h_corrections contains num_blocks lwes of dimension big_lwe_dim
    // of which num_blocks_to_process lwes have a body that his set
    // to a correction and all others to 0.
    // All lwes in h_corrections have a mask equal to 0.
    // Copy the prepared plaintext corrections to the GPU.
    cuda_memcpy_with_size_tracking_async_to_gpu(
        this->plaintext_corrections->ptr, h_corrections,
        safe_mul_sizeof<Torus>(num_blocks_to_process, lwe_size),
        streams.stream(0), streams.gpu_index(0), allocate_gpu_memory);

    // Copy the prepared LUT indexes to the GPU 0, before broadcast to all other
    // GPUs.
    auto active_streams =
        streams.active_gpu_subset(num_blocks_to_process, params.pbs_type());
    // No encoding for these LUTS. Generate LUT also sets LUT degrees to default
    // values
    auto luts_index_generator = [total_random_bits, random_bits_per_block](
                                    Torus *h_lut_indexes, uint32_t num_blocks) {
      uint64_t bits_processed = 0;
      for (uint32_t i = 0; i < num_blocks; ++i) {
        if (total_random_bits <= bits_processed) {
          PANIC("total_random_bits should be greater than bits_processed");
        }
        uint64_t bits_remaining = total_random_bits - bits_processed;
        uint32_t bits_for_this_block =
            std::min((uint64_t)random_bits_per_block, bits_remaining);
        if (bits_for_this_block < 1) {
          PANIC("bits_for_this_block should be greater than 1");
        }
        h_lut_indexes[i] = bits_for_this_block - 1;
        bits_processed += bits_for_this_block;
      }
    };
    luts->generate_and_broadcast_lut(active_streams, lut_indices, lut_funcs,
                                     luts_index_generator, false, {},
                                     this->h_lut_indexes);

    // OPRF requires custom LUT degrees
    for (uint32_t i = 0; i < lut_degrees.size(); ++i) {
      *luts->get_degree(i) = lut_degrees[i];
    }

    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    free(h_corrections);
  }

  void release(CudaStreams streams) {
    this->luts->release(streams);
    delete this->luts;
    this->luts = nullptr;

    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   this->plaintext_corrections,
                                   this->allocate_gpu_memory);
    delete this->plaintext_corrections;
    this->plaintext_corrections = nullptr;

    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    free(this->h_lut_indexes);
    this->h_lut_indexes = nullptr;
  }
};

template <typename Torus> struct int_grouped_oprf_custom_range_memory {
  int_radix_params params;
  bool allocate_gpu_memory;

  int_grouped_oprf_memory<Torus> *grouped_oprf_memory;
  int_scalar_mul_buffer<Torus> *scalar_mul_buffer;
  int_logical_scalar_shift_buffer<Torus> *logical_scalar_shift_buffer;
  CudaRadixCiphertextFFI *tmp_oprf_output;
  uint32_t num_random_input_blocks;
  /// @brief Optional scratch for re-randomizing the fresh random blocks
  /// (nullptr when re-randomization is not requested).
  int_rerand_mem<Torus> *rerand_memory;

  /// @brief Returns whether this scratch buffer was allocated with
  /// re-randomization support.
  bool applies_rerand() const { return rerand_memory != nullptr; }

  /// @brief Allocates the scratch buffer without re-randomization support.
  ///
  /// @param num_blocks_intermediate  Number of radix blocks for scalar-multiply
  /// and shift
  /// @param num_input_random_bits    Random bits to generate before range
  /// mapping
  /// @param num_scalar_bits          Bit-width of the scalar multiplier
  int_grouped_oprf_custom_range_memory(CudaStreams streams,
                                       int_radix_params params,
                                       uint32_t num_blocks_intermediate,
                                       uint64_t num_input_random_bits,
                                       uint32_t num_scalar_bits,
                                       bool allocate_gpu_memory,
                                       uint64_t &size_tracker) {
    this->params = params;
    this->allocate_gpu_memory = allocate_gpu_memory;
    this->rerand_memory = nullptr;

    uint32_t message_bits_per_block =
        (uint32_t)std::log2(params.message_modulus);

    this->num_random_input_blocks =
        CEIL_DIV(num_input_random_bits, message_bits_per_block);

    this->grouped_oprf_memory = new int_grouped_oprf_memory<Torus>(
        streams, params, this->num_random_input_blocks, num_input_random_bits,
        message_bits_per_block, allocate_gpu_memory, size_tracker);

    this->scalar_mul_buffer = new int_scalar_mul_buffer<Torus>(
        streams, params, num_blocks_intermediate, num_scalar_bits,
        allocate_gpu_memory, true, size_tracker);

    this->logical_scalar_shift_buffer =
        new int_logical_scalar_shift_buffer<Torus>(
            streams, RIGHT_SHIFT, params, num_blocks_intermediate,
            allocate_gpu_memory, size_tracker);

    this->tmp_oprf_output = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), this->tmp_oprf_output,
        num_blocks_intermediate, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);
  }

  /// @brief Allocates the scratch buffer with re-randomization support.
  ///
  /// @param rerand_params            Radix parameters for the re-randomization
  /// keyswitch stage
  /// @param num_blocks_intermediate  Number of radix blocks for scalar-multiply
  /// and shift
  /// @param num_input_random_bits    Random bits to generate before range
  /// mapping
  /// @param num_scalar_bits          Bit-width of the scalar multiplier
  /// @param rerand_mode              Re-randomization mode (with or without
  /// keyswitch)
  int_grouped_oprf_custom_range_memory(
      CudaStreams streams, int_radix_params params,
      int_radix_params rerand_params, uint32_t num_blocks_intermediate,
      uint64_t num_input_random_bits, uint32_t num_scalar_bits,
      RERAND_MODE rerand_mode, bool allocate_gpu_memory, uint64_t &size_tracker)
      : int_grouped_oprf_custom_range_memory(
            streams, params, num_blocks_intermediate, num_input_random_bits,
            num_scalar_bits, allocate_gpu_memory, size_tracker) {
    this->rerand_memory = new int_rerand_mem<Torus>(
        streams, params, rerand_params, this->num_random_input_blocks,
        rerand_mode, allocate_gpu_memory, size_tracker);
  }

  void release(CudaStreams streams) {
    this->scalar_mul_buffer->release(streams);
    delete this->scalar_mul_buffer;
    this->scalar_mul_buffer = nullptr;

    this->logical_scalar_shift_buffer->release(streams);
    delete this->logical_scalar_shift_buffer;
    this->logical_scalar_shift_buffer = nullptr;

    this->grouped_oprf_memory->release(streams);
    delete this->grouped_oprf_memory;
    this->grouped_oprf_memory = nullptr;

    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   this->tmp_oprf_output,
                                   this->allocate_gpu_memory);
    delete this->tmp_oprf_output;
    this->tmp_oprf_output = nullptr;

    if (this->applies_rerand()) {
      this->rerand_memory->release(streams);
      delete this->rerand_memory;
      this->rerand_memory = nullptr;
    }

    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
  }
};
