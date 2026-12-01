#pragma once
#include "checked_arithmetic.h"
#include "cmux.h"
#include "integer_utilities.h"

/// @brief Number of blocks left after packing adjacent pairs of blocks. The
/// last block of an odd count is kept alone.
/// @param num_blocks Number of blocks before packing.
/// @return ceil(num_blocks / 2).
inline uint32_t num_packed_pairs(uint32_t num_blocks) {
  return num_blocks / 2 + num_blocks % 2;
}

template <typename Torus> struct int_are_all_block_true_buffer {
  COMPARISON_TYPE op;
  int_radix_params params;

  CudaRadixCiphertextFFI *tmp_out;
  CudaRadixCiphertextFFI *tmp_block_accumulated;

  // This map store LUTs that checks the equality between some input and values
  // of interest in are_all_block_true(), as with max_value (the maximum message
  // value).
  int_radix_lut<Torus> *is_max_value;
  Torus *preallocated_h_lut;
  bool gpu_memory_allocated;

  // shared_pbs: when not null, the lookup table runs its PBS with it
  int_are_all_block_true_buffer(
      CudaStreams streams, COMPARISON_TYPE op, int_radix_params params,
      uint32_t num_radix_blocks, bool allocate_gpu_memory,
      uint64_t &size_tracker,
      int_shared_pbs_buffer<Torus> *shared_pbs = nullptr) {
    gpu_memory_allocated = allocate_gpu_memory;
    this->params = params;
    this->op = op;

    Torus total_modulus = params.message_modulus * params.carry_modulus;
    uint32_t max_value = (total_modulus - 1) / (params.message_modulus - 1);

    int max_chunks = CEIL_DIV(num_radix_blocks, max_value);
    tmp_out = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_out, num_radix_blocks,
        params.big_lwe_dimension, size_tracker, allocate_gpu_memory);
    tmp_block_accumulated = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_block_accumulated,
        max_chunks, params.big_lwe_dimension, size_tracker,
        allocate_gpu_memory);

    preallocated_h_lut = (Torus *)malloc(safe_mul_sizeof<Torus>(
        params.glwe_dimension + 1, params.polynomial_size));

    is_max_value =
        new int_radix_lut<Torus>(streams, params, 2, max_chunks,
                                 allocate_gpu_memory, size_tracker, shared_pbs);

    auto active_streams =
        streams.active_gpu_subset(max_chunks, params.pbs_type());

    auto is_max_value_f = [max_value](Torus x) -> Torus {
      return x == max_value;
    };

    is_max_value->generate_and_broadcast_lut(
        active_streams, {0}, {is_max_value_f}, LUT_0_FOR_ALL_BLOCKS);
  }

  void release(CudaStreams streams) {
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_out, gpu_memory_allocated);
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_block_accumulated, gpu_memory_allocated);
    is_max_value->release(streams);
    delete is_max_value;
    delete tmp_out;
    delete tmp_block_accumulated;
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    free(preallocated_h_lut);
  }
};

template <typename Torus> struct int_comparison_eq_buffer {
  int_radix_params params;
  COMPARISON_TYPE op;

  int_radix_lut<Torus> *operator_lut;
  int_radix_lut<Torus> *is_non_zero_lut;
  int_radix_lut<Torus> *scalar_comparison_luts;

  int_are_all_block_true_buffer<Torus> *are_all_block_true_buffer;
  bool gpu_memory_allocated;
  /// @brief When true, the lookup tables that only the scalar and vector
  /// comparisons apply are not built.
  bool block_reduction_only;

  // shared_pbs: when not null, is_non_zero_lut and the is_max_value lookup
  // table of are_all_block_true_buffer run their PBS with it
  // block_reduction_only: when true, the lookup tables that only the scalar and
  // vector comparisons apply are not built
  int_comparison_eq_buffer(CudaStreams streams, COMPARISON_TYPE op,
                           int_radix_params params, uint32_t num_radix_blocks,
                           bool allocate_gpu_memory, uint64_t &size_tracker,
                           int_shared_pbs_buffer<Torus> *shared_pbs = nullptr,
                           bool block_reduction_only = false) {
    gpu_memory_allocated = allocate_gpu_memory;
    this->params = params;
    this->op = op;
    this->block_reduction_only = block_reduction_only;
    Torus total_modulus = params.message_modulus * params.carry_modulus;

    are_all_block_true_buffer = new int_are_all_block_true_buffer<Torus>(
        streams, op, params, num_radix_blocks, allocate_gpu_memory,
        size_tracker, shared_pbs);

    // This LUT determines if the input which is the result of a subtraction
    // is <0, ==0, or >0. It relies on the negacyclic behavior of the PBS
    //  when lhs - rhs < 0, the padding bit is set which makes the PBS
    // output -LUT[(lhs - rhs) % 16 == 0] = -1.
    auto is_non_zero_lut_f = [total_modulus](Torus x) -> Torus {
      return (x % total_modulus) != 0;
    };

    is_non_zero_lut =
        new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                 allocate_gpu_memory, size_tracker, shared_pbs);

    auto active_streams =
        streams.active_gpu_subset(num_radix_blocks, params.pbs_type());
    is_non_zero_lut->generate_and_broadcast_lut(
        active_streams, {0}, {is_non_zero_lut_f}, LUT_0_FOR_ALL_BLOCKS);

    scalar_comparison_luts = nullptr;
    operator_lut = nullptr;
    if (block_reduction_only)
      return;

    // Scalar may have up to num_radix_blocks blocks
    scalar_comparison_luts = new int_radix_lut<Torus>(
        streams, params, total_modulus, num_radix_blocks, allocate_gpu_memory,
        size_tracker);

    // Operator LUT
    auto operator_f = [op](Torus lhs, Torus rhs) -> Torus {
      if (op == COMPARISON_TYPE::EQ) {
        return (lhs == rhs);
      } else if (op == COMPARISON_TYPE::NE) {
        return (lhs != rhs);
      } else {
        // For signed scalar comparisons we check equality with zero
        return (lhs == rhs);
      }
    };

    std::vector<std::function<Torus(Torus)>> lut_funcs;
    std::vector<uint32_t> lut_indices;
    for (int i = 0; i < total_modulus; i++) {
      auto lut_f = [i, operator_f](Torus x) -> Torus {
        return operator_f(i, x);
      };
      lut_funcs.push_back(lut_f);
      lut_indices.push_back(i);
    }

    scalar_comparison_luts->generate_and_broadcast_lut(
        active_streams, lut_indices, lut_funcs, LUT_0_FOR_ALL_BLOCKS);

    if (op == COMPARISON_TYPE::EQ || op == COMPARISON_TYPE::NE) {
      operator_lut =
          new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                   allocate_gpu_memory, size_tracker);

      operator_lut->generate_and_broadcast_bivariate_lut(
          active_streams, {0}, {operator_f}, LUT_0_FOR_ALL_BLOCKS);
    }
  }

  void release(CudaStreams streams) {
    if ((op == COMPARISON_TYPE::EQ || op == COMPARISON_TYPE::NE) &&
        !block_reduction_only) {
      PANIC_IF_FALSE(operator_lut != nullptr,
                     "Cuda error: no operator lut was created");
      operator_lut->release(streams);
      delete operator_lut;
      operator_lut = nullptr;
    }
    is_non_zero_lut->release(streams);
    delete is_non_zero_lut;
    is_non_zero_lut = nullptr;
    are_all_block_true_buffer->release(streams);
    delete are_all_block_true_buffer;
    are_all_block_true_buffer = nullptr;
    if (!block_reduction_only) {
      PANIC_IF_FALSE(scalar_comparison_luts != nullptr,
                     "Cuda error: no scalar comparison lut was created");
      scalar_comparison_luts->release(streams);
      delete scalar_comparison_luts;
      scalar_comparison_luts = nullptr;
    }
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
  }
};

template <typename Torus> struct int_tree_sign_reduction_buffer {
  int_radix_params params;

  std::function<Torus(Torus, Torus)> block_selector_f;

  int_radix_lut<Torus> *tree_inner_leaf_lut;
  int_radix_lut<Torus> *tree_last_leaf_lut;

  int_radix_lut<Torus> *tree_last_leaf_scalar_lut;

  Torus *preallocated_h_lut;
  CudaRadixCiphertextFFI *tmp_x;
  CudaRadixCiphertextFFI *tmp_y;
  bool gpu_memory_allocated;

  int_tree_sign_reduction_buffer(CudaStreams streams,
                                 std::function<Torus(Torus)> operator_f,
                                 int_radix_params params,
                                 uint32_t num_radix_blocks,
                                 bool allocate_gpu_memory,
                                 uint64_t &size_tracker) {
    gpu_memory_allocated = allocate_gpu_memory;
    this->params = params;

    block_selector_f = [](Torus msb, Torus lsb) -> Torus {
      if (msb == IS_EQUAL) // EQUAL
        return lsb;
      else
        return msb;
    };

    tmp_x = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_x, num_radix_blocks,
        params.big_lwe_dimension, size_tracker, allocate_gpu_memory);
    tmp_y = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_y, num_radix_blocks,
        params.big_lwe_dimension, size_tracker, allocate_gpu_memory);
    // LUTs

    tree_last_leaf_lut = new int_radix_lut<Torus>(
        streams, params, 1, 1, allocate_gpu_memory, size_tracker);

    preallocated_h_lut = (Torus *)malloc(safe_mul_sizeof<Torus>(
        params.glwe_dimension + 1, params.polynomial_size));

    tree_last_leaf_scalar_lut = new int_radix_lut<Torus>(
        streams, params, 1, 1, allocate_gpu_memory, size_tracker);

    tree_inner_leaf_lut =
        new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                 allocate_gpu_memory, size_tracker);

    auto active_streams =
        streams.active_gpu_subset(num_radix_blocks, params.pbs_type());
    tree_inner_leaf_lut->generate_and_broadcast_bivariate_lut(
        active_streams, {0}, {block_selector_f}, LUT_0_FOR_ALL_BLOCKS);
  }

  void release(CudaStreams streams) {
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_x, gpu_memory_allocated);
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_y, gpu_memory_allocated);
    tree_inner_leaf_lut->release(streams);
    delete tree_inner_leaf_lut;
    tree_last_leaf_lut->release(streams);
    delete tree_last_leaf_lut;
    tree_last_leaf_scalar_lut->release(streams);
    delete tree_last_leaf_scalar_lut;

    delete tmp_x;
    delete tmp_y;
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    free(preallocated_h_lut);
  }
};

template <typename Torus> struct int_comparison_diff_buffer {
  int_radix_params params;
  COMPARISON_TYPE op;

  CudaRadixCiphertextFFI *tmp_packed;

  std::function<Torus(Torus)> operator_f;

  int_tree_sign_reduction_buffer<Torus> *tree_buffer;

  CudaRadixCiphertextFFI *tmp_signs_a;
  CudaRadixCiphertextFFI *tmp_signs_b;
  int_radix_lut<Torus> *reduce_signs_lut;
  bool gpu_memory_allocated;
  Torus *preallocated_h_lut1;
  Torus *preallocated_h_lut2;
  int_comparison_diff_buffer(CudaStreams streams, COMPARISON_TYPE op,
                             int_radix_params params, uint32_t num_radix_blocks,
                             bool allocate_gpu_memory, uint64_t &size_tracker) {
    gpu_memory_allocated = allocate_gpu_memory;
    this->params = params;
    this->op = op;

    operator_f = [op](Torus x) -> Torus {
      switch (op) {
      case GT:
        return x == IS_SUPERIOR;
      case GE:
        return (x == IS_SUPERIOR) || (x == IS_EQUAL);
      case LT:
        return x == IS_INFERIOR;
      case LE:
        return (x == IS_INFERIOR) || (x == IS_EQUAL);
      default:
        PANIC("Cuda error (comparisons): unknown comparison type")
      }
    };

    // Holds both packed operands
    tmp_packed = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_packed,
        2 * num_packed_pairs(num_radix_blocks), params.big_lwe_dimension,
        size_tracker, allocate_gpu_memory);

    tree_buffer = new int_tree_sign_reduction_buffer<Torus>(
        streams, operator_f, params, num_radix_blocks, allocate_gpu_memory,
        size_tracker);
    tmp_signs_a = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_signs_a, num_radix_blocks,
        params.big_lwe_dimension, size_tracker, allocate_gpu_memory);
    tmp_signs_b = new CudaRadixCiphertextFFI;
    create_zero_radix_ciphertext_async<Torus>(
        streams.stream(0), streams.gpu_index(0), tmp_signs_b, num_radix_blocks,
        params.big_lwe_dimension, size_tracker, allocate_gpu_memory);
    // LUTs
    reduce_signs_lut =
        new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                 allocate_gpu_memory, size_tracker);
    preallocated_h_lut1 = (Torus *)malloc(safe_mul_sizeof<Torus>(
        params.glwe_dimension + 1, params.polynomial_size));
    preallocated_h_lut2 = (Torus *)malloc(safe_mul_sizeof<Torus>(
        params.glwe_dimension + 1, params.polynomial_size));
  }

  void release(CudaStreams streams) {
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_packed, gpu_memory_allocated);
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_signs_a, gpu_memory_allocated);
    release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                   tmp_signs_b, gpu_memory_allocated);
    tree_buffer->release(streams);
    delete tree_buffer;
    reduce_signs_lut->release(streams);
    delete reduce_signs_lut;

    delete tmp_packed;
    delete tmp_signs_a;
    delete tmp_signs_b;
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    free(preallocated_h_lut1);
    free(preallocated_h_lut2);
  }
};

template <typename Torus> struct int_comparison_buffer {
  COMPARISON_TYPE op;

  int_radix_params params;

  //////////////////
  int_radix_lut<Torus> *identity_lut;
  std::function<Torus(Torus)> identity_lut_f;

  int_radix_lut<Torus> *is_zero_lut;

  int_comparison_eq_buffer<Torus> *eq_buffer;
  int_comparison_diff_buffer<Torus> *diff_buffer;

  /// @brief Borrow-propagation fast path for unsigned GT/GE/LT/LE on 2_2
  /// params. When enabled, the comparison reuses the overflow (borrow-out) path
  /// of the overflowing-sub borrow propagation instead of the sign-tree
  /// reduction.
  bool use_borrow_fast_path;
  /// @brief Borrow-propagation memory, allocated only on the fast path.
  int_borrow_prop_memory<Torus> *diff_borrow_mem;
  /// @brief Final single-block LUT applying the per-op inversion:
  ///   f(block) = ((block >> 2) & 1) ^ invert
  int_radix_lut<Torus> *lut_borrow_flag_cmp;

  CudaRadixCiphertextFFI *tmp_block_comparisons;
  CudaRadixCiphertextFFI *tmp_lwe_array_out;
  CudaRadixCiphertextFFI *tmp_trivial_sign_block;

  // Scalar EQ / NE
  CudaRadixCiphertextFFI *tmp_packed_input;

  // Max Min
  int_cmux_buffer<Torus> *cmux_buffer;

  // Signed LUT
  int_radix_lut<Torus> *signed_lut;
  bool is_signed;
  /// @brief When true, only the reduction of comparison blocks is used, so the
  /// lookup tables that the other comparisons apply are not built.
  bool block_reduction_only;

  // Used for scalar comparisons
  int_radix_lut<Torus> *signed_msb_lut;
  CudaStreams lsb_streams;
  CudaStreams msb_streams;
  bool gpu_memory_allocated;
  Torus *preallocated_h_lut;
  // The comparison buffer allows a fast path for unsigned GT/GE/LT/LE when the
  // parameters are 2_2, by using an optimized version of the overflowing sub in
  // the same way that is done in the cpu.
  // shared_pbs: when not null, the lookup tables of the block-reduction-only EQ
  // and NE path run their PBS with it. It requires block_reduction_only,
  // because the other paths apply lookup tables on lsb_streams and msb_streams
  // at the same time, so they must not share a PBS buffer.
  // block_reduction_only: when true, the buffer is used only by
  // is_at_least_one_comparisons_block_true and are_all_comparisons_block_true,
  // so the lookup tables that the other comparisons apply are not built.
  int_comparison_buffer(CudaStreams streams, COMPARISON_TYPE op,
                        int_radix_params params, uint32_t num_radix_blocks,
                        bool is_signed, bool allocate_gpu_memory,
                        uint64_t &size_tracker,
                        bool allow_borrow_fast_path = false,
                        int_shared_pbs_buffer<Torus> *shared_pbs = nullptr,
                        bool block_reduction_only = false) {
    PANIC_IF_FALSE(!block_reduction_only || ((op == COMPARISON_TYPE::EQ ||
                                              op == COMPARISON_TYPE::NE) &&
                                             !is_signed),
                   "Cuda error: block_reduction_only is only supported for "
                   "unsigned EQ and NE comparisons");
    PANIC_IF_FALSE(shared_pbs == nullptr || block_reduction_only,
                   "Cuda error: a shared PBS buffer is only supported for "
                   "block-reduction-only comparisons");
    gpu_memory_allocated = allocate_gpu_memory;
    this->params = params;
    this->op = op;
    this->is_signed = is_signed;
    this->block_reduction_only = block_reduction_only;
    diff_borrow_mem = nullptr;
    lut_borrow_flag_cmp = nullptr;
    // When we are in the fast path we can avoid calculating the luts for the
    // tree reduction. The borrow propagation needs at least two blocks.
    use_borrow_fast_path =
        allow_borrow_fast_path &&
        (op == COMPARISON_TYPE::GT || op == COMPARISON_TYPE::GE ||
         op == COMPARISON_TYPE::LT || op == COMPARISON_TYPE::LE) &&
        !is_signed && params.message_modulus == 4 &&
        params.carry_modulus == 4 && num_radix_blocks >= 2;
    // Null the sign-tree members so release() can safely skip them.
    diff_buffer = nullptr;
    eq_buffer = nullptr;
    identity_lut = nullptr;
    is_zero_lut = nullptr;
    tmp_lwe_array_out = nullptr;
    tmp_packed_input = nullptr;
    tmp_block_comparisons = nullptr;

    auto active_streams =
        streams.active_gpu_subset(num_radix_blocks, params.pbs_type());

    identity_lut_f = [](Torus x) -> Torus { return x; };

    if (!block_reduction_only) {
      lsb_streams.create_on_same_gpus(active_streams);
      msb_streams.create_on_same_gpus(active_streams);

      // Block comparisons buffer. Allocated for both paths: the sign-tree path
      // stores the per-block comparison results here, the
      // borrow-propagation fast path stores the subtraction blocks here.
      tmp_block_comparisons = new CudaRadixCiphertextFFI;
      create_zero_radix_ciphertext_async<Torus>(
          streams.stream(0), streams.gpu_index(0), tmp_block_comparisons,
          num_radix_blocks, params.big_lwe_dimension, size_tracker,
          allocate_gpu_memory);
    }

    // We use the tree reduction old algorithm.
    if (!use_borrow_fast_path) {
      // +1 to have space for signed comparison
      tmp_lwe_array_out = new CudaRadixCiphertextFFI;
      create_zero_radix_ciphertext_async<Torus>(
          streams.stream(0), streams.gpu_index(0), tmp_lwe_array_out,
          num_radix_blocks + 1, params.big_lwe_dimension, size_tracker,
          allocate_gpu_memory);

      if (!block_reduction_only) {
        tmp_packed_input = new CudaRadixCiphertextFFI;
        create_zero_radix_ciphertext_async<Torus>(
            streams.stream(0), streams.gpu_index(0), tmp_packed_input,
            2 * num_radix_blocks, params.big_lwe_dimension, size_tracker,
            allocate_gpu_memory);

        // Cleaning LUT, applied on both packed operands at once
        uint32_t num_packed_operand_blocks =
            2 * num_packed_pairs(num_radix_blocks);
        identity_lut = new int_radix_lut<Torus>(
            streams, params, 1, num_packed_operand_blocks, allocate_gpu_memory,
            size_tracker);

        identity_lut->generate_and_broadcast_lut(
            streams.active_gpu_subset(num_packed_operand_blocks,
                                      params.pbs_type()),
            {0}, {identity_lut_f}, LUT_0_FOR_ALL_BLOCKS);

        uint32_t total_modulus = params.message_modulus * params.carry_modulus;
        auto is_zero_f = [total_modulus](Torus x) -> Torus {
          return (x % total_modulus) == 0;
        };

        is_zero_lut =
            new int_radix_lut<Torus>(streams, params, 1, num_radix_blocks,
                                     allocate_gpu_memory, size_tracker);

        is_zero_lut->generate_and_broadcast_lut(
            active_streams, {0}, {is_zero_f}, LUT_0_FOR_ALL_BLOCKS);
      }

      switch (op) {
      case COMPARISON_TYPE::MAX:
      case COMPARISON_TYPE::MIN:
        cmux_buffer = new int_cmux_buffer<Torus>(
            streams,
            [op](Torus x) -> Torus {
              if (op == COMPARISON_TYPE::MAX)
                return (x == IS_SUPERIOR);
              else
                return (x == IS_INFERIOR);
            },
            params, num_radix_blocks, allocate_gpu_memory, size_tracker);
      case COMPARISON_TYPE::GT:
      case COMPARISON_TYPE::GE:
      case COMPARISON_TYPE::LT:
      case COMPARISON_TYPE::LE:
        diff_buffer = new int_comparison_diff_buffer<Torus>(
            streams, op, params, num_radix_blocks, allocate_gpu_memory,
            size_tracker);
      case COMPARISON_TYPE::EQ:
      case COMPARISON_TYPE::NE:
        eq_buffer = new int_comparison_eq_buffer<Torus>(
            streams, op, params, num_radix_blocks, allocate_gpu_memory,
            size_tracker, shared_pbs, block_reduction_only);
        break;
      default:
        PANIC("Unsupported comparison operation.")
      }
    }

    if (is_signed) {

      tmp_trivial_sign_block = new CudaRadixCiphertextFFI;
      create_zero_radix_ciphertext_async<Torus>(
          streams.stream(0), streams.gpu_index(0), tmp_trivial_sign_block, 1,
          params.big_lwe_dimension, size_tracker, allocate_gpu_memory);

      signed_lut = new int_radix_lut<Torus>(streams, params, 1, 1,
                                            allocate_gpu_memory, size_tracker);
      signed_msb_lut = new int_radix_lut<Torus>(
          streams, params, 1, 1, allocate_gpu_memory, size_tracker);

      auto message_modulus = (int)params.message_modulus;
      uint32_t sign_bit_pos = log2(message_modulus) - 1;
      std::function<Torus(Torus, Torus)> signed_lut_f =
          [sign_bit_pos](Torus x, Torus y) -> Torus {
        auto x_sign_bit = x >> sign_bit_pos;
        auto y_sign_bit = y >> sign_bit_pos;

        // The block that has its sign bit set is going
        // to be ordered as 'greater' by the cmp fn.
        // However, we are dealing with signed number,
        // so in reality, it is the smaller of the two.
        // i.e the cmp result is reversed
        if (x_sign_bit == y_sign_bit) {
          // Both have either sign bit set or unset,
          // cmp will give correct result
          if (x < y)
            return (Torus)(IS_INFERIOR);
          else if (x == y)
            return (Torus)(IS_EQUAL);
          else
            return (Torus)(IS_SUPERIOR);
        } else {
          if (x < y)
            return (Torus)(IS_SUPERIOR);
          else if (x == y)
            return (Torus)(IS_EQUAL);
          else
            return (Torus)(IS_INFERIOR);
        }
        PANIC("Cuda error: sign_lut creation failed due to wrong function.")
      };

      auto active_streams = streams.active_gpu_subset(1, params.pbs_type());
      signed_lut->generate_and_broadcast_bivariate_lut(
          active_streams, {0}, {signed_lut_f}, LUT_0_FOR_ALL_BLOCKS);
    }

    // Allocate the borrow-propagation machinery reused by the fast path. We
    // reuse the overflowing-sub borrow propagation and finish with a
    // single-block LUT that extracts the borrow flag and applies the per-op
    // boolean inversion (lut_borrow_flag_cmp below).
    if (use_borrow_fast_path) {
      // FLAG_NONE: host_difference_check_via_borrow does the overflow-block
      // combination itself, so int_borrow_prop_memory's own borrow-flag LUT is
      // never used and we avoid allocating it.
      diff_borrow_mem = new int_borrow_prop_memory<Torus>(
          streams, params, num_radix_blocks, (uint32_t)outputFlag::FLAG_NONE,
          allocate_gpu_memory, size_tracker);

      // GE/LE need to invert the `<` result, GT/LT do not.
      bool invert = (op == COMPARISON_TYPE::GE || op == COMPARISON_TYPE::LE);
      auto f_borrow_flag_cmp = [invert](Torus block) -> Torus {
        return ((block >> 2) & 1) ^ (Torus)invert;
      };

      lut_borrow_flag_cmp = new int_radix_lut<Torus>(
          streams, params, 1, 1, allocate_gpu_memory, size_tracker);
      auto active_streams_one = streams.active_gpu_subset(1, params.pbs_type());
      lut_borrow_flag_cmp->generate_and_broadcast_lut(
          active_streams_one, {0}, {f_borrow_flag_cmp}, LUT_0_FOR_ALL_BLOCKS);

      // We need to create the luts for the borrow fast path that are optimized
      // for comparisons. This saves us half the number of pbs of the second
      // step if we were using the generic overflow path. The cpu perform
      // exactly this operation too.
      if (allocate_gpu_memory) {
        auto *mem_simu_group_carries =
            diff_borrow_mem->prop_simu_group_carries_mem;
        uint32_t group_size = diff_borrow_mem->group_size;
        uint32_t n_groups = diff_borrow_mem->num_groups;
        bool seq = mem_simu_group_carries
                       ->use_sequential_algorithm_to_resolve_group_carries;

        // Group g uses the LUT index and the corrector that
        // int_prop_simu_group_carries_memory uses at the last position of the
        // group (at the simulator position for the last group). The comparison
        // only applies this LUT to the first n_groups blocks, the other
        // indexes are set to 0: the LUT can no longer be used for the generic
        // borrow propagation. When the last block starts a group, the last
        // slot is not used: the simulator of the last block is a trivial 1 (see
        // host_compute_reduced_pgns_and_carries_for_comparison).
        auto group_pos = [=](uint32_t g) -> uint32_t {
          return (g + 1 < n_groups) ? (g + 1) * group_size - 1
                                    : num_radix_blocks - 2;
        };
        auto *lut = mem_simu_group_carries->luts_array_second_step;
        lut->set_lut_indexes(
            active_streams,
            [&](Torus *h_indexes, uint32_t num_indexes) {
              for (uint32_t i = 0; i < num_indexes; i++)
                h_indexes[i] = 0;
              for (uint32_t g = 0; g < n_groups; g++) {
                uint32_t pos = group_pos(g);
                uint32_t group_index = pos / group_size;
                uint32_t pos_in_group = pos % group_size;
                if (group_index == 0) {
                  h_indexes[g] = pos_in_group;
                } else if (pos_in_group == group_size - 1) {
                  uint32_t inner_index =
                      seq ? (group_index - 1) % (group_size - 1) : 0;
                  h_indexes[g] = 2 * group_size + inner_index;
                } else {
                  h_indexes[g] = pos_in_group + group_size;
                }
              }
            },
            lut->num_blocks);
        lut->broadcast_lut(active_streams, false);

        // h_scalar_corrector is the source of the asynchronous copy, it lives
        // until the borrow memory is released
        Torus *h_scalar_corrector =
            mem_simu_group_carries->h_scalar_array_cum_sum;
        for (uint32_t g = 0; g < n_groups; g++) {
          uint32_t pos = group_pos(g);
          uint32_t group_index = pos / group_size;
          h_scalar_corrector[g] = 0;
          if (group_index != 0 && pos % group_size == group_size - 1) {
            uint32_t inner_index =
                seq ? (group_index - 1) % (group_size - 1) : 0;
            h_scalar_corrector[g] = (Torus)1 << inner_index;
          }
        }
        cuda_memcpy_with_size_tracking_async_to_gpu(
            mem_simu_group_carries->scalar_array_cum_sum, h_scalar_corrector,
            safe_mul_sizeof<Torus>(n_groups), streams.stream(0),
            streams.gpu_index(0), allocate_gpu_memory);
      }
    }

    preallocated_h_lut = (Torus *)malloc(safe_mul_sizeof<Torus>(
        params.glwe_dimension + 1, params.polynomial_size));
  }

  void release(CudaStreams streams) {
    if (!use_borrow_fast_path) {
      switch (op) {
      case COMPARISON_TYPE::MAX:
      case COMPARISON_TYPE::MIN:
        cmux_buffer->release(streams);
        delete (cmux_buffer);
      case COMPARISON_TYPE::GT:
      case COMPARISON_TYPE::GE:
      case COMPARISON_TYPE::LT:
      case COMPARISON_TYPE::LE:
        diff_buffer->release(streams);
        delete (diff_buffer);
      case COMPARISON_TYPE::EQ:
      case COMPARISON_TYPE::NE:
        eq_buffer->release(streams);
        delete (eq_buffer);
        break;
      default:
        PANIC("Unsupported comparison operation.")
      }
      release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                     tmp_lwe_array_out, gpu_memory_allocated);
      if (tmp_packed_input != nullptr) {
        release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                       tmp_packed_input, gpu_memory_allocated);
        delete tmp_packed_input;
      }
      if (identity_lut != nullptr) {
        identity_lut->release(streams);
        delete identity_lut;
      }
      if (is_zero_lut != nullptr) {
        is_zero_lut->release(streams);
        delete is_zero_lut;
      }
      delete tmp_lwe_array_out;
    }
    if (tmp_block_comparisons != nullptr) {
      release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                     tmp_block_comparisons,
                                     gpu_memory_allocated);
      delete tmp_block_comparisons;
    }

    if (is_signed) {
      release_radix_ciphertext_async(streams.stream(0), streams.gpu_index(0),
                                     tmp_trivial_sign_block,
                                     gpu_memory_allocated);
      signed_lut->release(streams);
      delete signed_lut;
      signed_msb_lut->release(streams);
      delete signed_msb_lut;
      delete tmp_trivial_sign_block;
    }
    if (use_borrow_fast_path) {
      diff_borrow_mem->release(streams);
      delete diff_borrow_mem;
      diff_borrow_mem = nullptr;
      lut_borrow_flag_cmp->release(streams);
      delete lut_borrow_flag_cmp;
      lut_borrow_flag_cmp = nullptr;
    }
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    if (!block_reduction_only) {
      lsb_streams.release();
      msb_streams.release();
    }
    free(preallocated_h_lut);
  }
};
