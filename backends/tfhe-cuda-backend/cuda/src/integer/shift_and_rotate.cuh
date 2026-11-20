#ifndef CUDA_INTEGER_SHIFT_OPS_CUH
#define CUDA_INTEGER_SHIFT_OPS_CUH

#include "crypto/keyswitch.cuh"
#include "device.h"
#include "integer.cuh"
#include "integer/block_shift_and_rotate.cuh"
#include "integer/integer_utilities.h"
#include "integer/scalar_comparison.cuh"
#include "integer/scalar_div.cuh"
#include "integer/shift_and_rotate.h"
#include "pbs/programmable_bootstrap_classic.cuh"
#include "scalar_mul.cuh"

template <typename Torus>
__host__ uint64_t scratch_cuda_shift_and_rotate(
    CudaStreams streams, int_shift_and_rotate_buffer<Torus> **mem_ptr,
    uint32_t num_radix_blocks, uint32_t num_shift_blocks,
    int_radix_params params, SHIFT_OR_ROTATE_TYPE shift_type, bool is_signed,
    const CudaScalarDivisorFFI *amount_divisor_ffi, bool allocate_gpu_memory) {
  uint64_t size_tracker = 0;
  *mem_ptr = new int_shift_and_rotate_buffer<Torus>(
      streams, shift_type, is_signed, params, num_radix_blocks,
      num_shift_blocks, amount_divisor_ffi, allocate_gpu_memory, size_tracker);
  return size_tracker;
}

/**
 * @brief Computes the overshift condition (shift_amount >= total_nb_bits) and
 * packs it into the carry of mem->tmp_overshift, so it can later be fused into
 * the final cleaning PBS of the reassembly at no extra per-block PBS cost. For
 * an arithmetic right shift the condition also encodes the input's sign.
 * @param lwe_shift Encrypted shift amount to compare against the bit width,
 * with mem->overshift_compare_num_blocks blocks.
 * @param last_bit Input's original sign bit, used for the arithmetic case.
 * @param mem Scratch buffer holding the comparison memory, scalar and LUTs.
 */
template <typename Torus, typename KSTorus>
__host__ void
host_compute_overshift_condition(CudaStreams streams,
                                 CudaRadixCiphertextFFI const *lwe_shift,
                                 CudaRadixCiphertextFFI const *last_bit,
                                 int_shift_and_rotate_buffer<Torus> *mem,
                                 void *const *bsks, KSTorus *const *ksks) {
  auto message_modulus = mem->params.message_modulus;
  auto carry_modulus = mem->params.carry_modulus;

  integer_radix_unsigned_scalar_difference_check<Torus>(
      streams, mem->tmp_overshift, lwe_shift, mem->d_overshift_scalar_blocks,
      mem->h_overshift_scalar_blocks, mem->overshift_compare_mem,
      mem->overshift_compare_mem->diff_buffer->operator_f, bsks, ksks,
      mem->overshift_compare_num_blocks, mem->num_overshift_scalar_blocks);

  if (mem->is_signed && (mem->shift_type == RIGHT_SHIFT)) {
    // cond = 2 * overshift + is_neg, where is_neg is the input's sign bit
    // (`last_bit`, still the original sign bit since the loop reads a copy).
    host_integer_small_scalar_mul_radix<Torus>(streams, mem->tmp_overshift,
                                               mem->tmp_overshift, 2,
                                               message_modulus, carry_modulus);
    host_addition<Torus>(streams.stream(0), streams.gpu_index(0),
                         mem->tmp_overshift, mem->tmp_overshift, last_bit, 1,
                         message_modulus, carry_modulus);
  }
  // Move cond into the carry space (clean output).
  integer_radix_apply_univariate_lookup_table<Torus>(
      streams, mem->tmp_overshift, mem->tmp_overshift, bsks, ksks,
      mem->overshift_pack_lut, 1);
}

/**
 * @brief Applies the overshift selection: adds the packed condition from
 * mem->tmp_overshift to every block and runs the overshift cleanup LUT, which
 * both refreshes the noise and selects the overshift result (0 / the sign) in a
 * single PBS.
 * @param output Destination of the selection; may alias shifted_ct.
 * @param shifted_ct Shift result, updated in place by the condition addition.
 * @param mem Scratch buffer holding tmp_overshift and the cleanup LUT.
 */
template <typename Torus, typename KSTorus>
__host__ void host_apply_overshift_cleanup(
    CudaStreams streams, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI *shifted_ct, int_shift_and_rotate_buffer<Torus> *mem,
    void *const *bsks, KSTorus *const *ksks) {
  auto num_radix_blocks = output->num_radix_blocks;
  host_add_the_same_block_to_all_blocks<Torus>(
      streams.stream(0), streams.gpu_index(0), shifted_ct, shifted_ct,
      mem->tmp_overshift, mem->params.message_modulus,
      mem->params.carry_modulus);
  integer_radix_apply_univariate_lookup_table<Torus>(
      streams, output, shifted_ct, bsks, ksks, mem->overshift_cleanup_lut,
      num_radix_blocks);
}

/// @brief Shifts or rotates lwe_array in place by the encrypted amount
/// lwe_shift. A rotation is by the amount modulo the bit width of lwe_array.
/// @tparam Torus Integer type of the ciphertexts.
/// @tparam KSTorus Integer type of the keyswitch keys.
/// @param streams Streams the computation runs on.
/// @param lwe_array Value to shift or rotate, replaced by the result.
/// @param lwe_shift Amount, with as many blocks as given to the scratch.
/// @param mem Scratch buffer, which holds the operation to perform.
/// @param bsks Bootstrapping keys, one per GPU.
/// @param ksks Keyswitch keys, one per GPU.
/// @param amount_divisor_ffi The one given to the scratch.
template <typename Torus, typename KSTorus>
__host__ void host_shift_and_rotate_inplace(
    CudaStreams streams, CudaRadixCiphertextFFI *lwe_array,
    CudaRadixCiphertextFFI const *lwe_shift,
    int_shift_and_rotate_buffer<Torus> *mem, void *const *bsks,
    KSTorus *const *ksks, const CudaScalarDivisorFFI *amount_divisor_ffi) {
  if (lwe_shift->num_radix_blocks != mem->num_shift_blocks)
    PANIC("Cuda error: lwe_shift num radix blocks must be the one given to "
          "the scratch")
  auto num_radix_blocks = lwe_array->num_radix_blocks;
  if (num_radix_blocks == 0)
    return;

  if (mem->amount_rem_mem != nullptr) {
    copy_radix_ciphertext_async<Torus>(streams.stream(0), streams.gpu_index(0),
                                       mem->tmp_amount_quotient, lwe_shift);
    // The bit width is not a power of two: the remainder takes no clear blocks
    host_integer_unsigned_scalar_div_rem_radix<Torus, KSTorus>(
        streams, mem->tmp_amount_quotient, mem->tmp_reduced_amount,
        mem->amount_rem_mem, bsks, ksks, amount_divisor_ffi,
        mem->width_has_bit_set.data(), mem->width_bits.data(),
        mem->width_bits.size(), nullptr, nullptr, 0);
    lwe_shift = mem->tmp_reduced_amount;
  }

  // Both paths read as many amount blocks as the value has, the overshift
  // comparison reads all of them: a shorter amount is padded with zero blocks.
  CudaRadixCiphertextFFI const *full_shift = lwe_shift;
  if (mem->tmp_padded_shift != nullptr) {
    set_zero_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), mem->tmp_padded_shift, 0,
        mem->tmp_padded_shift->num_radix_blocks);
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), mem->tmp_padded_shift, 0,
        lwe_shift->num_radix_blocks, lwe_shift, 0, lwe_shift->num_radix_blocks);
    full_shift = mem->tmp_padded_shift;
  }
  CudaRadixCiphertextFFI value_width_shift;
  as_radix_ciphertext_slice<Torus>(&value_width_shift, full_shift, 0,
                                   num_radix_blocks);

  if (mem->use_block_path) {
    auto block_mem = mem->block_mem;
    host_block_shift_and_rotate<Torus, KSTorus>(
        streams, lwe_array, &value_width_shift, block_mem, bsks, ksks);
    // The result still carries the noise accumulated by the rounds, so a
    // cleaning PBS is due anyway; for a shift it also applies the overshift
    // selection for free.
    if (mem->handle_overshift) {
      host_compute_overshift_condition<Torus, KSTorus>(
          streams, full_shift, &block_mem->sign_block, mem, bsks, ksks);
      host_apply_overshift_cleanup<Torus, KSTorus>(
          streams, lwe_array, &block_mem->messages, mem, bsks, ksks);
    } else {
      integer_radix_apply_univariate_lookup_table<Torus>(
          streams, lwe_array, &block_mem->messages, bsks, ksks,
          mem->cleaning_lut, lwe_array->num_radix_blocks);
    }
    return;
  }
  cuda_set_device(streams.gpu_index(0));
  // The barrel shifter packs three bits (control | previous | current) into a
  // single block for the mux LUT, so it needs the control bit at plaintext
  // position 2 (value 4). This only fits when a block holds at least 3 bits.
  if (mem->params.message_modulus * mem->params.carry_modulus < 8)
    PANIC("Cuda error: shift/rotate by an encrypted amount requires "
          "message_modulus * carry_modulus >= 8 (1_1 parameters are not "
          "supported)")
  if (lwe_array->lwe_dimension != lwe_shift->lwe_dimension)
    PANIC("Cuda error: lwe_shift and lwe_array lwe_dimension must be "
          "the same")

  uint32_t bits_per_block = log2_int(mem->params.message_modulus);
  uint32_t total_nb_bits = bits_per_block * num_radix_blocks;
  if (total_nb_bits == 0)
    return;

  auto big_lwe_dimension = mem->params.big_lwe_dimension;

  if (lwe_array->lwe_dimension != big_lwe_dimension)
    PANIC("Cuda error: lwe_shift lwe_dimension must be equal to "
          "big_lwe_dimension")

  // Extract all bits
  auto bits = &mem->bits_mem->tmp_bits;
  extract_n_bits<Torus>(streams, bits, lwe_array, bsks, ksks,
                        num_radix_blocks * bits_per_block, num_radix_blocks,
                        mem->bits_mem->bit_extract_luts);

  // Extract shift bits
  auto shift_bits = &mem->bits_mem->tmp_shift_bits;
  auto is_power_of_two = [](uint32_t n) {
    return (n > 0) && ((n & (n - 1)) == 0);
  };

  // This effectively means, that if the block parameters
  // give a total_nb_bits that is not a power of two,
  // then the behaviour of shifting won't be the same
  // if shift >= total_nb_bits compared to when total_nb_bits
  // is a power of two, as will 'capture' more bits in `shift_bits`
  uint32_t max_num_bits_that_tell_shift = log2_int(total_nb_bits);
  if (!is_power_of_two(total_nb_bits))
    max_num_bits_that_tell_shift += 1;
  // Extracts bits and put them in the bit index 2 (=> bit number 3)
  // so that it is already aligned to the correct position of the cmux input
  // and we reduce noise growth
  extract_n_bits<Torus>(streams, shift_bits, &value_width_shift, bsks, ksks,
                        max_num_bits_that_tell_shift, num_radix_blocks,
                        mem->bits_mem->bit_extract_luts_with_offset_2);

  // If signed, do an "arithmetic shift" by padding with the sign bit
  CudaRadixCiphertextFFI last_bit;
  as_radix_ciphertext_slice<Torus>(&last_bit, bits, (total_nb_bits - 1),
                                   total_nb_bits);

  // Apply op
  auto rotated_input = &mem->bits_mem->tmp_rotated;
  auto input_bits_a = &mem->bits_mem->tmp_input_bits_a;
  auto input_bits_b = &mem->bits_mem->tmp_input_bits_b;
  auto mux_lut = mem->bits_mem->mux_lut;
  auto mux_inputs = &mem->bits_mem->tmp_mux_inputs;

  copy_radix_ciphertext_async<Torus>(streams.stream(0), streams.gpu_index(0),
                                     input_bits_a, bits);
  for (int d = 0; d < max_num_bits_that_tell_shift; d++) {
    CudaRadixCiphertextFFI shift_bit;
    as_radix_ciphertext_slice<Torus>(&shift_bit, shift_bits, d, d + 1);

    copy_radix_ciphertext_async<Torus>(streams.stream(0), streams.gpu_index(0),
                                       input_bits_b, input_bits_a);
    auto rotations = 1 << d;
    switch (mem->shift_type) {
    case LEFT_SHIFT:
      // rotate right as the blocks are from LSB to MSB
      if (input_bits_b->num_radix_blocks != total_nb_bits)
        PANIC("Cuda error: incorrect number of blocks")
      host_radix_blocks_rotate_right<Torus>(
          streams, rotated_input, input_bits_b, rotations, total_nb_bits);

      set_zero_radix_ciphertext_slice_async<Torus>(
          streams.stream(0), streams.gpu_index(0), rotated_input, 0, rotations);
      break;
    case RIGHT_SHIFT:
      // rotate left as the blocks are from LSB to MSB
      if (input_bits_b->num_radix_blocks != total_nb_bits)
        PANIC("Cuda error: incorrect number of blocks")
      host_radix_blocks_rotate_left<Torus>(streams, rotated_input, input_bits_b,
                                           rotations, total_nb_bits);

      if (mem->is_signed)
        for (int i = 0; i < rotations; i++) {
          copy_radix_ciphertext_slice_async<Torus>(
              streams.stream(0), streams.gpu_index(0), rotated_input,
              total_nb_bits - rotations + i, total_nb_bits - rotations + i + 1,
              &last_bit, 0, 1);
        }
      else {
        set_zero_radix_ciphertext_slice_async<Torus>(
            streams.stream(0), streams.gpu_index(0), rotated_input,
            total_nb_bits - rotations, total_nb_bits);
      }
      break;
    case LEFT_ROTATE:
      // rotate right as the blocks are from LSB to MSB
      host_radix_blocks_rotate_right<Torus>(
          streams, rotated_input, input_bits_b, rotations, total_nb_bits);
      break;
    case RIGHT_ROTATE:
      // rotate left as the blocks are from LSB to MSB
      host_radix_blocks_rotate_left<Torus>(streams, rotated_input, input_bits_b,
                                           rotations, total_nb_bits);
      break;
    default:
      PANIC("Unknown operation")
    }

    // host_pack bits into one block so that we have
    // control_bit|b|a
    host_pack_bivariate_blocks<Torus>(
        streams, mux_inputs, mux_lut->lwe_indexes_out, rotated_input,
        input_bits_a, mux_lut->lwe_indexes_in, 2, total_nb_bits,
        mem->params.message_modulus, mem->params.carry_modulus);

    // The shift bit is already properly aligned/positioned
    host_add_the_same_block_to_all_blocks<Torus>(
        streams.stream(0), streams.gpu_index(0), mux_inputs, mux_inputs,
        &shift_bit, mem->params.message_modulus, mem->params.carry_modulus);

    // we have
    // control_bit|b|a
    integer_radix_apply_univariate_lookup_table<Torus>(
        streams, input_bits_a, mux_inputs, bsks, ksks, mux_lut, total_nb_bits);
  }

  if (mem->handle_overshift) {
    host_compute_overshift_condition<Torus, KSTorus>(
        streams, full_shift, &last_bit, mem, bsks, ksks);
  }

  // Initializes the output
  // Copy the last bit for each radix block
  for (int i = 0; i < num_radix_blocks; i++) {
    auto last_bit_index = (bits_per_block - 1) + i * bits_per_block;
    copy_radix_ciphertext_slice_async<Torus>(
        streams.stream(0), streams.gpu_index(0), lwe_array, i, i + 1,
        input_bits_a, last_bit_index, last_bit_index + 1);
  }

  // Bitshift and add the other bits
  for (int i = bits_per_block - 2; i >= 0; i--) {
    host_integer_small_scalar_mul_radix<Torus>(streams, lwe_array, lwe_array, 2,
                                               mem->params.message_modulus,
                                               mem->params.carry_modulus);
    for (int j = 0; j < num_radix_blocks; j++) {
      CudaRadixCiphertextFFI block;
      CudaRadixCiphertextFFI bit_to_add;
      as_radix_ciphertext_slice<Torus>(&block, lwe_array, j, j + 1);
      as_radix_ciphertext_slice<Torus>(&bit_to_add, input_bits_a,
                                       i + j * bits_per_block,
                                       i + j * bits_per_block + 1);
      host_addition<Torus>(streams.stream(0), streams.gpu_index(0), &block,
                           &block, &bit_to_add, 1, mem->params.message_modulus,
                           mem->params.carry_modulus);
    }

    // To give back a clean ciphertext.
    // For a shift (not a rotation), the final cleaning PBS also applies the
    // overshift selection: we add `cond` (packed in the carry) to every block
    // and use the overshift cleanup LUT, which both resets the noise and
    // selects the overshift result in a single PBS (no extra PBS round).
    if (i == 0 && mem->handle_overshift) {
      host_apply_overshift_cleanup<Torus, KSTorus>(streams, lwe_array,
                                                   lwe_array, mem, bsks, ksks);
    } else {
      auto cleaning_lut = mem->cleaning_lut;
      integer_radix_apply_univariate_lookup_table<Torus>(
          streams, lwe_array, lwe_array, bsks, ksks, cleaning_lut,
          num_radix_blocks);
    }
  }

  // 1-bit-message blocks: the reassembly loop above does not run, so the
  // overshift selection could not be fused into a cleaning PBS; apply it as a
  // standalone step instead.
  if (bits_per_block == 1 && mem->handle_overshift) {
    host_apply_overshift_cleanup<Torus, KSTorus>(streams, lwe_array, lwe_array,
                                                 mem, bsks, ksks);
  }
}
#endif
