#ifndef CUDA_INTEGER_H
#define CUDA_INTEGER_H

#include "../keyswitch/keyswitch.h"
#include "../pbs/bootstrap_key_params.h"
#include "../pbs/pbs_enums.h"
#include <stdint.h>

enum OUTPUT_CARRY { NONE = 0, GENERATED = 1, PROPAGATED = 2 };
enum SHIFT_OR_ROTATE_TYPE {
  LEFT_SHIFT = 0,
  RIGHT_SHIFT = 1,
  LEFT_ROTATE = 2,
  RIGHT_ROTATE = 3
};
enum BITOP_TYPE {
  BITAND = 0,
  BITOR = 1,
  BITXOR = 2,
  SCALAR_BITAND = 3,
  SCALAR_BITOR = 4,
  SCALAR_BITXOR = 5,
};

enum COMPARISON_TYPE {
  EQ = 0,
  NE = 1,
  GT = 2,
  GE = 3,
  LT = 4,
  LE = 5,
  MAX = 6,
  MIN = 7,
};

enum CMP_ORDERING { IS_INFERIOR = 0, IS_EQUAL = 1, IS_SUPERIOR = 2 };

enum SIGNED_OPERATION { ADDITION = 1, SUBTRACTION = -1 };

enum outputFlag { FLAG_NONE = 0, FLAG_OVERFLOW = 1, FLAG_CARRY = 2 };

enum Direction { Trailing = 0, Leading = 1 };

enum BitValue { Zero = 0, One = 1 };

enum RERAND_MODE {
  RERAND_WITH_KS = 0,
  RERAND_WITHOUT_KS = 1,
};

extern "C" {

typedef struct {
  void *const *streams;
  uint32_t const *gpu_indexes;
  uint32_t gpu_count;
} CudaStreamsFFI;

typedef struct {
  void *ptr;
  uint64_t *degrees;
  uint64_t *noise_levels;
  uint32_t num_radix_blocks;
  uint32_t max_num_radix_blocks;
  uint32_t lwe_dimension;
} CudaRadixCiphertextFFI;

// No computation is done on squashed noise ciphertexts, so they track no
// per-block degree nor noise level.
typedef struct {
  void *ptr;
  uint32_t num_radix_blocks;
  uint32_t max_num_radix_blocks;
  uint32_t lwe_dimension;
} CudaSquashedRadixCiphertextFFI;

typedef struct {
  uint64_t const *chosen_multiplier_has_at_least_one_set;
  uint64_t const *decomposed_chosen_multiplier;

  uint32_t const num_scalars;
  uint32_t const active_bits;
  uint64_t const shift_pre;
  uint32_t const shift_post;
  uint32_t const ilog2_chosen_multiplier;
  uint32_t const chosen_multiplier_num_bits;

  bool const is_chosen_multiplier_zero;
  bool const is_abs_chosen_multiplier_one;
  bool const is_chosen_multiplier_negative;
  bool const is_chosen_multiplier_pow2;
  bool const chosen_multiplier_has_more_bits_than_numerator;
  // if signed: test if chosen_multiplier >= 2^{num_bits - 1}
  bool const is_chosen_multiplier_geq_two_pow_numerator;

  uint32_t const ilog2_divisor;

  bool const is_divisor_zero;
  bool const is_abs_divisor_one;
  bool const is_divisor_negative;
  bool const is_divisor_pow2;
  bool const divisor_has_more_bits_than_numerator;
} CudaScalarDivisorFFI;

typedef struct {
  void *ptr;
  uint32_t num_radix_blocks;
  uint32_t lwe_dimension;
} CudaLweCiphertextListFFI;

typedef struct {
  void *ptr;
  uint32_t storage_log_modulus;
  uint32_t num_lwes_stored_per_glwe;
  // Input LWEs are grouped by groups of `num_lwes_stored_per_glwe`(the last
  // group may be smaller) Each group is then packed into one GLWE with
  // `num_lwes_stored_per_glwe` bodies (one for each LWE of the group). In the
  // end the total number of bodies is equal to the number of input LWE
  uint32_t total_lwe_bodies_count;
  uint32_t glwe_dimension;
  uint32_t polynomial_size;
} CudaPackedGlweCiphertextListFFI;

/// @brief A run of bits that one output block takes from one keystream block,
/// with the clear bits to XOR it with.
///
/// Both examples have a message modulus of 4. An integer block holds 2 bits, a
/// boolean block holds 1.
///
/// Example with OTP OPRF, 2 bits per keystream block. The client sent a 4 bit
/// integer then a boolean, each padded to a byte (the dots):
///
///     keystream blocks   [k0][k1][k2][k3][k4][k5][k6][k7]
///     clear input bits    1 1 0 0........ 1..............
///     output blocks      [o0][o1]........o2..............
///
///     output   keystream   src_bit_pos   dst_bit_pos   len   input_bits
///     o0       k0          0             0             2     3
///     o1       k1          0             0             2     0
///     o2       k4          0             0             1     1
///
/// Example with Kreyvium, 1 bit per keystream block. The client sent a 64 bit
/// integer, these are its first 4 bits:
///
///     keystream blocks   [k0][k1][k2][k3] ...
///     clear input bits     1   0   0   1  ...
///     output blocks      [  o0  ][  o1  ] ...
///
///     output   keystream   src_bit_pos   dst_bit_pos   len   input_bits
///     o0       k0          0             0             1     1
///     o0       k1          0             1             1     0
///     o1       k2          0             0             1     0
///     o1       k3          0             1             1     1
///
/// int_apply_keystream_buffer shows what the backend does with them.
typedef struct {
  /// Clear bits to XOR with this run, the first one in bit 0
  uint64_t input_bits;
  /// Output block that receives the run
  uint32_t output_block_index;
  /// Keystream block that holds the run
  uint32_t keystream_block_index;
  /// First bit of the run in the keystream block
  uint32_t src_bit_pos;
  /// First bit of the run in the output block
  uint32_t dst_bit_pos;
  /// Number of bits of the run
  uint32_t len;
} CudaKeystreamContributionFFI;

uint64_t scratch_cuda_apply_univariate_lut_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr, void const *input_lut,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params,
    uint32_t input_lwe_ciphertext_count, uint32_t message_modulus,
    uint32_t carry_modulus, uint64_t lut_degree, bool allocate_gpu_memory);
uint64_t scratch_cuda_apply_many_univariate_lut_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr, void const *input_lut,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_radix_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, uint32_t num_many_lut,
    uint64_t lut_degree, bool allocate_gpu_memory);
void cuda_apply_univariate_lut_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *output_radix_lwe,
    CudaRadixCiphertextFFI const *input_radix_lwe, int8_t *mem_ptr,
    void *const *ksks, void *const *bsks);

void cleanup_cuda_apply_univariate_lut_64(CudaStreamsFFI streams,
                                          int8_t **mem_ptr_void);

void cleanup_cuda_apply_many_univariate_lut_64(CudaStreamsFFI streams,
                                               int8_t **mem_ptr_void);

void cuda_apply_many_univariate_lut_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *output_radix_lwe,
    CudaRadixCiphertextFFI const *input_radix_lwe, int8_t *mem_ptr,
    void *const *ksks, void *const *bsks, uint32_t num_luts,
    uint32_t lut_stride);

uint64_t scratch_cuda_full_propagation_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_full_propagation_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *input_blocks,
    int8_t *mem_ptr, void *const *ksks, void *const *bsks);

void cleanup_cuda_full_propagation_64_inplace(CudaStreamsFFI streams,
                                              int8_t **mem_ptr_void);

void cuda_integer_mult_inplace_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *radix_lwe_inout,
    bool const is_bool_left, CudaRadixCiphertextFFI const *radix_lwe_right,
    bool const is_bool_right, void *const *bsks, void *const *ksks,
    int8_t *mem_ptr, uint32_t polynomial_size, uint32_t num_blocks);

uint64_t scratch_cuda_integer_mult_inplace_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr, bool const is_boolean_left,
    bool const is_boolean_right, uint32_t message_modulus,
    uint32_t carry_modulus, CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    bool allocate_gpu_memory);

void cleanup_cuda_integer_mult_inplace_64(CudaStreamsFFI streams,
                                          int8_t **mem_ptr_void);

void cuda_negate_ciphertext_64(CudaStreamsFFI streams,
                               CudaRadixCiphertextFFI *lwe_array_out,
                               CudaRadixCiphertextFFI const *lwe_array_in,
                               uint32_t message_modulus, uint32_t carry_modulus,
                               uint32_t num_radix_blocks);

void cuda_scalar_addition_ciphertext_64_inplace(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array,
    void const *scalar_input, void const *h_scalar_input, uint32_t num_scalars,
    uint32_t message_modulus, uint32_t carry_modulus);

uint64_t scratch_cuda_logical_scalar_shift_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    SHIFT_OR_ROTATE_TYPE shift_type, bool allocate_gpu_memory);

void cuda_logical_scalar_shift_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array, uint32_t shift,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks);

uint64_t scratch_cuda_arithmetic_scalar_shift_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    SHIFT_OR_ROTATE_TYPE shift_type, bool allocate_gpu_memory);

void cuda_arithmetic_scalar_shift_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array, uint32_t shift,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks);

void cleanup_cuda_logical_scalar_shift_64_inplace(CudaStreamsFFI streams,
                                                  int8_t **mem_ptr_void);

void cleanup_cuda_arithmetic_scalar_shift_64_inplace(CudaStreamsFFI streams,
                                                     int8_t **mem_ptr_void);

uint64_t scratch_cuda_shift_and_rotate_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t num_shift_blocks, uint32_t message_modulus, uint32_t carry_modulus,
    SHIFT_OR_ROTATE_TYPE shift_type, bool is_signed,
    const CudaScalarDivisorFFI *amount_divisor_ffi, bool allocate_gpu_memory);

void cuda_shift_and_rotate_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array,
    CudaRadixCiphertextFFI const *lwe_shift, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks, const CudaScalarDivisorFFI *amount_divisor_ffi);

void cleanup_cuda_shift_and_rotate_64_inplace(CudaStreamsFFI streams,
                                              int8_t **mem_ptr_void);

uint64_t scratch_cuda_legacy_shift_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    SHIFT_OR_ROTATE_TYPE shift_type, bool is_signed, bool allocate_gpu_memory);

void cuda_legacy_shift_64_inplace_async(CudaStreamsFFI streams,
                                        CudaRadixCiphertextFFI *lwe_array,
                                        CudaRadixCiphertextFFI const *lwe_shift,
                                        int8_t *mem_ptr, void *const *bsks,
                                        void *const *ksks);

void cleanup_cuda_legacy_shift_64_inplace(CudaStreamsFFI streams,
                                          int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_comparison_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t lwe_ciphertext_count,
    uint32_t message_modulus, uint32_t carry_modulus, COMPARISON_TYPE op_type,
    bool is_signed, bool allocate_gpu_memory);

uint64_t scratch_cuda_integer_scalar_comparison_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t lwe_ciphertext_count,
    uint32_t message_modulus, uint32_t carry_modulus, COMPARISON_TYPE op_type,
    bool is_signed, bool allocate_gpu_memory);

void cuda_integer_comparison_64_async(CudaStreamsFFI streams,
                                      CudaRadixCiphertextFFI *lwe_array_out,
                                      CudaRadixCiphertextFFI const *lwe_array_1,
                                      CudaRadixCiphertextFFI const *lwe_array_2,
                                      int8_t *mem_ptr, void *const *bsks,
                                      void *const *ksks);

void cuda_integer_scalar_comparison_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_in, void const *scalar_blocks,
    void const *h_scalar_blocks, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks, uint32_t num_scalar_blocks);

void cleanup_cuda_integer_comparison_64(CudaStreamsFFI streams,
                                        int8_t **mem_ptr_void);

void cleanup_cuda_integer_scalar_comparison_64(CudaStreamsFFI streams,
                                               int8_t **mem_ptr_void);

void cuda_boolean_bitop_inplace_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_inout,
    CudaRadixCiphertextFFI const *lwe_array_2, int8_t *mem_ptr,
    void *const *bsks, void *const *ksks);

uint64_t scratch_cuda_boolean_bitop_inplace_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t lwe_ciphertext_count,
    uint32_t message_modulus, uint32_t carry_modulus, BITOP_TYPE op_type,
    bool is_unchecked, bool allocate_gpu_memory);

void cleanup_cuda_boolean_bitop_inplace_64(CudaStreamsFFI streams,
                                           int8_t **mem_ptr_void);

uint64_t scratch_cuda_boolean_bitnot_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t message_modulus,
    uint32_t carry_modulus, uint32_t lwe_ciphertext_count, bool is_unchecked,
    bool allocate_gpu_memory);

void cuda_boolean_bitnot_64_async(CudaStreamsFFI streams,
                                  CudaRadixCiphertextFFI *lwe_array,
                                  int8_t *mem_ptr, void *const *bsks,
                                  void *const *ksks);

void cleanup_cuda_boolean_bitnot_64(CudaStreamsFFI streams,
                                    int8_t **mem_ptr_void);

void cuda_bitnot_ciphertext_64(CudaStreamsFFI streams,
                               CudaRadixCiphertextFFI *radix_ciphertext,
                               uint32_t ct_message_modulus,
                               uint32_t param_message_modulus,
                               uint32_t param_carry_modulus);

uint64_t scratch_cuda_integer_bitop_inplace_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t lwe_ciphertext_count,
    uint32_t message_modulus, uint32_t carry_modulus, BITOP_TYPE op_type,
    bool allocate_gpu_memory);

uint64_t scratch_cuda_integer_scalar_bitop_inplace_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t lwe_ciphertext_count,
    uint32_t message_modulus, uint32_t carry_modulus, BITOP_TYPE op_type,
    bool allocate_gpu_memory);

void cuda_integer_bitop_inplace_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_inout,
    CudaRadixCiphertextFFI const *lwe_array_2, int8_t *mem_ptr,
    void *const *bsks, void *const *ksks);

void cuda_integer_scalar_bitop_inplace_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_inout,
    void const *clear_blocks, void const *h_clear_blocks,
    uint32_t num_clear_blocks, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_integer_bitop_inplace_64(CudaStreamsFFI streams,
                                           int8_t **mem_ptr_void);

void cleanup_cuda_integer_scalar_bitop_inplace_64(CudaStreamsFFI streams,
                                                  int8_t **mem_ptr_void);

uint64_t scratch_cuda_cmux_64_async(CudaStreamsFFI streams, int8_t **mem_ptr,
                                    CudaLweBootstrapKeyParamsFFI bsk_params,
                                    CudaLweKeyswitchKeyParamsFFI ksk_params,
                                    uint32_t lwe_ciphertext_count,
                                    uint32_t message_modulus,
                                    uint32_t carry_modulus,
                                    bool allocate_gpu_memory);

void cuda_cmux_64_async(CudaStreamsFFI streams,
                        CudaRadixCiphertextFFI *lwe_array_out,
                        CudaRadixCiphertextFFI const *lwe_condition,
                        CudaRadixCiphertextFFI const *lwe_array_true,
                        CudaRadixCiphertextFFI const *lwe_array_false,
                        int8_t *mem_ptr, void *const *bsks, void *const *ksks);

void cleanup_cuda_cmux_64(CudaStreamsFFI streams, int8_t **mem_ptr_void);

uint64_t scratch_cuda_scalar_rotate_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    SHIFT_OR_ROTATE_TYPE shift_type, bool allocate_gpu_memory);

void cuda_scalar_rotate_64_inplace_async(CudaStreamsFFI streams,
                                         CudaRadixCiphertextFFI *lwe_array,
                                         uint32_t n, int8_t *mem_ptr,
                                         void *const *bsks, void *const *ksks);

void cleanup_cuda_scalar_rotate_64_inplace(CudaStreamsFFI streams,
                                           int8_t **mem_ptr_void);

uint64_t scratch_cuda_propagate_single_carry_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, uint32_t requested_flag,
    bool allocate_gpu_memory);

uint64_t scratch_cuda_add_and_propagate_single_carry_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, uint32_t requested_flag,
    bool allocate_gpu_memory);

void cuda_propagate_single_carry_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array,
    CudaRadixCiphertextFFI *carry_out, const CudaRadixCiphertextFFI *carry_in,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks,
    uint32_t requested_flag, uint32_t uses_carry);

void cuda_add_and_propagate_single_carry_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lhs_array,
    const CudaRadixCiphertextFFI *rhs_array, CudaRadixCiphertextFFI *carry_out,
    const CudaRadixCiphertextFFI *carry_in, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks, uint32_t requested_flag, uint32_t uses_carry);

void cleanup_cuda_propagate_single_carry_64_inplace(CudaStreamsFFI streams,
                                                    int8_t **mem_ptr_void);

void cleanup_cuda_add_and_propagate_single_carry_64_inplace(
    CudaStreamsFFI streams, int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_overflowing_sub_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, uint32_t compute_overflow,
    bool allocate_gpu_memory);

void cuda_integer_overflowing_sub_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lhs_array,
    const CudaRadixCiphertextFFI *rhs_array,
    CudaRadixCiphertextFFI *overflow_block,
    const CudaRadixCiphertextFFI *input_borrow, int8_t *mem_ptr,
    void *const *bsks, void *const *ksks, uint32_t compute_overflow,
    uint32_t uses_input_borrow);

void cleanup_cuda_integer_overflowing_sub_64_inplace(CudaStreamsFFI streams,
                                                     int8_t **mem_ptr_void);

uint64_t scratch_cuda_partial_sum_ciphertexts_vec_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks_in_radix,
    uint32_t max_num_radix_in_vec, uint32_t message_modulus,
    uint32_t carry_modulus, bool reduce_degrees_for_single_carry_propagation,
    bool allocate_gpu_memory);

void cuda_partial_sum_ciphertexts_vec_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *radix_lwe_out,
    CudaRadixCiphertextFFI *radix_lwe_vec, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_partial_sum_ciphertexts_vec_64(CudaStreamsFFI streams,
                                                 int8_t **mem_ptr_void);

// Fixed-point fused multiply-add with an asymmetric right operand: the
// accumulator is lhs + rhs + rescaling blocks wide and the low columns below
// the precision threshold are skipped. The result has as many blocks as the
// left operand.
uint64_t scratch_cuda_mul_add_fixed_point_with_rescaling_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr, uint32_t lhs_blocks,
    uint32_t rhs_blocks, uint32_t rescaling, uint32_t precision,
    uint32_t message_modulus, uint32_t carry_modulus,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, bool allocate_gpu_memory);

void cuda_mul_add_fixed_point_with_rescaling_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *result,
    CudaRadixCiphertextFFI const *lhs, CudaRadixCiphertextFFI const *rhs,
    CudaRadixCiphertextFFI const *added, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_mul_add_fixed_point_with_rescaling_64(CudaStreamsFFI streams,
                                                        int8_t **mem_ptr_void);

// Low half of a square num_blocks x num_blocks product, plus up to
// max_extra_terms caller-supplied addends of the same width.
uint64_t scratch_cuda_mul_low_partial_sum_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr, uint32_t num_blocks,
    uint32_t max_extra_terms, uint32_t message_modulus, uint32_t carry_modulus,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, bool allocate_gpu_memory);

void cuda_mul_low_partial_sum_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *result,
    CudaRadixCiphertextFFI const *lhs, CudaRadixCiphertextFFI const *rhs,
    CudaRadixCiphertextFFI const *extra_terms, uint32_t num_extra_terms,
    bool propagate_carries, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_mul_low_partial_sum_64(CudaStreamsFFI streams,
                                         int8_t **mem_ptr_void);

// Goldschmidt division: quotient and remainder of two unsigned radix integers,
// computed by iterating a fixed-point reciprocal rather than by long division.
// Only 64-bit operands at 2 bits per block, 3 iterations and a 9-bit seed are
// supported - that is the shape the truncation schedule is proved for. A zero
// denominator returns an all-ones quotient and the numerator as remainder.
uint64_t scratch_cuda_goldschmidt_division_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr, uint32_t num_blocks,
    uint32_t iterations, uint32_t lut_precision, uint32_t message_modulus,
    uint32_t carry_modulus, CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, bool allocate_gpu_memory);

void cuda_goldschmidt_division_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *quotient,
    CudaRadixCiphertextFFI *remainder, CudaRadixCiphertextFFI const *numerator,
    CudaRadixCiphertextFFI const *denominator, uint32_t iterations,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks);

void cleanup_cuda_goldschmidt_division_64(CudaStreamsFFI streams,
                                          int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_scalar_mul_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, uint32_t num_scalar_bits,
    bool allocate_gpu_memory);

void cuda_integer_scalar_mul_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array,
    uint64_t const *decomposed_scalar, uint64_t const *has_at_least_one_set,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks,
    uint32_t message_modulus, uint32_t num_scalars);

void cleanup_cuda_integer_scalar_mul_64(CudaStreamsFFI streams,
                                        int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_div_rem_64_async(
    CudaStreamsFFI streams, bool is_signed, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_integer_div_rem_64_async(CudaStreamsFFI streams,
                                   CudaRadixCiphertextFFI *quotient,
                                   CudaRadixCiphertextFFI *remainder,
                                   CudaRadixCiphertextFFI const *numerator,
                                   CudaRadixCiphertextFFI const *divisor,
                                   bool is_signed, int8_t *mem_ptr,
                                   void *const *bsks, void *const *ksks);

void cleanup_cuda_integer_div_rem_64(CudaStreamsFFI streams,
                                     int8_t **mem_ptr_void);

void cuda_integer_reverse_blocks_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array);

uint64_t scratch_cuda_integer_abs_inplace_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr, bool is_signed,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_integer_abs_inplace_64_async(CudaStreamsFFI streams,
                                       CudaRadixCiphertextFFI *ct,
                                       int8_t *mem_ptr, bool is_signed,
                                       void *const *bsks, void *const *ksks);

void cleanup_cuda_integer_abs_inplace_64(CudaStreamsFFI streams,
                                         int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_are_all_comparisons_block_true_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_radix_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_integer_are_all_comparisons_block_true_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_in, int8_t *mem_ptr,
    void *const *bsks, void *const *ksks, uint32_t num_radix_blocks);

void cleanup_cuda_integer_are_all_comparisons_block_true_64(
    CudaStreamsFFI streams, int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_is_at_least_one_comparisons_block_true_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_radix_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_integer_is_at_least_one_comparisons_block_true_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_in, int8_t *mem_ptr,
    void *const *bsks, void *const *ksks, uint32_t num_radix_blocks);

void cleanup_cuda_integer_is_at_least_one_comparisons_block_true_64(
    CudaStreamsFFI streams, int8_t **mem_ptr_void);

void extend_radix_with_trivial_zero_blocks_msb_64(
    CudaRadixCiphertextFFI *output, CudaRadixCiphertextFFI const *input,
    CudaStreamsFFI streams);

void trim_radix_blocks_lsb_64(CudaRadixCiphertextFFI *output,
                              CudaRadixCiphertextFFI const *input,
                              CudaStreamsFFI streams);

void trim_radix_blocks_msb_64(CudaRadixCiphertextFFI *output,
                              CudaRadixCiphertextFFI const *input,
                              CudaStreamsFFI streams);

uint64_t scratch_cuda_apply_noise_squashing_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params, uint32_t input_glwe_dimension,
    uint32_t input_polynomial_size, CudaLweKeyswitchKeyParamsFFI ksk_params,
    uint32_t num_radix_blocks, uint32_t num_original_blocks, bool pack_by_pairs,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_apply_noise_squashing_async(
    CudaStreamsFFI streams, CudaSquashedRadixCiphertextFFI *output_radix_lwe,
    CudaRadixCiphertextFFI const *input_radix_lwe, int8_t *mem_ptr,
    void *const *ksks, void *const *bsks);

void cleanup_cuda_apply_noise_squashing(CudaStreamsFFI streams,
                                        int8_t **mem_ptr_void);

uint64_t scratch_cuda_sub_and_propagate_single_carry_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, uint32_t requested_flag,
    bool allocate_gpu_memory);

void cuda_sub_and_propagate_single_carry_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lhs_array,
    const CudaRadixCiphertextFFI *rhs_array, CudaRadixCiphertextFFI *carry_out,
    const CudaRadixCiphertextFFI *carry_in, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks, uint32_t requested_flag, uint32_t uses_carry);

void cleanup_cuda_sub_and_propagate_single_carry_64_inplace(
    CudaStreamsFFI streams, int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_unsigned_scalar_div_radix_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    const CudaScalarDivisorFFI *scalar_divisor_ffi, bool allocate_gpu_memory);

void cuda_integer_unsigned_scalar_div_radix_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *numerator_ct,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks,
    const CudaScalarDivisorFFI *scalar_divisor_ffi);

void cleanup_cuda_integer_unsigned_scalar_div_radix_64(CudaStreamsFFI streams,
                                                       int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_signed_scalar_div_radix_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    const CudaScalarDivisorFFI *scalar_divisor_ffi, bool allocate_gpu_memory);

void cuda_integer_signed_scalar_div_radix_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *numerator_ct,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks,
    const CudaScalarDivisorFFI *scalar_divisor_ffi, uint32_t numerator_bits);

void cleanup_cuda_integer_signed_scalar_div_radix_64(CudaStreamsFFI streams,
                                                     int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_unsigned_scalar_div_rem_radix_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    const CudaScalarDivisorFFI *scalar_divisor_ffi,
    uint32_t const active_bits_divisor, bool allocate_gpu_memory);

void cuda_integer_unsigned_scalar_div_rem_radix_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *quotient_ct,
    CudaRadixCiphertextFFI *remainder_ct, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks, const CudaScalarDivisorFFI *scalar_divisor_ffi,
    uint64_t const *divisor_has_at_least_one_set,
    uint64_t const *decomposed_divisor, uint32_t const num_scalars_divisor,
    void const *clear_blocks, void const *h_clear_blocks,
    uint32_t num_clear_blocks);

void cleanup_cuda_integer_unsigned_scalar_div_rem_radix_64(
    CudaStreamsFFI streams, int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_signed_scalar_div_rem_radix_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    const CudaScalarDivisorFFI *scalar_divisor_ffi,
    uint32_t const active_bits_divisor, bool allocate_gpu_memory);

void cuda_integer_signed_scalar_div_rem_radix_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *quotient_ct,
    CudaRadixCiphertextFFI *remainder_ct, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks, const CudaScalarDivisorFFI *scalar_divisor_ffi,
    uint64_t const *divisor_has_at_least_one_set,
    uint64_t const *decomposed_divisor, uint32_t const num_scalars_divisor,
    uint32_t numerator_bits);

void cleanup_cuda_integer_signed_scalar_div_rem_radix_64(CudaStreamsFFI streams,
                                                         int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_count_of_consecutive_bits_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t counter_num_blocks, uint32_t message_modulus,
    uint32_t carry_modulus, Direction direction, BitValue bit_value,
    bool allocate_gpu_memory);

void cuda_integer_count_of_consecutive_bits_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *output_ct,
    CudaRadixCiphertextFFI const *input_ct, int8_t *mem_ptr, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_integer_count_of_consecutive_bits_64(CudaStreamsFFI streams,
                                                       int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_count_bits_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t counter_num_blocks, uint32_t message_modulus,
    uint32_t carry_modulus, BitValue bit_value, bool allocate_gpu_memory);

void cuda_integer_count_bits_64_async(CudaStreamsFFI streams,
                                      CudaRadixCiphertextFFI *output_ct,
                                      CudaRadixCiphertextFFI const *input_ct,
                                      int8_t *mem_ptr, void *const *bsks,
                                      void *const *ksks);

void cleanup_cuda_integer_count_bits_64(CudaStreamsFFI streams,
                                        int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_grouped_oprf_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks_to_process,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory,
    uint64_t total_random_bits, uint32_t random_bits_per_block);

void cuda_integer_grouped_oprf_64_async(CudaStreamsFFI streams,
                                        CudaRadixCiphertextFFI *radix_lwe_out,
                                        const void *seeded_lwe_input,
                                        uint32_t num_blocks_to_process,
                                        int8_t *mem, void *const *bsks);

void cleanup_cuda_integer_grouped_oprf_64(CudaStreamsFFI streams,
                                          int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_grouped_oprf_custom_range_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks_intermediate,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory,
    uint32_t num_input_random_bits, uint32_t num_scalar_bits, bool apply_rerand,
    CudaLweKeyswitchKeyParamsFFI rerand_ksk_params, RERAND_MODE rerand_mode);

void cuda_integer_grouped_oprf_custom_range_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *radix_lwe_out,
    uint32_t num_blocks_intermediate, const void *seeded_lwe_input,
    const uint64_t *decomposed_scalar, const uint64_t *has_at_least_one_set,
    uint32_t num_scalars, uint32_t shift,
    const void *lwe_flattened_encryptions_of_zero_compact_array_in, int8_t *mem,
    void *const *bsks, void *const *compute_bsks, void *const *ksks,
    void *const *rerand_ksks);

void cleanup_cuda_integer_grouped_oprf_custom_range_64(CudaStreamsFFI streams,
                                                       int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_ilog2_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t message_modulus,
    uint32_t carry_modulus, uint32_t input_num_blocks,
    uint32_t counter_num_blocks, uint32_t num_bits_in_ciphertext,
    bool allocate_gpu_memory);

void cuda_integer_ilog2_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *output_ct,
    CudaRadixCiphertextFFI const *input_ct,
    CudaRadixCiphertextFFI const *trivial_ct_neg_n,
    CudaRadixCiphertextFFI const *trivial_ct_2,
    CudaRadixCiphertextFFI const *trivial_ct_m_minus_1_block, int8_t *mem_ptr,
    void *const *bsks, void *const *ksks);

void cleanup_cuda_integer_ilog2_64(CudaStreamsFFI streams,
                                   int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_match_value_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_matches,
    uint32_t num_input_blocks, uint32_t num_output_packed_blocks,
    uint32_t max_output_is_zero, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_match_value_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_out_result,
    CudaRadixCiphertextFFI *lwe_array_out_boolean,
    CudaRadixCiphertextFFI const *lwe_array_in_ct,
    const uint64_t *h_match_inputs, const uint64_t *h_match_outputs,
    int8_t *mem, void *const *bsks, void *const *ksks);

void cleanup_cuda_unchecked_match_value_64(CudaStreamsFFI streams,
                                           int8_t **mem_ptr_void);

uint64_t scratch_cuda_cast_to_unsigned_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_input_blocks,
    uint32_t target_num_blocks, bool input_is_signed,
    bool requires_full_propagate, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_cast_to_unsigned_64_async(CudaStreamsFFI streams,
                                    CudaRadixCiphertextFFI *output,
                                    CudaRadixCiphertextFFI *input,
                                    int8_t *mem_ptr, uint32_t target_num_blocks,
                                    bool input_is_signed, void *const *bsks,
                                    void *const *ksks);

void cleanup_cuda_cast_to_unsigned_64(CudaStreamsFFI streams,
                                      int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_match_value_or_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_matches,
    uint32_t num_input_blocks, uint32_t num_match_packed_blocks,
    uint32_t num_final_blocks, uint32_t max_output_is_zero,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_match_value_or_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array_out,
    CudaRadixCiphertextFFI const *lwe_array_in_ct,
    const uint64_t *h_match_inputs, const uint64_t *h_match_outputs,
    const uint64_t *h_or_value, int8_t *mem, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_unchecked_match_value_or_64(CudaStreamsFFI streams,
                                              int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_contains_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t message_modulus, uint32_t carry_modulus,
    bool allocate_gpu_memory);

void cuda_unchecked_contains_64_async(CudaStreamsFFI streams,
                                      CudaRadixCiphertextFFI *output,
                                      CudaRadixCiphertextFFI const *inputs,
                                      CudaRadixCiphertextFFI const *value,
                                      uint32_t num_inputs, uint32_t num_blocks,
                                      int8_t *mem, void *const *bsks,
                                      void *const *ksks);

void cleanup_cuda_unchecked_contains_64(CudaStreamsFFI streams,
                                        int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_contains_clear_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t message_modulus, uint32_t carry_modulus,
    bool allocate_gpu_memory);

void cuda_unchecked_contains_clear_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *output,
    CudaRadixCiphertextFFI const *inputs, const uint64_t *h_clear_val,
    uint32_t num_inputs, uint32_t num_blocks, int8_t *mem, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_unchecked_contains_clear_64(CudaStreamsFFI streams,
                                              int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_is_in_clears_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_clears,
    uint32_t num_blocks, uint32_t message_modulus, uint32_t carry_modulus,
    bool allocate_gpu_memory);

void cuda_unchecked_is_in_clears_64_async(CudaStreamsFFI streams,
                                          CudaRadixCiphertextFFI *output,
                                          CudaRadixCiphertextFFI const *input,
                                          const uint64_t *h_cleartexts,
                                          uint32_t num_clears,
                                          uint32_t num_blocks, int8_t *mem,
                                          void *const *bsks, void *const *ksks);

void cleanup_cuda_unchecked_is_in_clears_64(CudaStreamsFFI streams,
                                            int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_index_in_clears_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_clears,
    uint32_t num_blocks, uint32_t num_blocks_index, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_index_in_clears_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *index_ct,
    CudaRadixCiphertextFFI *match_ct, CudaRadixCiphertextFFI const *input,
    const uint64_t *h_cleartexts, uint32_t num_clears, uint32_t num_blocks,
    uint32_t num_blocks_index, int8_t *mem, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_unchecked_index_in_clears_64(CudaStreamsFFI streams,
                                               int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_first_index_in_clears_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_unique,
    uint32_t num_blocks, uint32_t num_blocks_index, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_first_index_in_clears_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *index_ct,
    CudaRadixCiphertextFFI *match_ct, CudaRadixCiphertextFFI const *input,
    const uint64_t *h_unique_values, const uint64_t *h_unique_indices,
    uint32_t num_unique, uint32_t num_blocks, uint32_t num_blocks_index,
    int8_t *mem, void *const *bsks, void *const *ksks);

void cuda_small_scalar_multiplication_integer_64_inplace_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *lwe_array, uint64_t scalar,
    const uint32_t message_modulus, const uint32_t carry_modulus);

void cleanup_cuda_unchecked_first_index_in_clears_64(CudaStreamsFFI streams,
                                                     int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_first_index_of_clear_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t num_blocks_index, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_first_index_of_clear_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *index_ct,
    CudaRadixCiphertextFFI *match_ct, CudaRadixCiphertextFFI const *inputs,
    const uint64_t *h_clear_val, uint32_t num_inputs, uint32_t num_blocks,
    uint32_t num_blocks_index, int8_t *mem, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_unchecked_first_index_of_clear_64(CudaStreamsFFI streams,
                                                    int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_first_index_of_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t num_blocks_index, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_first_index_of_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *index_ct,
    CudaRadixCiphertextFFI *match_ct, CudaRadixCiphertextFFI const *inputs,
    CudaRadixCiphertextFFI const *value, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t num_blocks_index, int8_t *mem,
    void *const *bsks, void *const *ksks);

void cleanup_cuda_unchecked_first_index_of_64(CudaStreamsFFI streams,
                                              int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_index_of_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t num_blocks_index, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_index_of_64_async(CudaStreamsFFI streams,
                                      CudaRadixCiphertextFFI *index_ct,
                                      CudaRadixCiphertextFFI *match_ct,
                                      CudaRadixCiphertextFFI const *inputs,
                                      CudaRadixCiphertextFFI const *value,
                                      uint32_t num_inputs, uint32_t num_blocks,
                                      uint32_t num_blocks_index, int8_t *mem,
                                      void *const *bsks, void *const *ksks);

void cleanup_cuda_unchecked_index_of_64(CudaStreamsFFI streams,
                                        int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_index_of_clear_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t num_blocks_index, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_unchecked_index_of_clear_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *index_ct,
    CudaRadixCiphertextFFI *match_ct, CudaRadixCiphertextFFI const *inputs,
    const uint64_t *h_clear_val, bool is_scalar_obviously_bigger,
    uint32_t num_inputs, uint32_t num_blocks, uint32_t num_blocks_index,
    int8_t *mem, void *const *bsks, void *const *ksks);

void cleanup_cuda_unchecked_index_of_clear_64(CudaStreamsFFI streams,
                                              int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_all_eq_slices_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t message_modulus, uint32_t carry_modulus,
    bool allocate_gpu_memory);

void cuda_unchecked_all_eq_slices_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *match_ct,
    CudaRadixCiphertextFFI const *lhs, CudaRadixCiphertextFFI const *rhs,
    uint32_t num_inputs, uint32_t num_blocks, int8_t *mem, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_unchecked_all_eq_slices_64(CudaStreamsFFI streams,
                                             int8_t **mem_ptr_void);

uint64_t scratch_cuda_unchecked_contains_sub_slice_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_lhs, uint32_t num_rhs,
    uint32_t num_blocks, uint32_t message_modulus, uint32_t carry_modulus,
    bool allocate_gpu_memory);

void cuda_unchecked_contains_sub_slice_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI *match_ct,
    CudaRadixCiphertextFFI const *lhs, CudaRadixCiphertextFFI const *rhs,
    uint32_t num_rhs, uint32_t num_blocks, int8_t *mem, void *const *bsks,
    void *const *ksks);

void cleanup_cuda_unchecked_contains_sub_slice_64(CudaStreamsFFI streams,
                                                  int8_t **mem_ptr_void);

uint64_t scratch_cuda_cast_to_signed_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_input_blocks,
    uint32_t target_num_blocks, uint32_t message_modulus,
    uint32_t carry_modulus, bool input_is_signed, bool allocate_gpu_memory);

void cuda_cast_to_signed_64_async(CudaStreamsFFI streams,
                                  CudaRadixCiphertextFFI *output,
                                  CudaRadixCiphertextFFI const *input,
                                  int8_t *mem, bool input_is_signed,
                                  void *const *bsks, void *const *ksks);

void cleanup_cuda_cast_to_signed_64(CudaStreamsFFI streams,
                                    int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_bitonic_shuffle_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t key_num_radix_blocks,
    uint32_t data_num_radix_blocks, uint32_t num_values,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_integer_bitonic_shuffle_64_async(CudaStreamsFFI streams,
                                           CudaRadixCiphertextFFI **keys,
                                           CudaRadixCiphertextFFI **values,
                                           uint32_t num_values, int8_t *mem_ptr,
                                           void *const *bsks,
                                           void *const *ksks);

void cleanup_cuda_integer_bitonic_shuffle_64(CudaStreamsFFI streams,
                                             int8_t **mem_ptr_void);

uint64_t scratch_cuda_integer_oprf_bitonic_shuffle_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t key_num_radix_blocks,
    uint32_t data_num_radix_blocks, uint32_t num_values,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory,
    bool apply_rerand, CudaLweKeyswitchKeyParamsFFI rerand_ksk_params,
    RERAND_MODE rerand_mode);

void cuda_integer_oprf_bitonic_shuffle_64_async(
    CudaStreamsFFI streams, CudaRadixCiphertextFFI **values,
    uint32_t num_values, const void *seeded_lwe_input, int8_t *mem_ptr,
    void *const *oprf_bsks, void *const *bsks, void *const *ksks,
    const void *lwe_flattened_encryptions_of_zero_compact_array_in,
    void *const *rerand_ksks);

void cleanup_cuda_integer_oprf_bitonic_shuffle_64(CudaStreamsFFI streams,
                                                  int8_t **mem_ptr_void);

uint64_t scratch_cuda_apply_keystream_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params,
    CudaKeystreamContributionFFI const *contributions,
    uint32_t num_contributions, uint32_t num_output_blocks,
    uint32_t message_modulus, uint32_t carry_modulus, bool allocate_gpu_memory);

void cuda_apply_keystream_64_async(CudaStreamsFFI streams,
                                   CudaRadixCiphertextFFI *output,
                                   CudaRadixCiphertextFFI const *keystream,
                                   int8_t *mem_ptr, void *const *bsks,
                                   void *const *ksks);

void cleanup_cuda_apply_keystream_64(CudaStreamsFFI streams,
                                     int8_t **mem_ptr_void);
} // extern C

#endif // CUDA_INTEGER_H
