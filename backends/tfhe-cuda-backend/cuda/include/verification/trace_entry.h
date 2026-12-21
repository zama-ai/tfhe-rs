#ifndef CUDA_VERIFICATION_TRACE_ENTRY_H
#define CUDA_VERIFICATION_TRACE_ENTRY_H

// Entry points recording verification traces of integer ops (test builds
// only, see verification/trace.h). Each one runs the op through its FFI
// functions (scratch, op, cleanup) for every value of its public parameters
// and writes one text trace per configuration.

#include <stdint.h>

extern "C" {

/// @brief Records host_add_and_propagate_single_carry on num_blocks blocks
/// with the GPU default 2_2 parameters, for requested_flag in {NONE, OVERFLOW,
/// CARRY} x uses_carry in {0, 1}: six traces written to
/// out_dir/add_and_propagate_single_carry_b<n>_flag_<f>_carry<c>.trace.
///
/// Keys and inputs are zero: the recorded algorithm does not depend on data.
///
/// @return the number of traces written
uint32_t cuda_verification_trace_add_and_propagate_single_carry_64(
    const char *out_dir, uint32_t gpu_index, uint32_t num_blocks);

/// @brief Records host_cmux (the GPU if_then_else) on num_blocks blocks with
/// the GPU default 2_2 parameters: one trace written to
/// out_dir/cmux_b<n>.trace (cmux has no other public parameter).
///
/// Keys and inputs are zero: the recorded algorithm does not depend on data.
///
/// @return the number of traces written
uint32_t cuda_verification_trace_cmux_64(const char *out_dir,
                                         uint32_t gpu_index,
                                         uint32_t num_blocks);

/// @brief Records host_bitop, the bitwise op of two radix ciphertexts, with
/// the GPU default 2_2 parameters, for op in {AND, OR, XOR} x two declarations
/// of the input degrees: six traces. The op claims its output degrees from the
/// input ones, and the replay checks that claim.
///
///   out_dir/bitop_b<n>_<op>.trace                degree 3 on every block
///   out_dir/bitop_b<n>_<op>_mixed_degrees.trace  every (lhs, rhs) degree pair
///                                                of [0, 3] x [0, 3], once per
///                                                16 blocks
///
/// Keys and inputs are zero: the recorded algorithm does not depend on data.
///
/// @param out_dir     Existing directory the traces are written to
/// @param num_blocks  Blocks of each operand
/// @return the number of traces written
uint32_t cuda_verification_trace_bitop_64(const char *out_dir,
                                          uint32_t gpu_index,
                                          uint32_t num_blocks);

/// @brief Records host_boolean_bitop, the bitwise op of two boolean blocks,
/// with the GPU default 2_2 parameters, for op in {AND, OR, XOR} x lhs degree
/// in {0, 1} x rhs degree in {0, 1}: twelve traces written to
/// out_dir/boolean_bitop_<op>_deg<l>_deg<r>.trace. The degrees are public
/// parameters here because the op skips its PBS when one of them is 0.
///
/// Keys and inputs are zero: the recorded algorithm does not depend on data.
///
/// @param out_dir  Existing directory the traces are written to
/// @return the number of traces written
uint32_t cuda_verification_trace_boolean_bitop_64(const char *out_dir,
                                                  uint32_t gpu_index);

/// @brief Records host_scalar_bitop (ciphertext op clear scalar, 2_2
/// parameters) for op in {AND, OR, XOR} x k in [0, num_blocks] clear blocks,
/// which pick the LUTs: out_dir/scalar_bitop_b<n>_<op>_clear<k>.trace.
/// @param out_dir     Existing directory the traces are written to
/// @param num_blocks  Blocks of the ciphertext
/// @return the number of traces written
uint32_t cuda_verification_trace_scalar_bitop_64(const char *out_dir,
                                                 uint32_t gpu_index,
                                                 uint32_t num_blocks);

/// @brief Records host_full_propagate_inplace on num_blocks blocks with the
/// GPU default 2_2 parameters, for (degree, noise level) of the input blocks
/// in {(3, 1), (3, 2), (6, 2), (15, 5)}: four traces written to
/// out_dir/full_propagation_b<n>_deg<d>_noise<l>.trace. The op picks its path
/// from this metadata, each pair takes a different one.
///
/// Keys and inputs are zero: the recorded algorithm does not depend on data.
///
/// @param out_dir     Existing directory the traces are written to
/// @param num_blocks  Blocks of the ciphertext
/// @return the number of traces written
uint32_t cuda_verification_trace_full_propagation_64(const char *out_dir,
                                                     uint32_t gpu_index,
                                                     uint32_t num_blocks);
}

#endif // CUDA_VERIFICATION_TRACE_ENTRY_H
