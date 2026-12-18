// Verification traces of the bitwise AND / OR / XOR, on radix ciphertexts
// (host_bitop) and on boolean blocks (host_boolean_bitop). Test builds only:
// the file compiles to nothing without VERIFICATION_TRACE.
#ifdef VERIFICATION_TRACE

#include "trace_inplace_op.cuh"
#include "verification/trace_entry.h"
#include <string>

namespace {

using namespace verification;

/// @brief Name of the op in the trace file names.
/// @param op  AND, OR or XOR, not a scalar variant
const char *bitop_name(BITOP_TYPE op) {
  switch (op) {
  case BITOP_TYPE::BITAND:
    return "and";
  case BITOP_TYPE::BITOR:
    return "or";
  case BITOP_TYPE::BITXOR:
    return "xor";
  default:
    return "unknown";
  }
}

} // namespace

uint32_t cuda_verification_trace_bitop_64(const char *out_dir,
                                          uint32_t gpu_index,
                                          uint32_t num_blocks) {
  PANIC_IF_FALSE(num_blocks > 0,
                 "Cuda error (verification trace): num_blocks must be > 0");

  TraceGpu gpu(gpu_index);

  // Both operands clean, as CudaServerKey::bitand / bitor / bitxor pass them
  // (they full-propagate a dirty operand first). The op reads no other
  // metadata, so one trace per op type covers it.
  const TraceOperand clean = {num_blocks, TRACE_MESSAGE_MODULUS - 1,
                              NoiseLevel::NOMINAL};
  uint32_t written = 0;
  for (BITOP_TYPE op_type :
       {BITOP_TYPE::BITAND, BITOP_TYPE::BITOR, BITOP_TYPE::BITXOR}) {
    trace_inplace_op(
        gpu, "bitop", {clean, clean}, {(uint64_t)op_type, num_blocks},
        std::string(out_dir) + "/bitop_b" + std::to_string(num_blocks) + "_" +
            bitop_name(op_type) + ".trace",
        [&](int8_t **mem) {
          scratch_cuda_integer_bitop_inplace_64_async(
              gpu.streams(), mem, gpu.bsk_params(), gpu.ksk_params(),
              num_blocks, TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS, op_type,
              true);
        },
        [&](CudaRadixCiphertextFFI *cts, int8_t *mem) {
          cuda_integer_bitop_inplace_64_async(gpu.streams(), &cts[0], &cts[1],
                                              mem, gpu.bsks(), gpu.ksks());
        },
        [&](int8_t **mem) {
          cleanup_cuda_integer_bitop_inplace_64(gpu.streams(), mem);
        });
    written++;
  }
  gpu.release();
  return written;
}

uint32_t cuda_verification_trace_boolean_bitop_64(const char *out_dir,
                                                  uint32_t gpu_index) {
  TraceGpu gpu(gpu_index);

  // host_boolean_bitop picks its path from the declared degrees:
  //
  //   lhs degree  rhs degree  path
  //   0           0 or 1      copy, no PBS: lhs for AND, rhs for OR and XOR
  //   1           0           copy, no PBS: rhs for AND, lhs for OR and XOR
  //   1           1           one bivariate PBS
  //
  // A boolean block is one block of degree 0 (a trivial false) or 1, so these
  // are all the cases CudaServerKey::boolean_bitand / bitor / bitxor reach.
  // They always pass is_unchecked = false.
  //
  // A degree of 4 or more adds a message extraction before the PBS. It is not
  // traced: the op is only defined on the block values 0 and 1, and the replay
  // draws every value up to the declared degree.
  const bool is_unchecked = false;
  uint32_t written = 0;
  for (BITOP_TYPE op_type :
       {BITOP_TYPE::BITAND, BITOP_TYPE::BITOR, BITOP_TYPE::BITXOR}) {
    for (uint64_t lhs_degree : {0, 1}) {
      for (uint64_t rhs_degree : {0, 1}) {
        trace_inplace_op(
            gpu, "boolean_bitop",
            {{1, lhs_degree, NoiseLevel::NOMINAL},
             {1, rhs_degree, NoiseLevel::NOMINAL}},
            {(uint64_t)op_type, lhs_degree, rhs_degree},
            std::string(out_dir) + "/boolean_bitop_" + bitop_name(op_type) +
                "_deg" + std::to_string(lhs_degree) + "_deg" +
                std::to_string(rhs_degree) + ".trace",
            [&](int8_t **mem) {
              scratch_cuda_boolean_bitop_inplace_64_async(
                  gpu.streams(), mem, gpu.bsk_params(), gpu.ksk_params(), 1,
                  TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS, op_type,
                  is_unchecked, true);
            },
            [&](CudaRadixCiphertextFFI *cts, int8_t *mem) {
              cuda_boolean_bitop_inplace_64_async(
                  gpu.streams(), &cts[0], &cts[1], mem, gpu.bsks(), gpu.ksks());
            },
            [&](int8_t **mem) {
              cleanup_cuda_boolean_bitop_inplace_64(gpu.streams(), mem);
            });
        written++;
      }
    }
  }
  gpu.release();
  return written;
}

#endif // VERIFICATION_TRACE
