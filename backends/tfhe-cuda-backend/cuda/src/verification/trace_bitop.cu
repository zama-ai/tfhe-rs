// Verification traces of the bitwise AND / OR / XOR, on radix ciphertexts
// (host_bitop), on boolean blocks (host_boolean_bitop) and between a radix
// ciphertext and a clear scalar (host_scalar_bitop). Test builds only: the
// file compiles to nothing without VERIFICATION_TRACE.
#ifdef VERIFICATION_TRACE

#include "trace_inplace_op.cuh"
#include "verification/trace_entry.h"
#include <string>
#include <vector>

namespace {

using namespace verification;

/// @brief Name of the op in the trace file names, the same for an op and its
/// scalar variant.
/// @param op  AND, OR, XOR or one of their scalar variants
const char *bitop_name(BITOP_TYPE op) {
  switch (op) {
  case BITOP_TYPE::BITAND:
  case BITOP_TYPE::SCALAR_BITAND:
    return "and";
  case BITOP_TYPE::BITOR:
  case BITOP_TYPE::SCALAR_BITOR:
    return "or";
  case BITOP_TYPE::BITXOR:
  case BITOP_TYPE::SCALAR_BITXOR:
    return "xor";
  default:
    return "unknown";
  }
}

/// @brief Two values of [0, 3] per block. Every pair appears once per 16
/// blocks, to check an op on every combination of two per-block inputs.
///
///   block  0  1  2  3  4  5  6  7  8 ...
///   low    0  1  2  3  0  1  2  3  0 ...
///   high   3  3  3  3  2  2  2  2  1 ...
struct AllPairs {
  /// @brief Block i holds i % 4
  std::vector<uint64_t> low;
  /// @brief Block i holds 3 - (i / 4) % 4. It starts at 3 so that the first
  /// blocks, the only ones of a short operand, are not stuck at 0
  std::vector<uint64_t> high;

  /// @param num_blocks  Length of low and of high
  explicit AllPairs(uint32_t num_blocks) : low(num_blocks), high(num_blocks) {
    for (uint32_t i = 0; i < num_blocks; i++) {
      low[i] = i % TRACE_MESSAGE_MODULUS;
      high[i] = TRACE_MESSAGE_MODULUS - 1 -
                (i / TRACE_MESSAGE_MODULUS) % TRACE_MESSAGE_MODULUS;
    }
  }
};

} // namespace

uint32_t cuda_verification_trace_bitop_64(const char *out_dir,
                                          uint32_t gpu_index,
                                          uint32_t num_blocks) {
  PANIC_IF_FALSE(num_blocks > 0,
                 "Cuda error (verification trace): num_blocks must be > 0");

  TraceGpu gpu(gpu_index);

  // host_bitop runs the same PBS whatever the input degrees. They only set
  // the output degrees it claims, which the replay checks. Two traces per op:
  //
  //   file suffix     lhs degrees   rhs degrees
  //   (none)          3             3              two encrypted operands
  //   _mixed_degrees  AllPairs low  AllPairs high  e.g. with trivial zeros
  const uint64_t max_degree = TRACE_MESSAGE_MODULUS - 1;
  const AllPairs mixed(num_blocks);
  /// @brief One row of the table above
  struct DegreePattern {
    /// @brief Appended to the trace file name, before .trace
    const char *file_suffix;
    /// @brief Degree declared on each block of the lhs and of the rhs
    std::vector<uint64_t> lhs, rhs;
  };
  const std::vector<uint64_t> full(num_blocks, max_degree);
  const DegreePattern patterns[] = {{"", full, full},
                                    {"_mixed_degrees", mixed.low, mixed.high}};

  uint32_t written = 0;
  for (BITOP_TYPE op_type :
       {BITOP_TYPE::BITAND, BITOP_TYPE::BITOR, BITOP_TYPE::BITXOR}) {
    for (auto const &pattern : patterns) {
      trace_inplace_op(
          gpu, "bitop",
          {{pattern.lhs, NoiseLevel::NOMINAL},
           {pattern.rhs, NoiseLevel::NOMINAL}},
          {(uint64_t)op_type, num_blocks},
          std::string(out_dir) + "/bitop_b" + std::to_string(num_blocks) + "_" +
              bitop_name(op_type) + pattern.file_suffix + ".trace",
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
            {{{lhs_degree}, NoiseLevel::NOMINAL},
             {{rhs_degree}, NoiseLevel::NOMINAL}},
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

uint32_t cuda_verification_trace_scalar_bitop_64(const char *out_dir,
                                                 uint32_t gpu_index,
                                                 uint32_t num_blocks) {
  PANIC_IF_FALSE(num_blocks > 0,
                 "Cuda error (verification trace): num_blocks must be > 0");

  TraceGpu gpu(gpu_index);

  // K clear blocks, the low base 4 digits of the scalar. Blocks under K get a
  // PBS whose LUT is picked by the clear block. From K up, AND zeroes them, OR
  // and XOR keep them. One trace per op and per K, here K = 6 on 8 blocks:
  //
  //   clear block   0  1  2  3  0  1          first K of AllPairs low
  //   input degree  3  3  3  3  2  2  2  2    AllPairs high
  const AllPairs pattern(num_blocks);
  auto const &clear_pattern = pattern.low;
  auto const &degrees = pattern.high;
  auto clear_pattern_bytes = safe_mul_sizeof<uint64_t>(num_blocks);
  auto *d_clear_pattern = static_cast<uint64_t *>(
      cuda_malloc_async(clear_pattern_bytes, gpu.stream(), gpu.gpu_index()));
  cuda_memcpy_async_to_gpu(d_clear_pattern, clear_pattern.data(),
                           clear_pattern_bytes, gpu.stream(), gpu.gpu_index());

  uint32_t written = 0;
  for (BITOP_TYPE op_type :
       {BITOP_TYPE::SCALAR_BITAND, BITOP_TYPE::SCALAR_BITOR,
        BITOP_TYPE::SCALAR_BITXOR}) {
    for (uint32_t num_clear_blocks = 0; num_clear_blocks <= num_blocks;
         num_clear_blocks++) {
      // The replay needs the clear blocks to compute the expected result.
      std::vector<uint64_t> op_args = {(uint64_t)op_type};
      op_args.insert(op_args.end(), clear_pattern.begin(),
                     clear_pattern.begin() + num_clear_blocks);
      trace_inplace_op(
          gpu, "scalar_bitop", {{degrees, NoiseLevel::NOMINAL}}, op_args,
          std::string(out_dir) + "/scalar_bitop_b" +
              std::to_string(num_blocks) + "_" + bitop_name(op_type) +
              "_clear" + std::to_string(num_clear_blocks) + ".trace",
          [&](int8_t **mem) {
            scratch_cuda_integer_scalar_bitop_inplace_64_async(
                gpu.streams(), mem, gpu.bsk_params(), gpu.ksk_params(),
                num_blocks, TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS, op_type,
                true);
          },
          [&](CudaRadixCiphertextFFI *cts, int8_t *mem) {
            cuda_integer_scalar_bitop_inplace_64_async(
                gpu.streams(), &cts[0], d_clear_pattern, clear_pattern.data(),
                num_clear_blocks, mem, gpu.bsks(), gpu.ksks());
          },
          [&](int8_t **mem) {
            cleanup_cuda_integer_scalar_bitop_inplace_64(gpu.streams(), mem);
          });
      written++;
    }
  }
  cuda_drop_async(d_clear_pattern, gpu.stream(), gpu.gpu_index());
  cuda_synchronize_stream(gpu.stream(), gpu.gpu_index());
  gpu.release();
  return written;
}

#endif // VERIFICATION_TRACE
