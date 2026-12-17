#ifndef CUDA_VERIFICATION_TRACE_INPLACE_OP_CUH
#define CUDA_VERIFICATION_TRACE_INPLACE_OP_CUH

// Recording of one trace of an in-place op, shared by the entry points whose
// op writes its result in its first operand (test builds only).

#include "trace_setup.cuh"
#include "verification/trace.h"
#include <string>
#include <vector>

namespace verification {

/// @brief One operand of a traced op: its size and the metadata declared on
/// each of its blocks. The op picks its path from this metadata, never from
/// the block values, which is why a trace taken on zero inputs is valid for
/// every input within the declared degree.
struct TraceOperand {
  /// @brief Number of blocks of the operand
  uint32_t num_blocks;
  /// @brief Degree of every block. The replay draws the block values in
  /// [0, degree]
  uint64_t degree;
  /// @brief Noise level of every block
  uint64_t noise_level;
};

/// @brief Records one trace of an in-place op and writes it to path.
///
///   clear -> ALLOC operands -> BEGIN -> scratch -> op -> END -> cleanup/FREE
///
/// Every operand is an input of the BEGIN record, in the order given. The
/// first one is the output of the END record.
///
/// @tparam Scratch  Callable on (int8_t **)
/// @tparam Op       Callable on (CudaRadixCiphertextFFI *, int8_t *)
/// @tparam Cleanup  Callable on (int8_t **)
/// @param gpu       Stream, keys and key parameters the op runs with
/// @param label     Op name of the BEGIN and END records, which picks the
/// reference result at replay
/// @param operands  Operands to allocate, at least one
/// @param op_args   Public parameters of the op, written in the BEGIN record
/// @param path      File the trace is written to
/// @param scratch   Calls the scratch FFI function, which allocates mem
/// @param op        Calls the op FFI function on (cts, mem), where cts[i] is
/// the ciphertext of operands[i]
/// @param cleanup   Calls the cleanup FFI function, which frees mem
template <typename Scratch, typename Op, typename Cleanup>
void trace_inplace_op(TraceGpu &gpu, const char *label,
                      std::vector<TraceOperand> const &operands,
                      std::vector<uint64_t> const &op_args,
                      std::string const &path, Scratch scratch, Op op,
                      Cleanup cleanup) {
  PANIC_IF_FALSE(!operands.empty(),
                 "Cuda error (verification trace): an op needs an operand");
  Trace::get().clear();

  std::vector<CudaRadixCiphertextFFI> cts(operands.size());
  std::vector<CudaRadixCiphertextFFI const *> inputs;
  for (size_t i = 0; i < operands.size(); i++) {
    gpu.alloc(&cts[i], operands[i].num_blocks);
    set_meta(&cts[i], operands[i].degree, operands[i].noise_level);
    inputs.push_back(&cts[i]);
  }

  begin<uint64_t>(label, inputs, TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS,
                  op_args);

  int8_t *mem = nullptr;
  scratch(&mem);
  op(cts.data(), mem);
  cuda_synchronize_stream(gpu.stream(), gpu.gpu_index());

  end<uint64_t>(label, {&cts[0]});

  cleanup(&mem);
  for (auto &ct : cts)
    gpu.free({&ct});
  Trace::get().dump_text(path.c_str());
}

} // namespace verification

#endif // CUDA_VERIFICATION_TRACE_INPLACE_OP_CUH
