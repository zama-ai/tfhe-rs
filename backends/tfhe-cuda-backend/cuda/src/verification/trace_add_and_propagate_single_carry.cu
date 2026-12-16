// Verification trace of host_add_and_propagate_single_carry (test builds
// only). The file compiles to nothing without VERIFICATION_TRACE.
#ifdef VERIFICATION_TRACE

#include "trace_setup.cuh"
#include "verification/trace.h"
#include "verification/trace_entry.h"
#include <string>
#include <vector>

namespace {

const char *flag_name(uint32_t flag) {
  switch (flag) {
  case outputFlag::FLAG_NONE:
    return "none";
  case outputFlag::FLAG_OVERFLOW:
    return "overflow";
  case outputFlag::FLAG_CARRY:
    return "carry";
  }
  return "unknown";
}

} // namespace

uint32_t cuda_verification_trace_add_and_propagate_single_carry_64(
    const char *out_dir, uint32_t gpu_index, uint32_t num_blocks) {
  using namespace verification;
  PANIC_IF_FALSE(num_blocks > 0,
                 "Cuda error (verification trace): num_blocks must be > 0");

  TraceGpu gpu(gpu_index);

  // One trace per value of the public parameters.
  //
  //   clear -> ALLOC inputs -> BEGIN -> scratch -> op -> END -> cleanup/FREE
  uint32_t written = 0;
  for (uint32_t flag : {outputFlag::FLAG_NONE, outputFlag::FLAG_OVERFLOW,
                        outputFlag::FLAG_CARRY}) {
    for (uint32_t uses_carry : {0u, 1u}) {
      Trace::get().clear();

      // The Rust side always passes valid carry_out / carry_in blocks; the op
      // only touches them when the flag / uses_carry asks for it.
      CudaRadixCiphertextFFI lhs, rhs, carry_out, carry_in;
      gpu.alloc(&lhs, num_blocks);
      gpu.alloc(&rhs, num_blocks);
      gpu.alloc(&carry_out, 1);
      gpu.alloc(&carry_in, 1);
      set_meta(&lhs, TRACE_MESSAGE_MODULUS - 1, NoiseLevel::NOMINAL);
      set_meta(&rhs, TRACE_MESSAGE_MODULUS - 1, NoiseLevel::NOMINAL);
      set_meta(&carry_in, 1, NoiseLevel::NOMINAL);

      std::vector<CudaRadixCiphertextFFI const *> inputs = {&lhs, &rhs};
      if (uses_carry)
        inputs.push_back(&carry_in);
      begin<uint64_t>("add_and_propagate_single_carry", inputs,
                      TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS,
                      {flag, uses_carry, num_blocks});

      int8_t *mem = nullptr;
      scratch_cuda_add_and_propagate_single_carry_64_inplace_async(
          gpu.streams(), &mem, gpu.bsk_params(), gpu.ksk_params(), num_blocks,
          TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS, flag, true);
      cuda_add_and_propagate_single_carry_64_inplace_async(
          gpu.streams(), &lhs, &rhs, &carry_out, &carry_in, mem, gpu.bsks(),
          gpu.ksks(), flag, uses_carry);
      cuda_synchronize_stream(gpu.stream(), gpu.gpu_index());

      std::vector<CudaRadixCiphertextFFI const *> outputs = {&lhs};
      if (flag != outputFlag::FLAG_NONE)
        outputs.push_back(&carry_out);
      end<uint64_t>("add_and_propagate_single_carry", outputs);

      cleanup_cuda_add_and_propagate_single_carry_64_inplace(gpu.streams(),
                                                             &mem);
      gpu.free({&lhs, &rhs, &carry_out, &carry_in});

      std::string path =
          std::string(out_dir) + "/add_and_propagate_single_carry_b" +
          std::to_string(num_blocks) + "_flag_" + flag_name(flag) + "_carry" +
          std::to_string(uses_carry) + ".trace";
      Trace::get().dump_text(path.c_str());
      written++;
    }
  }
  gpu.release();
  return written;
}

#endif // VERIFICATION_TRACE
