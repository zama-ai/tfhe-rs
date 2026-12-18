// Verification trace of host_cmux, the GPU if_then_else (test builds only).
// The file compiles to nothing without VERIFICATION_TRACE.
#ifdef VERIFICATION_TRACE

#include "trace_setup.cuh"
#include "verification/trace.h"
#include "verification/trace_entry.h"
#include <string>

uint32_t cuda_verification_trace_cmux_64(const char *out_dir,
                                         uint32_t gpu_index,
                                         uint32_t num_blocks) {
  using namespace verification;
  PANIC_IF_FALSE(num_blocks > 0,
                 "Cuda error (verification trace): num_blocks must be > 0");

  TraceGpu gpu(gpu_index);
  Trace::get().clear();

  // cmux has no public parameter besides num_blocks (its predicate is fixed to
  // x == 1), so a single trace covers it:
  //
  //   clear -> ALLOC inputs -> BEGIN -> scratch -> op -> END -> cleanup/FREE
  //
  // Inputs as CudaServerKey::if_then_else passes them: both branches clean
  // (it full-propagates them first), the condition a boolean block. The output
  // starts as a trivial zero, like the Rust side's create_trivial_zero_radix.
  CudaRadixCiphertextFFI out, cond, ct_true, ct_false;
  gpu.alloc(&out, num_blocks);
  gpu.alloc(&cond, 1);
  gpu.alloc(&ct_true, num_blocks);
  gpu.alloc(&ct_false, num_blocks);
  set_meta(&ct_true, TRACE_MESSAGE_MODULUS - 1, NoiseLevel::NOMINAL);
  set_meta(&ct_false, TRACE_MESSAGE_MODULUS - 1, NoiseLevel::NOMINAL);
  set_meta(&cond, 1, NoiseLevel::NOMINAL);

  // Input order {true, false, cond}: the replay's input patterns pair input 1
  // block-wise with input 0, so both must be full radix ciphertexts.
  begin<uint64_t>("cmux", {&ct_true, &ct_false, &cond}, TRACE_MESSAGE_MODULUS,
                  TRACE_CARRY_MODULUS, {num_blocks});

  int8_t *mem = nullptr;
  scratch_cuda_cmux_64_async(gpu.streams(), &mem, gpu.bsk_params(),
                             gpu.ksk_params(), num_blocks,
                             TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS, true);
  cuda_cmux_64_async(gpu.streams(), &out, &cond, &ct_true, &ct_false, mem,
                     gpu.bsks(), gpu.ksks());
  cuda_synchronize_stream(gpu.stream(), gpu.gpu_index());

  end<uint64_t>("cmux", {&out});

  cleanup_cuda_cmux_64(gpu.streams(), &mem);
  gpu.free({&out, &cond, &ct_true, &ct_false});

  std::string path =
      std::string(out_dir) + "/cmux_b" + std::to_string(num_blocks) + ".trace";
  Trace::get().dump_text(path.c_str());
  gpu.release();
  return 1;
}

#endif // VERIFICATION_TRACE
