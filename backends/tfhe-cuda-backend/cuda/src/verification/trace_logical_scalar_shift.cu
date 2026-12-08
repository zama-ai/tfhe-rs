// Verification trace of host_logical_scalar_shift_inplace (test builds only).
// The file compiles to nothing without VERIFICATION_TRACE.
#ifdef VERIFICATION_TRACE

#include "integer/scalar_shifts.h"
#include "trace_setup.cuh"
#include "verification/trace.h"
#include "verification/trace_entry.h"
#include <string>
#include <vector>

namespace {

const char *direction_name(SHIFT_OR_ROTATE_TYPE shift_type) {
  switch (shift_type) {
  case LEFT_SHIFT:
    return "left";
  case RIGHT_SHIFT:
    return "right";
  default:
    return "unknown";
  }
}

} // namespace

uint32_t cuda_verification_trace_logical_scalar_shift_64(const char *out_dir,
                                                         uint32_t gpu_index,
                                                         uint32_t num_blocks) {
  using namespace verification;
  PANIC_IF_FALSE(num_blocks > 0,
                 "Cuda error (verification trace): num_blocks must be > 0");

  TraceGpu gpu(gpu_index);

  // Exercise:
  //   shift = 0                     -> early return, empty record stream
  //   shift = 1                     -> within-block only (rotations = 0)
  //   shift = log2(msg) = 2         -> exact block boundary (shift_within = 0)
  //   shift = 3                     -> mixed rotation + within-block
  //   shift = total_num_bits (= 64) -> overshift, result is memset_zero
  const uint32_t num_bits_in_block = 2; // log2(msg) for the 2_2 parameter set
  const uint32_t total_num_bits = num_bits_in_block * num_blocks;
  const std::vector<uint32_t> shifts = {0u, 1u, num_bits_in_block,
                                        num_bits_in_block + 1u, total_num_bits};

  //   clear -> ALLOC input -> BEGIN -> scratch -> op -> END -> cleanup/FREE
  uint32_t written = 0;
  for (auto direction : {LEFT_SHIFT, RIGHT_SHIFT}) {
    for (uint32_t shift : shifts) {
      Trace::get().clear();

      CudaRadixCiphertextFFI lwe_array;
      gpu.alloc(&lwe_array, num_blocks);
      set_meta(&lwe_array, TRACE_MESSAGE_MODULUS - 1, NoiseLevel::NOMINAL);

      std::vector<CudaRadixCiphertextFFI const *> inputs = {&lwe_array};
      begin<uint64_t>("logical_scalar_shift", inputs, TRACE_MESSAGE_MODULUS,
                      TRACE_CARRY_MODULUS,
                      {(uint64_t)direction, shift, num_blocks});

      int8_t *mem = nullptr;
      scratch_cuda_logical_scalar_shift_64_inplace_async(
          gpu.streams(), &mem, gpu.bsk_params(), gpu.ksk_params(), num_blocks,
          TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS, direction, true);
      cuda_logical_scalar_shift_64_inplace_async(
          gpu.streams(), &lwe_array, shift, mem, gpu.bsks(), gpu.ksks());
      cuda_synchronize_stream(gpu.stream(), gpu.gpu_index());

      std::vector<CudaRadixCiphertextFFI const *> outputs = {&lwe_array};
      end<uint64_t>("logical_scalar_shift", outputs);

      cleanup_cuda_logical_scalar_shift_64_inplace(gpu.streams(), &mem);
      gpu.free({&lwe_array});

      std::string path = std::string(out_dir) + "/logical_scalar_shift_b" +
                         std::to_string(num_blocks) + "_" +
                         direction_name(direction) + "_s" +
                         std::to_string(shift) + ".trace";
      Trace::get().dump_text(path.c_str());
      written++;
    }
  }

  gpu.release();
  return written;
}

#endif // VERIFICATION_TRACE
