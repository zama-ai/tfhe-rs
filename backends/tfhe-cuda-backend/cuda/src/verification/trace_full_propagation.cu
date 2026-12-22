// Verification traces of host_full_propagate_inplace, which empties the
// carries of a radix ciphertext and brings its noise back to nominal. Test
// builds only: the file compiles to nothing without VERIFICATION_TRACE.
#ifdef VERIFICATION_TRACE

#include "trace_inplace_op.cuh"
#include "verification/trace_entry.h"
#include <string>
#include <vector>

uint32_t cuda_verification_trace_full_propagation_64(const char *out_dir,
                                                     uint32_t gpu_index,
                                                     uint32_t num_blocks) {
  using namespace verification;
  PANIC_IF_FALSE(num_blocks > 0,
                 "Cuda error (verification trace): num_blocks must be > 0");

  TraceGpu gpu(gpu_index);

  // The op picks its path from the highest degree and noise level of the
  // input. With the 2_2 parameters, one input per path:
  //
  //   degree  noise  path with 2 blocks or more        e.g. the blocks of
  //   3       1      nothing                           a clean ciphertext
  //   3       2      message extraction                a noisy one, no carry
  //   6       2      single carry propagation          a sum of 2 clean ones
  //   15      5      carry extraction, then the        a sum of 5 clean ones
  //                  single carry propagation
  //
  // With 1 block the carry has nowhere to go: the last three inputs all take
  // the message extraction. The sequential propagation is not traced, blocks
  // of less than 4 bits are needed to reach it.
  /// @brief One row of the table above
  struct InputMetadata {
    /// @brief Degree declared on every block of the input
    uint64_t degree;
    /// @brief Noise level declared on every block of the input
    uint64_t noise_level;
  };
  const InputMetadata inputs[] = {{3, 1}, {3, 2}, {6, 2}, {15, 5}};
  uint32_t written = 0;
  for (auto const &input : inputs) {
    trace_inplace_op(
        gpu, "full_propagation",
        {{std::vector<uint64_t>(num_blocks, input.degree), input.noise_level}},
        {num_blocks},
        std::string(out_dir) + "/full_propagation_b" +
            std::to_string(num_blocks) + "_deg" + std::to_string(input.degree) +
            "_noise" + std::to_string(input.noise_level) + ".trace",
        [&](int8_t **mem) {
          scratch_cuda_full_propagation_64_inplace_async(
              gpu.streams(), mem, gpu.bsk_params(), gpu.ksk_params(),
              num_blocks, TRACE_MESSAGE_MODULUS, TRACE_CARRY_MODULUS, true);
        },
        [&](CudaRadixCiphertextFFI *cts, int8_t *mem) {
          cuda_full_propagation_64_inplace_async(gpu.streams(), &cts[0], mem,
                                                 gpu.ksks(), gpu.bsks());
        },
        [&](int8_t **mem) {
          cleanup_cuda_full_propagation_64_inplace(gpu.streams(), mem);
        });
    written++;
  }
  gpu.release();
  return written;
}

#endif // VERIFICATION_TRACE
