#include "pbs/programmable_bootstrap_host_driven_tbc_128.h"
#include "programmable_bootstrap_host_driven_tbc_128.cuh"
#include <cstdlib>
#include <string>

// Opt-in switch for the experimental relaxed arithmetic flavor of the 128-bit
// programmable bootstrap. Read once, on first use: the flavor is picked when
// the pbs buffer is allocated, so a process either runs the whole workload with
// it or without it. It is off unless TFHE_RS_GPU_PBS128_RELAXED is set to 1,
// which keeps the step-one/step-two flavor the default everywhere, the CI
// included, and makes the relaxed one explicit where it is being tested.
bool is_relaxed_pbs128_requested() {
  static const bool requested = []() {
    const char *env = std::getenv("TFHE_RS_GPU_PBS128_RELAXED");
    return env != nullptr && std::string(env) == "1";
  }();
  return requested;
}

uint64_t scratch_cuda_programmable_bootstrap_host_driven_tbc_128_vector_64(
    void *stream, uint32_t gpu_index,
    pbs_buffer<__uint128_t, PBS_TYPE::CLASSICAL> **buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params,
    uint32_t input_lwe_ciphertext_count, bool allocate_gpu_memory) {
#if CUDA_ARCH >= 900
  const auto max_shared_memory = cuda_get_max_shared_memory(gpu_index);
  // Hoisted out of the macro call: the commas of the template arguments would
  // be read as macro argument separators.
  const bool is_supported =
      has_support_to_cuda_programmable_bootstrap_host_driven_tbc_128<
          uint64_t, Degree<PBS128_SNS_POLYNOMIAL_SIZE>>(bsk_params,
                                                        max_shared_memory);
  // Loud rather than a silent fallback: a run that asked for the relaxed
  // flavor and quietly got the default one would report success without
  // having tested anything.
  PANIC_IF_FALSE(
      is_supported,
      "Cuda error (classical PBS128): TFHE_RS_GPU_PBS128_RELAXED asks for "
      "the relaxed arithmetic flavor of the 128-bit programmable bootstrap, "
      "which is only tuned for the noise-squashing parameters (N = %u, "
      "k = %u, l = %u) on a GPU with distributed shared memory.",
      PBS128_SNS_POLYNOMIAL_SIZE, PBS128_SNS_GLWE_DIMENSION,
      PBS128_SNS_LEVEL_COUNT);
  return scratch_programmable_bootstrap_host_driven_tbc_128<
      uint64_t, Degree<PBS128_SNS_POLYNOMIAL_SIZE>>(
      static_cast<cudaStream_t>(stream), gpu_index, buffer, bsk_params,
      input_lwe_ciphertext_count, allocate_gpu_memory);
#else
  PANIC("Cuda error (classical PBS128): TFHE_RS_GPU_PBS128_RELAXED asks for "
        "the relaxed arithmetic flavor of the 128-bit programmable "
        "bootstrap, which needs distributed shared memory, so compute "
        "capability 9.0 or above.");
#endif
}

void host_programmable_bootstrap_host_driven_tbc_128_vector_64(
    void *stream, uint32_t gpu_index, __uint128_t *lwe_array_out,
    __uint128_t const *lut_vector, uint64_t const *lwe_array_in,
    double const *bootstrapping_key,
    pbs_buffer<__uint128_t, PBS_TYPE::CLASSICAL> *buffer,
    const CudaLweBootstrapKeyParamsFFI &bsk_params, uint32_t num_samples) {
#if CUDA_ARCH >= 900
  switch (bsk_params.polynomial_size) {
  case 2048:
    host_programmable_bootstrap_host_driven_tbc_128<uint64_t, Degree<2048>>(
        static_cast<cudaStream_t>(stream), gpu_index, lwe_array_out, lut_vector,
        lwe_array_in, bootstrapping_key, buffer, bsk_params, num_samples);
    break;
  default:
    PANIC("Cuda error (classical PBS128 host-driven TBC): unsupported "
          "polynomial "
          "size. Supported N for the host-driven TBC flavor is only 2048.")
  }
#else
  PANIC("Cuda error (classical PBS128 host-driven TBC): compiled without "
        "distributed shared memory support, so the flavor is unreachable.");
#endif
}
