#include "rerand.cuh"

extern "C" {
uint64_t scratch_cuda_rerand_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params,
    CudaLweKeyswitchKeyParamsFFI rerand_ksk_params,
    uint32_t lwe_ciphertext_count, uint32_t message_modulus,
    uint32_t carry_modulus, bool allocate_gpu_memory, RERAND_MODE rerand_type) {
  PUSH_RANGE("scratch rerand")
  int_radix_params compute_params(bsk_params, ksk_params, message_modulus,
                                  carry_modulus);
  int_radix_params params(
      classical_pbs_params{PBS_MS_REDUCTION_T::NO_REDUCTION}, 0, 0,
      rerand_ksk_params.input_lwe_dimension,
      rerand_ksk_params.output_lwe_dimension, rerand_ksk_params.level_count,
      rerand_ksk_params.base_log, 0, 0, message_modulus, carry_modulus);

  uint64_t ret = scratch_cuda_rerand<uint64_t>(
      CudaStreams(streams),
      reinterpret_cast<int_rerand_mem<uint64_t> **>(mem_ptr),
      lwe_ciphertext_count, compute_params, params, allocate_gpu_memory,
      rerand_type);
  POP_RANGE()
  return ret;
}

/* Executes the re-randomization procedure, adding encryptions of zero to each
 * element of an array of LWE ciphertexts, then bootstrapping them with the
 * compute keys `bsks` and `ksks` and an identity lookup table. This method
 * expects the encryptions of zero to be provided as input in the format of a
 * flattened compact ciphertext list, generated using a compact public key.
 * `rerand_ksks` is only read in RERAND_WITH_KS mode.
 */
void cuda_rerand_64_async(
    CudaStreamsFFI streams, void *lwe_array,
    const void *lwe_flattened_encryptions_of_zero_compact_array_in,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks,
    void *const *rerand_ksks) {
  PUSH_RANGE("rerand")
  auto rerand_buffer = reinterpret_cast<int_rerand_mem<uint64_t> *>(mem_ptr);

  host_rerand_inplace_dispatch<uint64_t>(
      streams, static_cast<uint64_t *>(lwe_array),
      static_cast<const uint64_t *>(
          lwe_flattened_encryptions_of_zero_compact_array_in),
      reinterpret_cast<uint64_t *const *>(rerand_ksks), rerand_buffer, bsks,
      reinterpret_cast<uint64_t *const *>(ksks));
  POP_RANGE()
}

void cleanup_cuda_rerand_64(CudaStreamsFFI streams, int8_t **mem_ptr_void) {
  PUSH_RANGE("cleanup rerand")
  auto *mem_ptr = reinterpret_cast<int_rerand_mem<uint64_t> *>(*mem_ptr_void);
  mem_ptr->release(CudaStreams(streams));
  delete mem_ptr;
  *mem_ptr_void = nullptr;
  POP_RANGE()
}
}
