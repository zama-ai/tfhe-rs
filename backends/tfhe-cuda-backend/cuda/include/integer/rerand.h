#pragma once

#include "integer.h"

extern "C" {
// bsk_params and ksk_params are those of the compute keys that bootstrap the
// re-randomized ciphertexts, rerand_ksk_params those of the re-randomization
// keyswitch key
uint64_t
scratch_cuda_rerand_64_async(CudaStreamsFFI streams, int8_t **mem_ptr,
                             CudaLweBootstrapKeyParamsFFI bsk_params,
                             CudaLweKeyswitchKeyParamsFFI ksk_params,
                             CudaLweKeyswitchKeyParamsFFI rerand_ksk_params,
                             uint32_t lwe_ciphertext_count,
                             uint32_t message_modulus, uint32_t carry_modulus,
                             bool allocate_gpu_memory, RERAND_MODE rerand_type);

void cuda_rerand_64_async(
    CudaStreamsFFI streams, void *lwe_array,
    const void *lwe_flattened_encryptions_of_zero_compact_array_in,
    int8_t *mem_ptr, void *const *bsks, void *const *ksks,
    void *const *rerand_ksks);

void cleanup_cuda_rerand_64(CudaStreamsFFI streams, int8_t **mem_ptr_void);
}
