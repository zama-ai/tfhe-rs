#include "legacy_shift.cuh"

uint64_t scratch_cuda_legacy_shift_64_inplace_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_blocks,
    uint32_t message_modulus, uint32_t carry_modulus,
    SHIFT_OR_ROTATE_TYPE shift_type, bool is_signed, bool allocate_gpu_memory) {
  int_radix_params params(bsk_params, ksk_params, message_modulus,
                          carry_modulus);

  return scratch_cuda_legacy_shift<uint64_t>(
      CudaStreams(streams), (int_legacy_shift_buffer<uint64_t> **)mem_ptr,
      num_blocks, params, shift_type, is_signed, allocate_gpu_memory);
}

/// @brief Shifts lwe_array in place by the encrypted amount lwe_shift, by the
/// amount modulo the next power of two of the bit width (TFHE-rs 1.6 behavior).
/// @param streams Streams the computation runs on.
/// @param lwe_array Value to shift, replaced by the result.
/// @param lwe_shift Amount, with as many blocks as lwe_array.
/// @param mem_ptr Scratch buffer from
/// scratch_cuda_legacy_shift_64_inplace_async.
/// @param bsks Bootstrapping keys, one per GPU.
/// @param ksks Keyswitch keys, one per GPU.
void cuda_legacy_shift_64_inplace_async(CudaStreamsFFI streams,
                                        CudaRadixCiphertextFFI *lwe_array,
                                        CudaRadixCiphertextFFI const *lwe_shift,
                                        int8_t *mem_ptr, void *const *bsks,
                                        void *const *ksks) {
  host_legacy_shift_inplace<uint64_t>(
      CudaStreams(streams), lwe_array, lwe_shift,
      (int_legacy_shift_buffer<uint64_t> *)mem_ptr, bsks, (uint64_t **)(ksks));
}

void cleanup_cuda_legacy_shift_64_inplace(CudaStreamsFFI streams,
                                          int8_t **mem_ptr_void) {
  int_legacy_shift_buffer<uint64_t> *mem_ptr =
      (int_legacy_shift_buffer<uint64_t> *)(*mem_ptr_void);

  mem_ptr->release(CudaStreams(streams));
  delete mem_ptr;
  *mem_ptr_void = nullptr;
}
