#include "integer/vector_find.cuh"

uint64_t scratch_cuda_unchecked_contains_64_async(
    CudaStreamsFFI streams, int8_t **mem_ptr,
    CudaLweBootstrapKeyParamsFFI bsk_params,
    CudaLweKeyswitchKeyParamsFFI ksk_params, uint32_t num_inputs,
    uint32_t num_blocks, uint32_t message_modulus, uint32_t carry_modulus,
    bool allocate_gpu_memory) {
  int_radix_params params(bsk_params, ksk_params, message_modulus,
                          carry_modulus);

  return scratch_cuda_unchecked_contains<uint64_t>(
      CudaStreams(streams), (int_unchecked_contains_buffer<uint64_t> **)mem_ptr,
      params, num_inputs, num_blocks, allocate_gpu_memory);
}

void cuda_unchecked_contains_64_async(CudaStreamsFFI streams,
                                      CudaRadixCiphertextFFI *output,
                                      CudaRadixCiphertextFFI const *inputs,
                                      CudaRadixCiphertextFFI const *value,
                                      uint32_t num_inputs, uint32_t num_blocks,
                                      int8_t *mem, void *const *bsks,
                                      void *const *ksks) {
  PANIC_IF_FALSE(output != inputs,
                 "Output and first input pointers must be different for "
                 "out-of-place operations");
  PANIC_IF_FALSE(output != value,
                 "Output and second input pointers must be different for "
                 "out-of-place operations");

  host_unchecked_contains<uint64_t>(
      CudaStreams(streams), output, inputs, value, num_inputs, num_blocks,
      (int_unchecked_contains_buffer<uint64_t> *)mem, bsks,
      (uint64_t *const *)ksks);
}

void cleanup_cuda_unchecked_contains_64(CudaStreamsFFI streams,
                                        int8_t **mem_ptr_void) {
  int_unchecked_contains_buffer<uint64_t> *mem_ptr =
      (int_unchecked_contains_buffer<uint64_t> *)(*mem_ptr_void);

  mem_ptr->release(CudaStreams(streams));

  delete mem_ptr;
  *mem_ptr_void = nullptr;
}
