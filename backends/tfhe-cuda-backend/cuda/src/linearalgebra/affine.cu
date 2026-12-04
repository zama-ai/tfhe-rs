// Affine rows over LWE blocks: one launch computes any set of linear
// combinations of blocks.
//
// For each row r:
//   out[out_idx[r]] = sum_t coeff[t] * in[col[t]] + cst[r]
// with t in [row_ptr[r], row_ptr[r + 1]) and cst added on the body only.
// Blocks are lwe_size words long, arithmetic wraps modulo 2^64 and `cst` is
// already multiplied by delta. Rows of one launch must not write a block that
// the same launch reads.
#include "device.h"
#include "helper_profile.cuh"
#include "linear_algebra.h"
#include <cstdint>

__global__ void affine_kernel(uint64_t *__restrict__ out,
                              const uint64_t *__restrict__ out_idx,
                              const uint64_t *__restrict__ in,
                              const uint64_t *__restrict__ row_ptr,
                              const uint64_t *__restrict__ col,
                              const uint64_t *__restrict__ coeff,
                              const uint64_t *__restrict__ cst,
                              uint32_t lwe_size) {
  const uint32_t r = blockIdx.y;
  const uint32_t j = blockIdx.x * blockDim.x + threadIdx.x;
  if (j >= lwe_size)
    return;
  uint64_t acc = (j == lwe_size - 1) ? cst[r] : 0;
  for (uint64_t t = row_ptr[r]; t < row_ptr[r + 1]; t++)
    acc += coeff[t] * in[col[t] * lwe_size + j];
  out[out_idx[r] * lwe_size + j] = acc;
}

void cuda_affine_64_async(void *stream, uint32_t gpu_index, void *out,
                          void const *out_idx, void const *in,
                          void const *row_ptr, void const *col,
                          void const *coeff, void const *cst, uint32_t n_rows,
                          uint32_t lwe_size) {
  if (n_rows == 0)
    return;
  PUSH_RANGE("affine")
  cuda_set_device(gpu_index);
  const uint32_t threads = 256;
  dim3 grid(CEIL_DIV(lwe_size, threads), n_rows, 1);
  affine_kernel<<<grid, threads, 0, static_cast<cudaStream_t>(stream)>>>(
      static_cast<uint64_t *>(out), static_cast<const uint64_t *>(out_idx),
      static_cast<const uint64_t *>(in), static_cast<const uint64_t *>(row_ptr),
      static_cast<const uint64_t *>(col), static_cast<const uint64_t *>(coeff),
      static_cast<const uint64_t *>(cst), lwe_size);
  check_cuda_error(cudaGetLastError());
  POP_RANGE()
}
