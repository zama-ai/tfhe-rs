#ifndef CUDA_AFFINE_CUH
#define CUDA_AFFINE_CUH

#include "device.h"
#include "integer/affine.h"
#include "integer/integer.h"
#include "integer/integer_utilities.h"
#include "linear_algebra.h"
#include "verification/trace.h"
#include <cstdint>

/** @brief Runs one affine launch from `input` to `output` and keeps the
 * degrees and noise levels of the written blocks in sync. This is a fully
 * levelled operation and no PBS is performed.
 * @param output radix-ciphertext written by the rows; it must not overlap
 * `input`
 * @param input radix-ciphertext read by the rows
 * @param rows rows of the launch, already uploaded
 */
template <typename Torus>
__host__ void host_affine(cudaStream_t stream, uint32_t gpu_index,
                          CudaRadixCiphertextFFI *output,
                          CudaRadixCiphertextFFI const *input,
                          affine_rows const &rows,
                          const uint32_t message_modulus,
                          const uint32_t carry_modulus) {
  static_assert(sizeof(Torus) == sizeof(uint64_t),
                "the affine kernel is 64-bit only");
  if (output->lwe_dimension != input->lwe_dimension)
    PANIC("Cuda error: input and output radix ciphertexts should have the same "
          "lwe dimension")
  const size_t lwe_size = output->lwe_dimension + 1;
  auto out_begin = static_cast<Torus const *>(output->ptr);
  auto out_end = out_begin + output->num_radix_blocks * lwe_size;
  auto in_begin = static_cast<Torus const *>(input->ptr);
  auto in_end = in_begin + input->num_radix_blocks * lwe_size;
  PANIC_IF_FALSE(out_end <= in_begin || in_end <= out_begin,
                 "Cuda error: an affine launch cannot write the buffer it "
                 "reads");

  const uint32_t num_rows = rows.num_rows();
  for (uint32_t r = 0; r < num_rows; r++) {
    PANIC_IF_FALSE(rows.h_out_idx[r] < output->num_radix_blocks,
                   "Cuda error: affine row writes past the output blocks");
    for (uint64_t t = rows.h_row_ptr[r]; t < rows.h_row_ptr[r + 1]; t++)
      PANIC_IF_FALSE(rows.h_col[t] < input->num_radix_blocks,
                     "Cuda error: affine row reads past the input blocks");
  }

  cuda_affine_64_async(stream, gpu_index, output->ptr, rows.d_out_idx,
                       input->ptr, rows.d_row_ptr, rows.d_col, rows.d_coeff,
                       rows.d_cst, num_rows, static_cast<uint32_t>(lwe_size));

  for (uint32_t r = 0; r < num_rows; r++) {
    uint64_t degree = 0;
    uint64_t noise_level = 0;
    for (uint64_t t = rows.h_row_ptr[r]; t < rows.h_row_ptr[r + 1]; t++) {
      // Coefficients wrap modulo 2^64: a negative one counts for its
      // magnitude
      const auto signed_coeff = static_cast<int64_t>(rows.h_coeff[t]);
      const uint64_t magnitude =
          signed_coeff < 0 ? 0 - rows.h_coeff[t] : rows.h_coeff[t];
      degree += magnitude * input->degrees[rows.h_col[t]];
      noise_level += magnitude * input->noise_levels[rows.h_col[t]];
    }
    output->degrees[rows.h_out_idx[r]] = degree;
    output->noise_levels[rows.h_out_idx[r]] = noise_level;
    CHECK_NOISE_LEVEL(noise_level, message_modulus, carry_modulus);
  }
  VERIFICATION_TRACE_HOOK(verification::record_affine<Torus>(
      __func__, stream, gpu_index, output, input, rows.d_out_idx,
      rows.d_row_ptr, rows.d_col, rows.d_coeff, rows.d_cst, num_rows));
}

#endif // CUDA_AFFINE_CUH
