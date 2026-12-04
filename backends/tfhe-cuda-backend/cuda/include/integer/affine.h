#pragma once
#include "checked_arithmetic.h"
#include "device.h"
#include <cstdint>
#include <initializer_list>
#include <utility>
#include <vector>

/// @brief Rows of one affine launch (src/linearalgebra/affine.cu), built on
/// the host once and kept on the GPU.
///
/// Row r computes out[out_idx[r]] = sum_t coeff[t] * in[col[t]], where the
/// indexes count blocks of the output and input buffers given at launch time.
/// Rows are stored in compressed sparse row form: row r owns the terms
/// row_ptr[r]..row_ptr[r + 1]. The constant of every row is zero.
struct affine_rows {
  /// Host copy, also read to keep degrees and noise levels in sync
  std::vector<uint64_t> h_out_idx;
  std::vector<uint64_t> h_row_ptr = {0};
  std::vector<uint64_t> h_col;
  std::vector<uint64_t> h_coeff;

  /// Device copy: one allocation, the five arrays point into it
  uint64_t *d_data = nullptr;
  uint64_t *d_out_idx = nullptr;
  uint64_t *d_row_ptr = nullptr;
  uint64_t *d_col = nullptr;
  uint64_t *d_coeff = nullptr;
  uint64_t *d_cst = nullptr;
  bool gpu_memory_allocated = false;

  uint32_t num_rows() const { return static_cast<uint32_t>(h_out_idx.size()); }

  /// Appends the row out[out] = sum of coeff * in[col] over `terms`, given
  /// as (col, coeff) pairs.
  void add_row(uint64_t out,
               std::initializer_list<std::pair<uint64_t, uint64_t>> terms) {
    h_out_idx.push_back(out);
    for (auto const &term : terms) {
      h_col.push_back(term.first);
      h_coeff.push_back(term.second);
    }
    h_row_ptr.push_back(h_col.size());
  }

  /// Copies the rows to the GPU. Call once, after the last add_row.
  void upload(cudaStream_t stream, uint32_t gpu_index, uint64_t &size_tracker,
              bool allocate_gpu_memory) {
    gpu_memory_allocated = allocate_gpu_memory;
    // out_idx | row_ptr | col | coeff | cst
    std::vector<uint64_t> words;
    const size_t out_idx_at = words.size();
    words.insert(words.end(), h_out_idx.begin(), h_out_idx.end());
    const size_t row_ptr_at = words.size();
    words.insert(words.end(), h_row_ptr.begin(), h_row_ptr.end());
    const size_t col_at = words.size();
    words.insert(words.end(), h_col.begin(), h_col.end());
    const size_t coeff_at = words.size();
    words.insert(words.end(), h_coeff.begin(), h_coeff.end());
    const size_t cst_at = words.size();
    words.resize(words.size() + h_out_idx.size(), 0);

    const uint64_t size = safe_mul_sizeof<uint64_t>(words.size());
    d_data = static_cast<uint64_t *>(cuda_malloc_with_size_tracking_async(
        size, stream, gpu_index, size_tracker, allocate_gpu_memory));
    cuda_memcpy_with_size_tracking_async_to_gpu(
        d_data, words.data(), size, stream, gpu_index, allocate_gpu_memory);
    if (!allocate_gpu_memory)
      return;
    // `words` is freed on return: wait for the copy
    cuda_synchronize_stream(stream, gpu_index);
    d_out_idx = d_data + out_idx_at;
    d_row_ptr = d_data + row_ptr_at;
    d_col = d_data + col_at;
    d_coeff = d_data + coeff_at;
    d_cst = d_data + cst_at;
  }

  void release(cudaStream_t stream, uint32_t gpu_index) {
    cuda_drop_with_size_tracking_async(d_data, stream, gpu_index,
                                       gpu_memory_allocated);
    d_data = nullptr;
    d_out_idx = d_row_ptr = d_col = d_coeff = d_cst = nullptr;
  }
};
