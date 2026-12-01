#ifndef ZK_UTILITIES_H
#define ZK_UTILITIES_H
#include "../integer/integer_utilities.h"
#include "checked_arithmetic.h"
#include "integer/integer.cuh"
#include <cstdint>

////////////////////////////////////
// Helper structures used in expand
template <typename Torus> struct lwe_mask {
  Torus *mask;

  lwe_mask(Torus *mask) : mask{mask} {}
};

template <typename Torus> struct compact_lwe_body {
  Torus *body;
  uint64_t monomial_degree;

  /* The monomial degree is the index of the body in its group of
   * lwe_dimension bodies. It's used to compute the rotation of the mask.
   */
  compact_lwe_body(Torus *body, const uint64_t monomial_degree)
      : body{body}, monomial_degree{monomial_degree} {}
};

// A compact LWE list has the same layout as on the CPU: one mask of
// lwe_dimension values for each group of up to lwe_dimension LWEs, then one
// body for each LWE. A list with no LWE has no mask.
inline size_t compact_lwe_list_mask_count(uint32_t lwe_dimension,
                                          uint32_t num_lwes) {
  PANIC_IF_FALSE(lwe_dimension > 0, "Cuda error: lwe_dimension must not be 0");
  return CEIL_DIV(static_cast<size_t>(num_lwes),
                  static_cast<size_t>(lwe_dimension));
}

// Number of values of a compact LWE list
inline size_t compact_lwe_list_size(uint32_t lwe_dimension, uint32_t num_lwes) {
  return compact_lwe_list_mask_count(lwe_dimension, num_lwes) * lwe_dimension +
         num_lwes;
}

template <typename Torus> struct compact_lwe_list {
  Torus *ptr;
  uint32_t lwe_dimension;
  uint32_t total_num_lwes;

  compact_lwe_list(Torus *ptr, uint32_t lwe_dimension, uint32_t total_num_lwes)
      : ptr{ptr}, lwe_dimension{lwe_dimension}, total_num_lwes{total_num_lwes} {
  }

  // Returns the mask of the index-th LWE, which is the mask of its group
  lwe_mask<Torus> get_mask(uint32_t index) {
    if (index >= total_num_lwes) {
      PANIC("index out of range in compact_lwe_list::get_mask");
    }

    return lwe_mask(
        &ptr[static_cast<size_t>(index / lwe_dimension) * lwe_dimension]);
  }

  // Returns the index-th body. The bodies come after all the masks.
  compact_lwe_body<Torus> get_body(uint32_t index) {
    if (index >= total_num_lwes) {
      PANIC("index out of range in compact_lwe_list::get_body");
    }

    auto first_body =
        compact_lwe_list_mask_count(lwe_dimension, total_num_lwes) *
        lwe_dimension;
    return compact_lwe_body(&ptr[first_body + index],
                            static_cast<uint64_t>(index % lwe_dimension));
  }
};

template <typename Torus> struct flattened_compact_lwe_lists {
  Torus *d_ptr;
  Torus **ptr_array_to_d_compact_list;
  const uint32_t *h_num_lwes_per_compact_list;
  uint32_t num_compact_lists;
  uint32_t lwe_dimension;
  uint32_t total_num_lwes;

  flattened_compact_lwe_lists(Torus *d_ptr,
                              const uint32_t *h_num_lwes_per_compact_list,
                              uint32_t num_compact_lists,
                              uint32_t lwe_dimension)
      : d_ptr(d_ptr), h_num_lwes_per_compact_list(h_num_lwes_per_compact_list),
        num_compact_lists(num_compact_lists), lwe_dimension(lwe_dimension) {
    ptr_array_to_d_compact_list = static_cast<Torus **>(
        malloc(safe_mul_sizeof<Torus *>(num_compact_lists)));
    total_num_lwes = 0;
    auto curr_list = d_ptr;
    for (auto i = 0; i < num_compact_lists; ++i) {
      total_num_lwes += h_num_lwes_per_compact_list[i];
      ptr_array_to_d_compact_list[i] = curr_list;
      curr_list +=
          compact_lwe_list_size(lwe_dimension, h_num_lwes_per_compact_list[i]);
    }
  }

  compact_lwe_list<Torus> get_device_compact_list(uint32_t compact_list_index) {
    if (compact_list_index >= num_compact_lists) {
      PANIC("index out of range in flattened_compact_lwe_lists::get");
    }

    return compact_lwe_list(ptr_array_to_d_compact_list[compact_list_index],
                            lwe_dimension,
                            h_num_lwes_per_compact_list[compact_list_index]);
  }

  // nosemgrep: release-missing-cuda-synchronize
  void release() { free(ptr_array_to_d_compact_list); }
};

/*
 * A expand_job tells the expand kernel exactly which input mask and body to use
 * and what rotation to apply
 */
template <typename Torus> struct expand_job {
  lwe_mask<Torus> mask_to_use;
  compact_lwe_body<Torus> body_to_use;

  expand_job(lwe_mask<Torus> mask_to_use, compact_lwe_body<Torus> body_to_use)
      : mask_to_use{mask_to_use}, body_to_use{body_to_use} {}
};

////////////////////////////////////

template <typename Torus> struct zk_expand_mem {
  int_radix_params computing_params;
  int_radix_params casting_params;
  KS_TYPE casting_key_type;
  uint32_t num_lwes;
  uint32_t num_compact_lists;

  int_radix_lut<Torus> *message_and_carry_extract_luts = nullptr;
  int_radix_lut<Torus> *identity_lut = nullptr;

  Torus *tmp_expanded_lwes = nullptr;
  Torus *tmp_ksed_small_to_big_expanded_lwes = nullptr;

  bool gpu_memory_allocated;

  uint32_t *num_lwes_per_compact_list;
  expand_job<Torus> *d_expand_jobs;
  expand_job<Torus> *h_expand_jobs;

  EXPAND_KIND expand_kind;

  zk_expand_mem(CudaStreams streams, int_radix_params computing_params,
                int_radix_params casting_params, KS_TYPE casting_key_type,
                const uint32_t *num_lwes_per_compact_list,
                const bool *is_boolean_array,
                const uint32_t is_boolean_array_len, uint32_t num_compact_lists,
                bool allocate_gpu_memory, uint64_t &size_tracker,
                EXPAND_KIND expand_kind_in)
      : computing_params(computing_params), casting_params(casting_params),
        num_compact_lists(num_compact_lists),
        casting_key_type(casting_key_type), expand_kind(expand_kind_in) {
    gpu_memory_allocated = allocate_gpu_memory;

    // We copy num_lwes_per_compact_list so we get protection against
    // num_lwes_per_compact_list being freed while this buffer is still in use
    this->num_lwes_per_compact_list =
        (uint32_t *)malloc(safe_mul_sizeof<uint32_t>(num_compact_lists));
    memcpy(this->num_lwes_per_compact_list, num_lwes_per_compact_list,
           safe_mul_sizeof<uint32_t>(num_compact_lists));

    num_lwes = 0;
    for (int i = 0; i < num_compact_lists; i++) {
      num_lwes += this->num_lwes_per_compact_list[i];
    }

    if (computing_params.carry_modulus != computing_params.message_modulus &&
        expand_kind == EXPAND_KIND::CASTING) {
      PANIC("GPU backend requires carry_modulus equal to message_modulus")
    }

    d_expand_jobs =
        static_cast<expand_job<Torus> *>(cuda_malloc_with_size_tracking_async(
            safe_mul_sizeof<expand_job<Torus>>(num_lwes), streams.stream(0),
            streams.gpu_index(0), size_tracker, allocate_gpu_memory));

    h_expand_jobs = static_cast<expand_job<Torus> *>(
        malloc(safe_mul_sizeof<expand_job<Torus>>(num_lwes)));

    // NO_CASTING expands directly into the output buffer — no LUTs, no PBS,
    // no intermediate buffers needed.
    if (expand_kind != EXPAND_KIND::NO_CASTING) {
      /** In case the casting key casts from BIG to SMALL key we run a single KS
      to expand using the casting key as ksk. Otherwise, in case the casting key
      casts from SMALL to BIG key, we first keyswitch from SMALL to BIG using
      the casting key as ksk, then we keyswitch from BIG to SMALL using the
      computing ksk, and lastly we apply the PBS. The output is always on the
      BIG key.
      **/
      auto params = casting_params;
      if (casting_key_type == SMALL_TO_BIG) {
        params = computing_params;
      }

      // We always pack two LWEs (message and carry parts per LWE)
      auto num_packed_msgs = 2;

      // Adjust indexes to permute the output and access the correct LUT.
      //
      // The loop below fills h_indexes_in and h_indexes_out so that the output
      // is ordered as: msg_extract(LWE_0), carry_extract(LWE_0),
      // msg_extract(LWE_1), carry_extract(LWE_1), ...
      //
      // With 4 LWEs the arrays look like:
      //   h_indexes_in  = {0, 1, 2, 3, 0, 1, 2, 3}  (each LWE read twice)
      //   h_lut_indexes = {0, 0, 0, 0, 1, 1, 1, 1}  (msg LUT then carry LUT)
      //   h_indexes_out = {0, 2, 4, 6, 1, 3, 5, 7}  (interleaved output)
      //
      // If an LWE contains a boolean its LUT index is shifted by
      // num_packed_msgs to use the sanitization LUT (output clamped to {0, 1}).
      auto h_indexes_in = static_cast<Torus *>(
          malloc(safe_mul_sizeof<Torus>(num_packed_msgs, num_lwes)));
      auto h_indexes_out = static_cast<Torus *>(
          malloc(safe_mul_sizeof<Torus>(num_packed_msgs, num_lwes)));

      auto offset = 0;
      for (int k = 0; k < num_compact_lists; k++) {
        auto num_lwes_in_kth = this->num_lwes_per_compact_list[k];
        for (int i = 0; i < num_packed_msgs * num_lwes_in_kth; i++) {
          auto lwe_index = i + num_packed_msgs * offset;
          auto lwe_index_in_list = i % num_lwes_in_kth;
          PANIC_IF_FALSE(lwe_index < num_packed_msgs * num_lwes,
                         "Cuda error: index %d is beyond the max value %d",
                         lwe_index, num_packed_msgs * num_lwes);
          h_indexes_in[lwe_index] = lwe_index_in_list + offset;
          h_indexes_out[lwe_index] =
              num_packed_msgs * h_indexes_in[lwe_index] + i / num_lwes_in_kth;
          PANIC_IF_FALSE(h_indexes_in[lwe_index] < num_packed_msgs * num_lwes,
                         "Cuda error: index %lu is beyond the max value %lu",
                         (unsigned long)h_indexes_in[lwe_index],
                         (unsigned long)(num_packed_msgs * num_lwes));
          PANIC_IF_FALSE(h_indexes_out[lwe_index] < num_packed_msgs * num_lwes,
                         "Cuda error: index %lu is beyond the max value %lu",
                         (unsigned long)h_indexes_out[lwe_index],
                         (unsigned long)(num_packed_msgs * num_lwes));
          // is_boolean_array tells us which input is a boolean and thus the
          // related output needs boolean sanitization. It naturally has
          // total_blocks entries, but h_indexes_out reaches
          // message_modulus * ceil(total_blocks/2) - 1. When total_blocks is
          // odd, the ceiling causes out-of-bounds access. Reading garbage
          // "true" would set h_lut_indexes to an invalid index pointing to
          // uninitialized memory instead of a real LUT. Rust pads
          // is_boolean_array with FALSE to match.
          PANIC_IF_FALSE(h_indexes_out[lwe_index] < is_boolean_array_len,
                         "Cuda error: index %lu for is_boolean_array is out of "
                         "bounds (len is %lu)",
                         (unsigned long)h_indexes_out[lwe_index],
                         (unsigned long)is_boolean_array_len);
        }
        offset += num_lwes_in_kth;
      }

      auto active_streams =
          streams.active_gpu_subset(2 * num_lwes, params.pbs_type());

      // SANITY_CHECK uses identity_lut (skipping the full message/carry
      // extraction LUT and the SMALL_TO_BIG intermediate buffer).
      if (expand_kind == EXPAND_KIND::SANITY_CHECK) {
        identity_lut =
            new int_radix_lut<Torus>(streams, casting_params, 1, 2 * num_lwes,
                                     allocate_gpu_memory, size_tracker);

        auto identity_lut_f = [](Torus x) -> Torus { return x; };
        identity_lut->generate_and_broadcast_lut(streams, {0}, {identity_lut_f},
                                                 LUT_0_FOR_ALL_BLOCKS);
        identity_lut->set_lwe_indexes(streams.stream(0), streams.gpu_index(0),
                                      h_indexes_in, h_indexes_out);
        identity_lut->allocate_lwe_vector_for_non_trivial_indexes(
            active_streams, 2 * num_lwes, size_tracker, allocate_gpu_memory);
      } else {
        // We are always packing two LWEs. We just need to be sure we have
        // enough space in the carry part to store a message of the same size
        // as is in the message part.
        if (params.carry_modulus < params.message_modulus)
          PANIC("Carry modulus must be at least as large as message modulus");

        message_and_carry_extract_luts =
            new int_radix_lut<Torus>(streams, params, 4, 2 * num_lwes,
                                     allocate_gpu_memory, size_tracker);
        message_and_carry_extract_luts->set_lwe_indexes(
            streams.stream(0), streams.gpu_index(0), h_indexes_in,
            h_indexes_out);

        auto message_extract_lut_f = [casting_params](Torus x) -> Torus {
          return x % casting_params.message_modulus;
        };
        auto carry_extract_lut_f = [casting_params](Torus x) -> Torus {
          return (x / casting_params.message_modulus) %
                 casting_params.message_modulus;
        };
        auto sanitize_bool_f = [](Torus x) -> Torus { return x == 0 ? 0 : 1; };
        auto message_extract_and_sanitize_bool_lut_f =
            [message_extract_lut_f, sanitize_bool_f](Torus x) -> Torus {
          return sanitize_bool_f(message_extract_lut_f(x));
        };
        auto carry_extract_and_sanitize_bool_lut_f =
            [carry_extract_lut_f, sanitize_bool_f](Torus x) -> Torus {
          return sanitize_bool_f(carry_extract_lut_f(x));
        };

        auto h_lut_indexes = static_cast<Torus *>(
            malloc(safe_mul_sizeof<Torus>(num_packed_msgs, num_lwes)));

        auto index_gen = [num_compact_lists,
                          num_lwes_per_compact_list =
                              this->num_lwes_per_compact_list,
                          num_packed_msgs, is_boolean_array,
                          h_indexes_out](Torus *h_lut_indexes, uint32_t) {
          auto offset = 0;
          for (int k = 0; k < num_compact_lists; k++) {
            auto num_lwes_in_kth = num_lwes_per_compact_list[k];
            for (int i = 0; i < num_packed_msgs * num_lwes_in_kth; i++) {
              auto lwe_index = i + num_packed_msgs * offset;
              auto boolean_offset = is_boolean_array[h_indexes_out[lwe_index]]
                                        ? num_packed_msgs
                                        : 0;
              h_lut_indexes[lwe_index] = i / num_lwes_in_kth + boolean_offset;
            }
            offset += num_lwes_in_kth;
          }
        };

        message_and_carry_extract_luts->generate_and_broadcast_lut(
            active_streams, {0, 1, 2, 3},
            {message_extract_lut_f, carry_extract_lut_f,
             message_extract_and_sanitize_bool_lut_f,
             carry_extract_and_sanitize_bool_lut_f},
            index_gen, true, {}, h_lut_indexes);
        message_and_carry_extract_luts
            ->allocate_lwe_vector_for_non_trivial_indexes(
                active_streams, 2 * num_lwes, size_tracker,
                allocate_gpu_memory);
        free(h_lut_indexes);

        // SANITY_CHECK panics on SMALL_TO_BIG, so this buffer is only needed
        // on the full casting path with a SMALL_TO_BIG casting key.
        if (casting_key_type == SMALL_TO_BIG) {
          tmp_ksed_small_to_big_expanded_lwes =
              (Torus *)cuda_malloc_with_size_tracking_async(
                  safe_mul_sizeof<Torus>(num_lwes,
                                         casting_params.big_lwe_dimension + 1),
                  streams.stream(0), streams.gpu_index(0), size_tracker,
                  allocate_gpu_memory);
        }
      }

      // The expanded LWEs will always be on the casting key format
      tmp_expanded_lwes = (Torus *)cuda_malloc_with_size_tracking_async(
          safe_mul_sizeof<Torus>(num_lwes,
                                 casting_params.big_lwe_dimension + 1),
          streams.stream(0), streams.gpu_index(0), size_tracker,
          allocate_gpu_memory);

      free(h_indexes_in);
      free(h_indexes_out);
    }

    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
  }

  void release(CudaStreams streams) {
    if (expand_kind != EXPAND_KIND::NO_CASTING) {
      if (expand_kind == EXPAND_KIND::SANITY_CHECK) {
        identity_lut->release(streams);
        delete identity_lut;
      } else {
        message_and_carry_extract_luts->release(streams);
        delete message_and_carry_extract_luts;
        cuda_drop_with_size_tracking_async(
            tmp_ksed_small_to_big_expanded_lwes, streams.stream(0),
            streams.gpu_index(0), gpu_memory_allocated);
      }
      cuda_drop_with_size_tracking_async(tmp_expanded_lwes, streams.stream(0),
                                         streams.gpu_index(0),
                                         gpu_memory_allocated);
    }

    cuda_drop_with_size_tracking_async(d_expand_jobs, streams.stream(0),
                                       streams.gpu_index(0),
                                       gpu_memory_allocated);
    cuda_synchronize_stream(streams.stream(0), streams.gpu_index(0));
    free(num_lwes_per_compact_list);
    free(h_expand_jobs);
  }
};

#endif // ZK_UTILITIES_H
