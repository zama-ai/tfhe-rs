#ifndef CUDA_VERIFICATION_TRACE_SETUP_CUH
#define CUDA_VERIFICATION_TRACE_SETUP_CUH

// Setup shared by the verification trace entry points (test builds only): the
// GPU default 2_2 parameters, a stream and zero keys. Keys are zero because
// the recorded algorithms do not depend on data.

#include "checked_arithmetic.h"
#include "device.h"
#include "integer/integer.h"
#include "integer/integer_utilities.h"
#include "integer/radix_ciphertext.cuh"
#include "pbs/pbs_enums.h"
#include "pbs/pbs_utilities.h"
#include <initializer_list>

namespace verification {

// GPU default 2_2 parameter set (PARAM_MESSAGE_2_CARRY_2_KS_PBS):
// V1_9_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.
constexpr uint32_t TRACE_MESSAGE_MODULUS = 4;
constexpr uint32_t TRACE_CARRY_MODULUS = 4;
constexpr uint32_t TRACE_SMALL_LWE_DIMENSION = 918;
constexpr uint32_t TRACE_GLWE_DIMENSION = 1;
constexpr uint32_t TRACE_POLYNOMIAL_SIZE = 2048;
constexpr uint32_t TRACE_BIG_LWE_DIMENSION =
    TRACE_GLWE_DIMENSION * TRACE_POLYNOMIAL_SIZE;
constexpr uint32_t TRACE_PBS_BASE_LOG = 23;
constexpr uint32_t TRACE_PBS_LEVEL = 1;
constexpr uint32_t TRACE_KS_BASE_LOG = 4;
constexpr uint32_t TRACE_KS_LEVEL = 4;

/// One stream on one GPU, the 2_2 key parameters and zero keys. Call release()
/// before destruction. The constructor, alloc(), free() and release()
/// synchronize the stream before returning. Not copyable: `_streams` points
/// into the arrays below.
/// Entry points read the state through the accessors only, so just release()
/// can null the keys and the stream.
class TraceGpu {
public:
  explicit TraceGpu(uint32_t gpu)
      : _gpu_index(gpu),
        _bsk_params(make_bsk_params_ffi(
            TRACE_SMALL_LWE_DIMENSION, TRACE_GLWE_DIMENSION,
            TRACE_POLYNOMIAL_SIZE, TRACE_PBS_BASE_LOG, TRACE_PBS_LEVEL,
            classical_pbs_params{PBS_MS_REDUCTION_T::CENTERED})) {
    // One stream on `gpu`, viewed as a one-GPU CudaStreamsFFI that points
    // into _stream_array and _gpu_array.
    _stream = cuda_create_stream(gpu);
    _stream_array[0] = _stream;
    _gpu_array[0] = gpu;
    _streams.streams = _stream_array;
    _streams.gpu_indexes = _gpu_array;
    _streams.gpu_count = 1;

    // The keyswitch goes from the big LWE dimension down to the small one.
    _ksk_params.input_lwe_dimension = TRACE_BIG_LWE_DIMENSION;
    _ksk_params.output_lwe_dimension = TRACE_SMALL_LWE_DIMENSION;
    _ksk_params.base_log = TRACE_KS_BASE_LOG;
    _ksk_params.level_count = TRACE_KS_LEVEL;

    // Zero keys in the device layouts the kernels expect (classical Fourier
    // BSK: n * l * (k+1)^2 * N doubles, i.e. N/2 complex per polynomial; KSK:
    // l * (n_small+1) * n_big words). All-zero bits are 0.0 in every layout.
    size_t bsk_words = safe_mul(
        (size_t)TRACE_SMALL_LWE_DIMENSION, (size_t)TRACE_PBS_LEVEL,
        (size_t)(TRACE_GLWE_DIMENSION + 1), (size_t)(TRACE_GLWE_DIMENSION + 1),
        (size_t)TRACE_POLYNOMIAL_SIZE);
    size_t ksk_words = safe_mul((size_t)TRACE_KS_LEVEL,
                                (size_t)(TRACE_SMALL_LWE_DIMENSION + 1),
                                (size_t)TRACE_BIG_LWE_DIMENSION);
    _bsks[0] = zero_device_array(bsk_words);
    _ksks[0] = zero_device_array(ksk_words);
    cuda_synchronize_stream(_stream, _gpu_index);
  }

  // GPU resources are freed by release(), never here: a destructor may run
  // after the CUDA driver has shut down.
  ~TraceGpu() {
    GPU_ASSERT(_bsks[0] == nullptr && _ksks[0] == nullptr && _stream == nullptr,
               "TraceGpu: must call release before destruction");
  }

  TraceGpu(TraceGpu const &) = delete;
  TraceGpu &operator=(TraceGpu const &) = delete;

  // Read-only views for the FFI calls of the entry points.
  uint32_t gpu_index() const { return _gpu_index; }
  cudaStream_t stream() const { return _stream; }
  CudaStreamsFFI streams() const { return _streams; }
  CudaLweBootstrapKeyParamsFFI const &bsk_params() const { return _bsk_params; }
  CudaLweKeyswitchKeyParamsFFI const &ksk_params() const { return _ksk_params; }
  void *const *bsks() const { return _bsks; }
  void *const *ksks() const { return _ksks; }

  /// New radix ciphertext of `num_blocks` zero blocks (recorded as ALLOC).
  /// Synchronizes the stream.
  void alloc(CudaRadixCiphertextFFI *ct, uint32_t num_blocks) {
    uint64_t size_tracker = 0;
    create_zero_radix_ciphertext_async<uint64_t>(
        _stream, _gpu_index, ct, num_blocks, TRACE_BIG_LWE_DIMENSION,
        size_tracker, true);
    cuda_synchronize_stream(_stream, _gpu_index);
  }

  /// Frees radix ciphertexts from alloc() (recorded as FREE). Synchronizes
  /// the stream.
  void free(std::initializer_list<CudaRadixCiphertextFFI *> cts) {
    for (auto *ct : cts)
      release_radix_ciphertext_async(_stream, _gpu_index, ct, true);
    cuda_synchronize_stream(_stream, _gpu_index);
  }

  /// Frees the zero keys and destroys the stream, then nulls them so the
  /// destructor can check that this ran.
  void release() {
    CudaStreams view(_streams);
    cuda_drop_async(_bsks[0], view.stream(0), view.gpu_index(0));
    cuda_drop_async(_ksks[0], view.stream(0), view.gpu_index(0));
    cuda_synchronize_stream(view.stream(0), view.gpu_index(0));
    cuda_destroy_stream(_stream, _gpu_index);
    _bsks[0] = nullptr;
    _ksks[0] = nullptr;
    _stream = nullptr;
    _stream_array[0] = nullptr;
  }

private:
  uint32_t _gpu_index{};
  cudaStream_t _stream{};
  void *_stream_array[1]{};
  uint32_t _gpu_array[1]{};
  CudaStreamsFFI _streams{};
  CudaLweBootstrapKeyParamsFFI _bsk_params{};
  CudaLweKeyswitchKeyParamsFFI _ksk_params{};
  void *_bsks[1]{};
  void *_ksks[1]{};

  // Zero-filled device buffer of `count` u64.
  void *zero_device_array(size_t count) {
    auto size = safe_mul_sizeof<uint64_t>(count);
    auto *ptr = cuda_malloc_async(size, _stream, _gpu_index);
    cuda_memset_async(ptr, 0, size, _stream, _gpu_index);
    return ptr;
  }
};

/// Input metadata: what the Rust side declares for these blocks (e.g. degree
/// message_modulus - 1 and NOMINAL noise for clean encryptions).
inline void set_meta(CudaRadixCiphertextFFI *ct, uint64_t degree,
                     uint64_t noise) {
  for (uint32_t i = 0; i < ct->num_radix_blocks; i++) {
    ct->degrees[i] = degree;
    ct->noise_levels[i] = noise;
  }
}

} // namespace verification

#endif // CUDA_VERIFICATION_TRACE_SETUP_CUH
