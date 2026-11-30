#include "device.h"
#include <atomic>
#include <cstdint>
#include <cuda_runtime.h>
#include <gtest/gtest.h>
#include <thread>
#include <vector>

constexpr uint32_t SETUP_GPU_INDEX = 0;
constexpr int SETUP_NUM_THREADS = 8;

namespace {

struct SetupState {
  bool all_gpus_support_sm80 = false;
  uint64_t release_threshold = 0;
};

SetupState read_setup_state() {
  cudaMemPool_t default_pool;
  check_cuda_error(cudaDeviceGetDefaultMemPool(&default_pool, SETUP_GPU_INDEX));
  SetupState state;
  state.all_gpus_support_sm80 = cuda_all_gpus_support_sm80();
  check_cuda_error(cudaMemPoolGetAttribute(
      default_pool, cudaMemPoolAttrReleaseThreshold, &state.release_threshold));
  return state;
}

} // namespace

// The first device call of a process configures the memory pools of all GPUs
// and the compute capability flag. Each thread that returns from its first
// device call must see the configured state, also when the threads make that
// first call at the same time. This test is the only test of its executable,
// so its threads make the first device calls of the process.
TEST(DeviceSetupTest, ConcurrentFirstCallsSeeCompleteSetup) {
  std::atomic<bool> start{false};
  std::vector<SetupState> states(SETUP_NUM_THREADS);
  std::vector<std::thread> threads;
  for (int i = 0; i < SETUP_NUM_THREADS; i++) {
    threads.emplace_back([&start, &states, i] {
      while (!start.load()) {
      }
      cudaStream_t stream = cuda_create_stream(SETUP_GPU_INDEX);
      states[i] = read_setup_state();
      cuda_destroy_stream(stream, SETUP_GPU_INDEX);
    });
  }
  start.store(true);
  for (auto &thread : threads)
    thread.join();

  const SetupState expected = read_setup_state();
  for (int i = 0; i < SETUP_NUM_THREADS; i++) {
    EXPECT_EQ(states[i].all_gpus_support_sm80, expected.all_gpus_support_sm80)
        << "thread " << i;
    EXPECT_EQ(states[i].release_threshold, expected.release_threshold)
        << "thread " << i;
  }
}
