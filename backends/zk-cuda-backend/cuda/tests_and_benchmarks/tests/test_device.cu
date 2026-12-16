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
  std::vector<uint64_t> release_thresholds;
};

SetupState read_setup_state(int num_gpus) {
  SetupState state;
  state.all_gpus_support_sm80 = cuda_all_gpus_support_sm80();
  state.release_thresholds.resize(num_gpus);
  for (int gpu_index = 0; gpu_index < num_gpus; gpu_index++) {
    int support_mem_pools;
    check_cuda_error(cudaDeviceGetAttribute(
        &support_mem_pools, cudaDevAttrMemoryPoolsSupported, gpu_index));
    if (!support_mem_pools)
      continue;
    cudaMemPool_t default_pool;
    check_cuda_error(cudaDeviceGetDefaultMemPool(&default_pool, gpu_index));
    check_cuda_error(
        cudaMemPoolGetAttribute(default_pool, cudaMemPoolAttrReleaseThreshold,
                                &state.release_thresholds[gpu_index]));
  }
  return state;
}

} // namespace

// The first device call of a process configures the memory pools of all GPUs
// and the compute capability flag. Each thread that returns from its first
// device call must see the configured state, also when the threads make that
// first call at the same time. This test is the only test of its executable,
// so its threads make the first device calls of the process.
TEST(DeviceSetupTest, ConcurrentFirstCallsSeeCompleteSetup) {
  // cuda_get_number_of_gpus does not call cuda_set_device, so it does not
  // start the setup before the threads.
  const int num_gpus = cuda_get_number_of_gpus();
  std::atomic<bool> start{false};
  std::vector<SetupState> states(SETUP_NUM_THREADS);
  std::vector<std::thread> threads;
  for (int i = 0; i < SETUP_NUM_THREADS; i++) {
    threads.emplace_back([&start, &states, i, num_gpus] {
      while (!start.load()) {
      }
      cudaStream_t stream = cuda_create_stream(SETUP_GPU_INDEX);
      states[i] = read_setup_state(num_gpus);
      cuda_destroy_stream(stream, SETUP_GPU_INDEX);
    });
  }
  start.store(true);
  for (auto &thread : threads)
    thread.join();

  const SetupState expected = read_setup_state(num_gpus);
  bool setup_changed_state = expected.all_gpus_support_sm80;
  for (uint64_t threshold : expected.release_thresholds)
    setup_changed_state |= threshold != 0;
  if (!setup_changed_state)
    GTEST_SKIP() << "The setup did not change the default state";
  for (int i = 0; i < SETUP_NUM_THREADS; i++) {
    EXPECT_EQ(states[i].all_gpus_support_sm80, expected.all_gpus_support_sm80)
        << "thread " << i;
    for (int gpu_index = 0; gpu_index < num_gpus; gpu_index++) {
      EXPECT_EQ(states[i].release_thresholds[gpu_index],
                expected.release_thresholds[gpu_index])
          << "thread " << i << ", GPU " << gpu_index;
    }
  }
}
