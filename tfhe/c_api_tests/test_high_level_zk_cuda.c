#if defined(WITH_FEATURE_GPU)
// Runs the test of test_high_level_zk.c with a CUDA server key: the expansion runs on the GPU.
#define TEST_ZK_WITH_CUDA_SERVER_KEY
#include "test_high_level_zk.c"

#else
#include <stdio.h>

int main(void) {
  fputs("tfhe-rs was not compiled with gpu support\n", stdout);
  return 0;
}
#endif
