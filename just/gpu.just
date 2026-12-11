# CUDA backend recipes: lints, builds, tests and sanitizers, one file per layer in just/gpu/.
# The benchmarks are in the bench module, just/gpu/bench.just.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'
import 'gpu/common.just'
import 'gpu/core_crypto.just'
import 'gpu/integer.just'
import 'gpu/hlapi.just'
import 'gpu/zk.just'

CPU_COUNT := `./scripts/cpu_count.sh`
GPU_CHECK_MEMORY_SCRIPT := "scripts/gpu/check_memory_errors.sh"
CARGO_SEMVER_CHECKS_VERSION := "0.47.0"
