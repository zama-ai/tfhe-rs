# CPU recipes of the tfhe crate and of the other workspace crates: builds, lints and tests,
# one file per layer in just/cpu/. The benchmarks are in the bench module, just/cpu/bench.just.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'
import 'cpu/clippy.just'
import 'cpu/core_crypto.just'
import 'cpu/shortint.just'
import 'cpu/integer.just'
import 'cpu/hlapi.just'
import 'cpu/zk.just'
import 'cpu/fft_ntt.just'
