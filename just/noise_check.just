# Noise and pfail check tests (CPU, GPU and the parameter set recorded in database).

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

# Layer whose recorded checks are run: all (default), shortint, integer or high_level_api. The GPU
# checks are in integer, the others run on CPU
NOISE_CHECK_LAYER := env("NOISE_CHECK_LAYER", "all")
# Lowercase names of the recorded parameter sets, separated by `|`
NOISE_CHECK_PARAMS := env("NOISE_CHECK_PARAMS", "test_meta_param_cpu_2_2_ks_pbs_pke_to_small_zkv2_tuniform_2m128|nist_meta_params_2_2")

noise_check_layer_filter := if NOISE_CHECK_LAYER == "all" { "all()" } else { "test(/^" + NOISE_CHECK_LAYER + "::/)" }

# Run dedicated noise and pfail check tests
test_noise_check:
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,experimental -p tfhe -- sanity_check
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,experimental -p tfhe -- noise_check \
        --test-threads=1 --nocapture

# Run dedicated noise and pfail check tests on gpu backend (non-multi-bit params only)
test_noise_check_gpu: install_cargo_nextest
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu -p tfhe \
        -E 'test(gpu_sanity_check) and not test(multi_bit)'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu -p tfhe --test-threads=1 --no-capture \
        -E 'test(gpu_noise_check) and not test(multi_bit)'

# Run only the multi-bit noise and pfail check tests on gpu backend
test_noise_check_gpu_multibit: install_cargo_nextest
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu,gpu-experimental-pbs -p tfhe \
        -E 'test(gpu_sanity_check) and test(multi_bit)'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu,gpu-experimental-pbs -p tfhe --test-threads=1 --no-capture \
        -E 'test(gpu_noise_check) and test(multi_bit)'

# Run the recorded CPU noise and pfail checks of NOISE_CHECK_LAYER
test_noise_check_recorded_cpu: install_cargo_nextest (_noise_check_recorded "cpu")

# Run the recorded GPU noise and pfail checks of NOISE_CHECK_LAYER
test_noise_check_recorded_gpu: install_cargo_nextest (_noise_check_recorded "gpu")

# Each check parallelizes internally and holds its own keys: run them one at a time
# backend: cpu or gpu, the GPU tests are named `test_gpu_*`
[private]
_noise_check_recorded backend:
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features={{ if backend == "gpu" { "shortint,integer,gpu" } else { "shortint,integer,experimental" } }} -p tfhe --test-threads=1 \
        -E "{{ noise_check_layer_filter }} and test(/::{{ if backend == "gpu" { "test_gpu" } else { "test" } }}_sanity_check_.*_({{ NOISE_CHECK_PARAMS }})$/)"
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features={{ if backend == "gpu" { "shortint,integer,gpu" } else { "shortint,integer,experimental" } }} -p tfhe --no-capture --test-threads=1 \
        -E "{{ noise_check_layer_filter }} and test(/::{{ if backend == "gpu" { "test_gpu" } else { "test" } }}_noise_check_.*_({{ NOISE_CHECK_PARAMS }})$/)"
