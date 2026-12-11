# C API, tests and benchmarks of the high-level API on the GPU backend, and the HPU high-level API
# tests. The multi-group benchmarks run scripts/gpu/run_multi_group_gpu_bench.sh.

CARGO_BUILD_JOBS := "default"

BENCH_TARGET := env("BENCH_TARGET", "invalid")

# Hardware work queues of the protocol tests that keep several transactions in flight: the CUDA
# default of 8 serializes their streams and halves the throughput with 8 transactions in flight
PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS := env("PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS", "32")

# Transaction count of the protocol stress run, tuned for about 30 minutes on an H100
PROTOCOL_STRESS_TRANSACTIONS := env("PROTOCOL_STRESS_TRANSACTIONS", "10000")

# Wall clock budget of the concurrent random operations run, 24 hours by default
PROTOCOL_RANDOM_OPS_DURATION_SECS := env("PROTOCOL_RANDOM_OPS_DURATION_SECS", "86400")

PROTOCOL_BENCH_STREAMS := env("PROTOCOL_BENCH_STREAMS", "16")

# Build the C API for shortint and integer
build_c_api_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} build --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api,zk-pok,gpu,gpu-zk \
        -p tfhe

# Run the tests of the integer module with Debug flags for CUDA
test_high_level_api_gpu_valgrind: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && "{{ GPU_CHECK_MEMORY_SCRIPT }}" --cpu

# Run compute-sanitizer memcheck on high-level API GPU tests
test_high_level_api_gpu_memcheck: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && "{{ GPU_CHECK_MEMORY_SCRIPT }}" --memcheck

# Run the C tests for the C API
test_c_api_gpu: build_c_api_gpu
    ./scripts/c_api_tests.sh --gpu --cargo-profile "{{ CARGO_PROFILE }}"

# Run all the GPU tests for high_level_api except test_uniformity for oprf which is too long
test_high_level_api_gpu_fast: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and not test(/uniformity/) and not test(/long_run/)"

# Run all the GPU tests for high_level_api
test_high_level_api_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and not test(/long_run/)"

# Run only the multi-bit subset of the GPU HLAPI tests
test_high_level_api_gpu_multibit: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu-experimental-pbs,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and test(/multi_?bit/) and not test(/long_run/)"

# Run the GPU noise squashing tests of high_level_api with the experimental relaxed 128-bit PBS
test_high_level_api_noise_squash_relaxed_pbs128_gpu: install_cargo_nextest
    TFHE_RS_GPU_PBS128_RELAXED=1 RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu,gpu-experimental-pbs,zk-pok -p tfhe \
        -E "test(/high_level_api::tests::noise_squashing::.*gpu.*/)"

# Run the classical (non-multi-bit) subset of the GPU HLAPI tests with fake multi-gpu emulation
test_high_level_api_fake_multi_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu-debug-fake-multi-gpu,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and not test(/long_run/) and not test(/multi_?bit/)"

# Run the long run protocol workflow test on the gpu backend
test_protocol_long_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run --test-threads=1 --nocapture

# Run the multi-bit protocol workflow tests on the gpu backend
test_protocol_multi_bit_long_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu-experimental-pbs -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_transfer_workflow_multi_bit \
        --test-threads=1 --nocapture

# Run the protocol workflow test on the gpu backend, fewer iterations
test_protocol_short_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run --test-threads=1 --nocapture

# Run the multi-bit protocol workflow and random operations tests on the gpu backend, fewer iterations
test_protocol_multi_bit_short_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu-experimental-pbs -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_transfer_workflow_multi_bit \
        high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_multi_bit \
        --test-threads=1 --nocapture

# Stress the gpu with concurrent protocol transactions, classical params
test_protocol_stress_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_PROTOCOL_TRANSACTIONS={{ PROTOCOL_STRESS_TRANSACTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_concurrent_transfer_workflow_classical \
        --test-threads=1 --nocapture

# Run the long run random operations protocol test on the gpu backend
test_protocol_random_ops_long_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run --test-threads=1 --nocapture

# Run the random operations protocol test on the gpu backend, fewer iterations
test_protocol_random_ops_short_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run --test-threads=1 --nocapture

# Soak the gpu with concurrent random operation transactions for PROTOCOL_RANDOM_OPS_DURATION_SECS
test_protocol_random_ops_concurrent_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_PROTOCOL_DURATION_SECS={{ PROTOCOL_RANDOM_OPS_DURATION_SECS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_concurrent_classical \
        --exact --test-threads=1 --nocapture

# cargo test runs the test binary from tfhe/, so REPLAY is resolved to an absolute path first
# Replay a failing transaction: just test_protocol_random_ops_replay_gpu <report.json>
test_protocol_random_ops_replay_gpu REPLAY=env("REPLAY", ""):
    @if [ -z "{{ REPLAY }}" ]; then \
        echo "usage: just test_protocol_random_ops_replay_gpu <report.json>"; exit 1; \
    fi
    @if [ ! -f "{{ REPLAY }}" ]; then \
        echo "no failure report at {{ REPLAY }}"; exit 1; \
    fi
    TFHE_RS_PROTOCOL_REPLAY="$(realpath "{{ REPLAY }}")" \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_replay \
        --exact --test-threads=1 --nocapture

test_list_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest list --cargo-profile {{ CARGO_PROFILE }} \
        --features=integer,internal-keycache,gpu,zk-pok -p tfhe \
        -E "test(/.*gpu.*/)"

build_one_hl_api_test_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --no-run \
        --features=integer,gpu-debug -vv -p tfhe -- "${TEST}" --test-threads=1 --nocapture

build_one_hl_api_test_fake_multi_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --no-run \
        --features=integer,gpu-debug-fake-multi-gpu -vv -p tfhe -- "${TEST}" --test-threads=1 --nocapture

test_high_level_api_hpu: install_cargo_nextest install_hpu_sim
    if [ "{{ HPU_CONFIG }}" = "v80" ]; then \
        source ./setup_hpu.sh --config {{ HPU_CONFIG }}; \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
            --build-jobs={{ CARGO_BUILD_JOBS }} \
            --test-threads=1 \
            --features=integer,internal-keycache,hpu,hpu-v80 -p tfhe \
            -E "test(/high_level_api::.*hpu.*/)"; \
    else \
        set -m; \
        source ./setup_hpu.sh --config {{ HPU_CONFIG }}; \
        coproc HPU_SIM { {{ HPU_SIM_DFLT }} --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
            --build-jobs={{ CARGO_BUILD_JOBS }} \
            --test-threads=1 \
            --features=integer,internal-keycache,hpu -p tfhe \
            -E "test(/high_level_api::.*hpu.*/)" \
            -- --skip div_rem; \
        RET=$?; \
        kill -- -$HPU_SIM_PID 2>/dev/null; \
        exit $RET; \
    fi

# Run tests for GPU from the .md documentation
test_user_doc_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
        --features=internal-keycache,integer,zk-pok,gpu -p tfhe \
        -- test_user_docs::

# Run benchmarks for integer operations on GPU
bench_hlapi_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi_unsigned \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for integer operations on GPU
bench_hlapi_custom_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench {{ BENCH_TARGET }} \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for ERC7984 operations on GPU
bench_hlapi_erc7984_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for ERC7984 operations on GPU with classical parameters
bench_hlapi_erc7984_gpu_classical: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE=classical \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Runs ERC7984 bench in one process per gpu and aggregates results
bench_hlapi_erc7984_multi_group_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-erc7984 "${__TFHE_RS_BENCH_ERC7984_FILTER:-{{ if BENCH_PARAM_TYPE =~ "multi_bit" { "::transfer::overflow" } else { "::transfer::(whitepaper|no_cmux)" } }}}"

# Runs ERC7984 bench in two processes in parallel on a single GPU (use to debug bench_hlapi_erc7984_multi_group_gpu)
bench_hlapi_erc7984_multi_group_fake_multi_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE=throughput BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-erc7984 ::transfer::overflow 2

# Run benchmarks for DEX operations on GPU
bench_hlapi_dex_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-dex \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for DEX operations on GPU with classical parameters
bench_hlapi_dex_gpu_classical: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-dex \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for noise squash operation on GPU
bench_hlapi_noise_squash_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-noise-squash \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run the full protocol transaction benchmarks on a single GPU
bench_hlapi_protocol_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS={{ PROTOCOL_BENCH_TRANSACTIONS }} \
    TFHE_RS_BENCH_PROTOCOL_STREAMS={{ PROTOCOL_BENCH_STREAMS }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-protocol \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Runs the protocol bench in one process per gpu and aggregates results
bench_hlapi_protocol_multi_group_gpu: install_rs_check_toolchain
    TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS={{ PROTOCOL_BENCH_TRANSACTIONS }} TFHE_RS_BENCH_PROTOCOL_STREAMS={{ PROTOCOL_BENCH_STREAMS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-protocol ""

# Runs the protocol bench in two processes in parallel on a single GPU (use to debug bench_hlapi_protocol_multi_group_gpu)
bench_hlapi_protocol_multi_group_fake_multi_gpu: install_rs_check_toolchain
    TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS={{ PROTOCOL_BENCH_TRANSACTIONS }} TFHE_RS_BENCH_PROTOCOL_STREAMS={{ PROTOCOL_BENCH_STREAMS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE=throughput BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-protocol "" 2

# Run benchmarks for Key-Value Store operations on GPU
bench_hlapi_kvstore_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-kvstore \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --
