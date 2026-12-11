# C API and tests of the high-level API on the GPU backend.

# Hardware work queues of the protocol tests that keep several transactions in flight: the CUDA
# default of 8 serializes their streams and halves the throughput with 8 transactions in flight
PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS := env("PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS", "32")

# Transaction count of the protocol stress run, tuned for about 30 minutes on an H100
PROTOCOL_STRESS_TRANSACTIONS := env("PROTOCOL_STRESS_TRANSACTIONS", "10000")

# Wall clock budget of the concurrent random operations run, 24 hours by default
PROTOCOL_RANDOM_OPS_DURATION_SECS := env("PROTOCOL_RANDOM_OPS_DURATION_SECS", "86400")

# Build the C API for shortint and integer
[group('build')]
build_c_api_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} build --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api,zk-pok,gpu,gpu-zk \
        -p tfhe

# Run the tests of the integer module with Debug flags for CUDA
[group('sanitizers')]
test_high_level_api_gpu_valgrind: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && "{{ GPU_CHECK_MEMORY_SCRIPT }}" --cpu

# Run compute-sanitizer memcheck on high-level API GPU tests
[group('sanitizers')]
test_high_level_api_gpu_memcheck: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && "{{ GPU_CHECK_MEMORY_SCRIPT }}" --memcheck

# Run the C tests for the C API
[group('test')]
test_c_api_gpu: build_c_api_gpu
    ./scripts/c_api_tests.sh --gpu --cargo-profile "{{ CARGO_PROFILE }}"

# Run all the GPU tests for high_level_api except test_uniformity for oprf which is too long
[group('test')]
test_high_level_api_gpu_fast: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and not test(/uniformity/) and not test(/long_run/)"

# Run all the GPU tests for high_level_api
[group('test')]
test_high_level_api_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and not test(/long_run/)"

# Run only the multi-bit subset of the GPU HLAPI tests
[group('test')]
test_high_level_api_gpu_multibit: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu-experimental-pbs,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and test(/multi_?bit/) and not test(/long_run/)"

# Run the GPU noise squashing tests of high_level_api with the experimental relaxed 128-bit PBS
[group('test')]
test_high_level_api_noise_squash_relaxed_pbs128_gpu: install_cargo_nextest
    TFHE_RS_GPU_PBS128_RELAXED=1 RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu,gpu-experimental-pbs,zk-pok -p tfhe \
        -E "test(/high_level_api::tests::noise_squashing::.*gpu.*/)"

# Run the classical (non-multi-bit) subset of the GPU HLAPI tests with fake multi-gpu emulation
[group('test')]
test_high_level_api_fake_multi_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu-debug-fake-multi-gpu,zk-pok,experimental -p tfhe \
        -E "test(/high_level_api::.*gpu.*/) and not test(/long_run/) and not test(/multi_?bit/)"

# Run the long run protocol workflow test on the gpu backend
[group('test')]
test_protocol_long_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run --test-threads=1 --nocapture

# Run the multi-bit protocol workflow tests on the gpu backend
[group('test')]
test_protocol_multi_bit_long_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu-experimental-pbs -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_transfer_workflow_multi_bit \
        --test-threads=1 --nocapture

# Run the protocol workflow test on the gpu backend, fewer iterations
[group('test')]
test_protocol_short_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run --test-threads=1 --nocapture

# Run the multi-bit protocol workflow and random operations tests on the gpu backend, fewer iterations
[group('test')]
test_protocol_multi_bit_short_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu-experimental-pbs -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_transfer_workflow_multi_bit \
        high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_multi_bit \
        --test-threads=1 --nocapture

# Stress the gpu with concurrent protocol transactions, classical params
[group('test')]
test_protocol_stress_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_PROTOCOL_TRANSACTIONS={{ PROTOCOL_STRESS_TRANSACTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_concurrent_transfer_workflow_classical \
        --test-threads=1 --nocapture

# Run the long run random operations protocol test on the gpu backend
[group('test')]
test_protocol_random_ops_long_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run --test-threads=1 --nocapture

# Run the random operations protocol test on the gpu backend, fewer iterations
[group('test')]
test_protocol_random_ops_short_run_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run --test-threads=1 --nocapture

# Soak the gpu with concurrent random operation transactions for PROTOCOL_RANDOM_OPS_DURATION_SECS
[group('test')]
test_protocol_random_ops_concurrent_gpu:
    CUDA_DEVICE_MAX_CONNECTIONS={{ PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS }} \
    TFHE_RS_PROTOCOL_DURATION_SECS={{ PROTOCOL_RANDOM_OPS_DURATION_SECS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_concurrent_classical \
        --exact --test-threads=1 --nocapture

# cargo test runs the test binary from tfhe/, so REPLAY is resolved to an absolute path first
# Replay a failing transaction: just gpu test_protocol_random_ops_replay_gpu <report.json>
[group('test')]
test_protocol_random_ops_replay_gpu REPLAY=env("REPLAY", ""):
    @if [ -z "{{ REPLAY }}" ]; then \
        echo "usage: just gpu test_protocol_random_ops_replay_gpu <report.json>"; exit 1; \
    fi
    @if [ ! -f "{{ REPLAY }}" ]; then \
        echo "no failure report at {{ REPLAY }}"; exit 1; \
    fi
    TFHE_RS_PROTOCOL_REPLAY="$(realpath "{{ REPLAY }}")" \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- \
        high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_replay \
        --exact --test-threads=1 --nocapture

[group('test')]
test_list_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest list --cargo-profile {{ CARGO_PROFILE }} \
        --features=integer,internal-keycache,gpu,zk-pok -p tfhe \
        -E "test(/.*gpu.*/)"

[group('build')]
build_one_hl_api_test_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --no-run \
        --features=integer,gpu-debug -vv -p tfhe -- "${TEST}" --test-threads=1 --nocapture

[group('build')]
build_one_hl_api_test_fake_multi_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --no-run \
        --features=integer,gpu-debug-fake-multi-gpu -vv -p tfhe -- "${TEST}" --test-threads=1 --nocapture

# Run tests for GPU from the .md documentation
[group('test')]
test_user_doc_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
        --features=internal-keycache,integer,zk-pok,gpu -p tfhe \
        -- test_user_docs::

# Run the GPU ZK example of the .md documentation with the gpu-zk feature: GPU prover and GPU verifier
[group('test')]
test_user_doc_gpu_zk:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
        --features=internal-keycache,integer,zk-pok,gpu-zk -p tfhe \
        -- test_user_docs::test_gpu_doc::configuration_gpu_acceleration_zk_pok

# Run the GPU compact list, re-randomization and tag tests of high_level_api with the gpu-zk feature, with the classical and the multi-bit PBS: GPU prover, GPU verifier and GPU expansion
[group('test')]
test_high_level_api_gpu_compact_list: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --test-threads=4 --features=integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,zk-pok -p tfhe \
        -E "test(/high_level_api::compact_list::.*gpu/) or test(/high_level_api::tests::cpk_re_randomization::.*gpu/) or test(/high_level_api::tests::tags_on_entities::test_tag_propagation_zk_pok_gpu/)"
