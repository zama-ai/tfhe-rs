# Tests of the integer layer on the GPU backend.

# Run the tests of the integer module including experimental on the gpu backend
[group('test')]
test_integer_gpu: install_cargo_nextest
    TEST_THREADS=2 \
    DOCTEST_THREADS=4 \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --tfhe-package "tfhe" --all-but-noise

# Run the tests of the integer module with Debug flags for CUDA
[group('test')]
test_integer_gpu_debug:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile release_lto_off \
        --features=integer,gpu-debug -vv -p tfhe -- integer::gpu::server_key:: --test-threads=1 --nocapture
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --doc --profile release_lto_off \
        --features=integer,gpu-debug -p tfhe -- integer::gpu::server_key::

# Build the integer HL GPU tests, once with production-only features and once with experimental features, failing on any CUDA compilation warning
[group('test')]
test_integer_hl_test_gpu_check_warnings:
    @printf '\n\nRunning test_integer_hl_test_gpu_check_warnings with production-only features (gpu-debug)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build \
        --features=integer,internal-keycache,gpu-debug,zk-pok -vv -p tfhe &> /tmp/gpu_compile_output
    WARNINGS=$(cat /tmp/gpu_compile_output | grep ": warning #" | grep "\[tfhe-cuda-backend" | grep -v "inline qualifier" || true) && \
    if [[ "${WARNINGS}" != "" ]]; then \
        echo "FAILING BECAUSE CUDA COMPILATION WARNINGS WERE DETECTED: " && \
        echo "${WARNINGS}" && exit 1; \
    fi
    @printf '\n\nRunning test_integer_hl_test_gpu_check_warnings with production and experimental features (gpu-debug + gpu-experimental-pbs)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build \
        --features=integer,internal-keycache,gpu-debug,zk-pok,gpu-experimental-pbs -vv -p tfhe &> /tmp/gpu_compile_output
    WARNINGS=$(cat /tmp/gpu_compile_output | grep ": warning #" | grep "\[tfhe-cuda-backend" | grep -v "inline qualifier" || true) && \
    if [[ "${WARNINGS}" != "" ]]; then \
        echo "FAILING BECAUSE CUDA COMPILATION WARNINGS WERE DETECTED: " && \
        echo "${WARNINGS}" && exit 1; \
    fi

# Run the long run integer tests on the gpu backend
[group('test')]
test_integer_long_run_gpu: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    LONG_TESTS=TRUE \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --tfhe-package "tfhe" --backend "gpu"

# Run the long run integer tests on the gpu backend running only multibit tests
[group('test')]
test_integer_multi_bit_long_run_gpu: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    LONG_TESTS=TRUE \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --tfhe-package "tfhe" --backend "gpu" --multi-bit

# Run the short long-run integer tests (classical params only) on the gpu backend
[group('test')]
test_integer_short_run_gpu: install_cargo_nextest
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_random_op_sequence_param_message_2_carry_2_ks_pbs_tuniform_2m128 integer::gpu::server_key::radix::tests_long_run::test_signed_random_op_sequence::test_gpu_signed_random_op_sequence_param_message_2_carry_2_ks_pbs_tuniform_2m128 --test-threads=1 --nocapture

# Run the long run integer tests on the gpu backend
[group('build')]
build_debug_integer_short_run_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test -vv --no-run --profile debug_lto_off \
        --features=integer,gpu-debug-fake-multi-gpu,gpu-experimental-pbs -p tfhe
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile debug_lto_off \
        --features=integer,gpu-debug-fake-multi-gpu,gpu-experimental-pbs -p tfhe -- integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_short_random --list
    @echo "To debug fake-multi-gpu short run tests run:"
    @echo "TFHE_RS_LONGRUN_TESTS_SEED=<SEED_FROM_CI> TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE <executable> integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_short_random_op_sequence_param_gpu_multi_bit_group_4_message_2_carry_2_ks_pbs_tuniform_2m128 --nocapture"
    @echo "Where <executable> = the one printed in the () in the 'Running unittests src/lib.rs ()' line above"

[group('test')]
test_integer_compression_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- integer::gpu::ciphertext::compressed_ciphertext_list::tests::
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --doc --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- integer::gpu::ciphertext::compress

# Run the tests for integer ci on gpu backend
[group('test')]
test_integer_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --tfhe-package "tfhe"

# Run the tests for unsigned integer ci on gpu backend
[group('test')]
test_unsigned_integer_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --unsigned-only --tfhe-package "tfhe"

# Run the tests for signed integer ci on gpu backend
[group('test')]
test_signed_integer_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --signed-only --tfhe-package "tfhe"

# Check every Goldschmidt division iterate against the Lean-generated golden trace on gpu backend
[group('test')]
test_integer_goldschmidt_golden_trace_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu-goldschmidt-trace -p tfhe --lib -- \
        integer::gpu::server_key::radix::goldschmidt_division::tests::test_goldschmidt_division_golden_trace \
        --exact --nocapture

# Run the tests for signed integer ci on gpu backend
[group('test')]
test_signed_integer_fake_multi_gpu: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" --gpufeature "gpu-debug-fake-multi-gpu" \
        --signed-only --tfhe-package "tfhe"

# Run the tests for integer ci on gpu backend running only multibit tests
[group('test')]
test_integer_multi_bit_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --backend "gpu" \
        --tfhe-package "tfhe"

# Run the tests for unsigned integer ci on gpu backend running only multibit tests
[group('test')]
test_unsigned_integer_multi_bit_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --backend "gpu" \
        --unsigned-only --tfhe-package "tfhe"

# Run the tests for signed integer ci on gpu backend running only multibit tests
[group('test')]
test_signed_integer_multi_bit_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --backend "gpu" \
        --signed-only --tfhe-package "tfhe"
