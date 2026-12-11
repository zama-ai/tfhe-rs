# Tests and benchmarks of the integer layer on the GPU backend.
# The multi-group benchmarks run scripts/gpu/run_multi_group_gpu_bench.sh.

# Run the tests of the integer module including experimental on the gpu backend
test_integer_gpu: install_cargo_nextest
    TEST_THREADS=2 \
    DOCTEST_THREADS=4 \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --tfhe-package "tfhe" --all-but-noise

# Run the tests of the integer module with Debug flags for CUDA
test_integer_gpu_debug:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile release_lto_off \
        --features=integer,gpu-debug -vv -p tfhe -- integer::gpu::server_key:: --test-threads=1 --nocapture
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --doc --profile release_lto_off \
        --features=integer,gpu-debug -p tfhe -- integer::gpu::server_key::

# Build the integer HL GPU tests, once with production-only features and once with experimental features, failing on any CUDA compilation warning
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
test_integer_long_run_gpu: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    LONG_TESTS=TRUE \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --tfhe-package "tfhe" --backend "gpu"

# Run the long run integer tests on the gpu backend running only multibit tests
test_integer_multi_bit_long_run_gpu: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    LONG_TESTS=TRUE \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --tfhe-package "tfhe" --backend "gpu" --multi-bit

# Run the short long-run integer tests (classical params only) on the gpu backend
test_integer_short_run_gpu: install_cargo_nextest
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_random_op_sequence_param_message_2_carry_2_ks_pbs_tuniform_2m128 integer::gpu::server_key::radix::tests_long_run::test_signed_random_op_sequence::test_gpu_signed_random_op_sequence_param_message_2_carry_2_ks_pbs_tuniform_2m128 --test-threads=1 --nocapture

# Run the long run integer tests on the gpu backend
build_debug_integer_short_run_gpu: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test -vv --no-run --profile debug_lto_off \
        --features=integer,gpu-debug-fake-multi-gpu,gpu-experimental-pbs -p tfhe
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile debug_lto_off \
        --features=integer,gpu-debug-fake-multi-gpu,gpu-experimental-pbs -p tfhe -- integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_short_random --list
    @echo "To debug fake-multi-gpu short run tests run:"
    @echo "TFHE_RS_LONGRUN_TESTS_SEED=<SEED_FROM_CI> TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE <executable> integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_short_random_op_sequence_param_gpu_multi_bit_group_4_message_2_carry_2_ks_pbs_tuniform_2m128 --nocapture"
    @echo "Where <executable> = the one printed in the () in the 'Running unittests src/lib.rs ()' line above"

test_integer_compression_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- integer::gpu::ciphertext::compressed_ciphertext_list::tests::
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --doc --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu -p tfhe -- integer::gpu::ciphertext::compress

# Run the tests for integer ci on gpu backend
test_integer_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --tfhe-package "tfhe"

# Run the tests for unsigned integer ci on gpu backend
test_unsigned_integer_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --unsigned-only --tfhe-package "tfhe"

# Run the tests for signed integer ci on gpu backend
test_signed_integer_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" \
        --signed-only --tfhe-package "tfhe"

# Check every Goldschmidt division iterate against the Lean-generated golden trace on gpu backend
test_integer_goldschmidt_golden_trace_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,gpu-goldschmidt-trace -p tfhe --lib -- \
        integer::gpu::server_key::radix::goldschmidt_division::tests::test_goldschmidt_division_golden_trace \
        --exact --nocapture

# Run the tests for signed integer ci on gpu backend
test_signed_integer_fake_multi_gpu: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --backend "gpu" --gpufeature "gpu-debug-fake-multi-gpu" \
        --signed-only --tfhe-package "tfhe"

# Run the tests for integer ci on gpu backend running only multibit tests
test_integer_multi_bit_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --backend "gpu" \
        --tfhe-package "tfhe"

# Run the tests for unsigned integer ci on gpu backend running only multibit tests
test_unsigned_integer_multi_bit_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --backend "gpu" \
        --unsigned-only --tfhe-package "tfhe"

# Run the tests for signed integer ci on gpu backend running only multibit tests
test_signed_integer_multi_bit_gpu_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --backend "gpu" \
        --signed-only --tfhe-package "tfhe"

# Run benchmarks for integer on GPU backend
bench_integer_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for signed integer on GPU backend
bench_signed_integer_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-signed \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

bench_integer_compression_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-glwe_packing_compression \
    --features=integer,internal-keycache,gpu,pbs-stats -p tfhe-benchmark --profile release_lto_off --

bench_integer_compression_128b_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench glwe_packing_compression_128b-integer-bench \
    --features=integer,internal-keycache,gpu,pbs-stats -p tfhe-benchmark --

# Run benchmarks for integer rerand on GPU backend
bench_integer_rerand_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-rerand \
    --features=integer,internal-keycache,gpu,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for AES on GPU backend
bench_integer_aes_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-aes \
    --features=integer,internal-keycache,gpu -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for AES256 on GPU backend
bench_integer_aes256_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-aes256 \
    --features=integer,internal-keycache,gpu -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for PRINCEv2 on GPU backend
bench_integer_prince_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-prince \
    --features=integer,internal-keycache,gpu -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for integer on GPU backend using multi-bit parameters
bench_integer_multi_bit_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE=MULTI_BIT \
    __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for signed integer on GPU backend using multi-bit parameters
bench_signed_integer_multi_bit_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE=MULTI_BIT \
    __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-signed \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Runs integer benchmarks in one process per gpu and aggregates results
bench_integer_multi_group_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh integer ""

# Runs signed integer benchmarks in one process per gpu and aggregates results
bench_signed_integer_multi_group_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh integer-signed ""
