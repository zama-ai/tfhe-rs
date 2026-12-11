# CPU integer recipes: build, tests (including the CI test scripts) and benchmarks of the integer
# layer, and the tests of the crt module of tfhe-experimental.

# Comma separated parameter tiers of the CPU integer tests to run, e.g. 0 or 1,2. When empty,
# tier 0 (prod params). FAST_TESTS keeps only the default operations of the tiers
TIERS := env("TIERS", "")

# Test profile of the radix test harness: cpu_light, cpu_baseline, cpu_extensive or cpu_fhevm.
# When empty, the harness uses cpu_baseline
TFHE_RS_TEST_PROFILE := env("TFHE_RS_TEST_PROFILE", "")

# Build with integer enabled
build_integer:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --features=integer -p tfhe --all-targets

test_integer_compression:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer -p tfhe -- integer::ciphertext::compressed_ciphertext_list::tests::
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --doc --profile {{ CARGO_PROFILE }} \
        --features=integer -p tfhe -- integer::ciphertext::compress

# Run the tests of the crt module of tfhe-experimental
test_crt:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=crt,internal-keycache -p tfhe-experimental -- crt::

# Run the tests for integer ci
test_integer_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
    TIERS="{{ TIERS }}" \
    TFHE_RS_TEST_PROFILE="{{ TFHE_RS_TEST_PROFILE }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --tfhe-package "tfhe"

# Run the tests for unsigned integer ci
test_unsigned_integer_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
    TIERS="{{ TIERS }}" \
    TFHE_RS_TEST_PROFILE="{{ TFHE_RS_TEST_PROFILE }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --unsigned-only --tfhe-package "tfhe"

# Run the tests for signed integer ci
test_signed_integer_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
    TIERS="{{ TIERS }}" \
    TFHE_RS_TEST_PROFILE="{{ TFHE_RS_TEST_PROFILE }}" \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --signed-only --tfhe-package "tfhe"

# Run the long run integer tests
test_integer_long_run: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    LONG_TESTS=TRUE \
        ./scripts/integer-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --avx512-support "{{ AVX512_SUPPORT }}" \
        --tfhe-package "tfhe"

# Run all the tests for integer
test_integer:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,internal-keycache -p tfhe -- integer::

# Run benchmarks for unsigned integer
bench_integer: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for signed integer
bench_signed_integer: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-signed \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for unsigned integer compression
bench_integer_compression: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-glwe_packing_compression \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for integer rerand
bench_integer_rerand: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-rerand \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for unsigned integer using multi-bit parameters
bench_integer_multi_bit: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE=MULTI_BIT __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for signed integer using multi-bit parameters
bench_signed_integer_multi_bit: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE=MULTI_BIT __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-signed \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --
