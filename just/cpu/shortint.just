# Recipes of the shortint layer and of the boolean module of tfhe-experimental: builds, tests,
# benchmarks and key sizes

# Build the boolean module of tfhe-experimental
build_boolean:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --features=boolean -p tfhe-experimental --all-targets

# Build with shortint enabled
build_shortint:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --all-targets

# Run the tests of the boolean module of tfhe-experimental
test_boolean:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=boolean,internal-keycache -p tfhe-experimental -- boolean::

# Run the tests for shortint ci
test_shortint_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/shortint-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --tfhe-package "tfhe"

# Run the tests for shortint ci running only multibit tests
test_shortint_multi_bit_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/shortint-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --tfhe-package "tfhe"

# Run all the tests for shortint
test_shortint:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,internal-keycache -p tfhe -- shortint::

# Run benchmarks for shortint
bench_shortint: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench shortint \
    --features=shortint,internal-keycache -p tfhe-benchmark

# Run benchmarks for shortint
bench_shortint_oprf: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench shortint-oprf \
    --features=shortint,internal-keycache -p tfhe-benchmark

# Run benchmarks for boolean
bench_boolean: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench boolean \
    --features=boolean,internal-keycache -p tfhe-benchmark

# Run the script to generate keys and cache them for shortint tests
gen_key_cache:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo run --profile {{ CARGO_PROFILE }} \
        --example generates_test_keys \
        --features=shortint,experimental,internal-keycache -p tfhe \
        -- {{ MULTI_BIT_ONLY }}

# Measure sizes of bootstrapping and key switching keys for shortint
measure_shortint_key_sizes: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} run --profile {{ CARGO_PROFILE }} \
    --bin shortint_key_sizes \
    --features=shortint,internal-keycache \
    -p tfhe-benchmark

# Measure sizes of bootstrapping and key switching keys for boolean
measure_boolean_key_sizes: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} run --profile {{ CARGO_PROFILE }} \
    --bin boolean_key_sizes \
    --features=boolean,internal-keycache \
    -p tfhe-benchmark
