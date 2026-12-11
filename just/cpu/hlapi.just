# CPU high-level API recipes: full builds, C API, high-level API, strings and user doc tests,
# examples and high-level API benchmarks.

# Variables used only for regex_engine example
REGEX_STRING := env("REGEX_STRING", "''")
REGEX_PATTERN := env("REGEX_PATTERN", "''")

# Build with shortint and integer enabled
build_tfhe_full:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer -p tfhe --all-targets

# As of 05/08/2025 this is the set of features that can be easily compiled without additional
# toolkits
# Build with msrv compiler
build_tfhe_msrv:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo +{{ MIN_RUST_VERSION }} build --profile dev \
        --features=hpu,hpu-debug \
        --features=hpu-v80,integer,noise-asserts \
        --features=pbs-stats,shortint,strings,zk-pok -p tfhe

# Build the C API for shortint and integer
build_c_api: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} build --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api,zk-pok \
        -p tfhe

# Build the C API for shortint and integer with experimental deterministic FFT
build_c_api_experimental_deterministic_fft: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} build --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api,zk-pok,experimental-force_fft_algo_dif4 \
        -p tfhe

# Run the rust tests for the C API
test_c_api_rs: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} test --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api \
        -p tfhe \
        c_api

# Run the C tests for the C API
test_c_api_c: build_c_api
    ./scripts/c_api_tests.sh --cargo-profile "{{ CARGO_PROFILE }}"

# Run all the tests for the C API
test_c_api: test_c_api_rs test_c_api_c

# Run all the tests for the experimental Graph API
test_graph_api:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,internal-keycache,zk-pok,strings,experimental-graph -p tfhe \
        -- high_level_api::graph:: --test-threads=20

# Run all the tests for high_level_api, including the Graph API
test_high_level_api: test_graph_api
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,internal-keycache,zk-pok,strings,experimental -p tfhe \
        -- high_level_api:: --skip test_noise_check

# Run the tests for strings ci
test_strings:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,strings -p tfhe \
        -- strings::

# Run tests from the .md documentation
test_user_doc:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
        --features=shortint,integer,internal-keycache,pbs-stats,zk-pok,strings \
        -p tfhe \
        -- test_user_docs::

# Run tests for regex_engine example
test_regex_engine:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --example regex_engine -p tfhe --features=integer

# Run tests for examples
test_examples: test_regex_engine

# Run benchmarks for integer operations
bench_hlapi_unsigned: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi_unsigned \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for signed integer operations
bench_hlapi_signed: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi_signed \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for ERC7984 operations
bench_hlapi_erc7984: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for DEX operations
bench_hlapi_dex: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-dex \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for noise squash operation
bench_hlapi_noise_squash: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-noise-squash \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run the full protocol transaction benchmarks on CPU
bench_hlapi_protocol: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS={{ PROTOCOL_BENCH_TRANSACTIONS }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-protocol \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Run benchmarks for Key-Value Store operations
bench_hlapi_kvstore: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-kvstore \
    --features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

# Measure sizes of public keys and ciphertext for high-level API
measure_hlapi_compact_pk_ct_sizes: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} run --profile {{ CARGO_PROFILE }} \
    --bin hlapi_compact_pk_ct_sizes \
    --features=integer,internal-keycache \
    -p tfhe-benchmark

# Run regex_engine example
regex_engine:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo run --profile {{ CARGO_PROFILE }} \
    --example regex_engine -p tfhe --features=integer \
    -- {{ REGEX_STRING }} {{ REGEX_PATTERN }}

# Run dark market example
dark_market:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo run --profile {{ CARGO_PROFILE }} \
    --example dark_market -p tfhe \
    --features=integer,internal-keycache \
    -- fhe-modified fhe-parallel plain fhe
