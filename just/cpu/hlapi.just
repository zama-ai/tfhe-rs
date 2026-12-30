# CPU high-level API recipes: full builds, C API, high-level API, strings and user doc tests,
# examples.

# Variables used only for regex_engine example
REGEX_STRING := env("REGEX_STRING", "''")
REGEX_PATTERN := env("REGEX_PATTERN", "''")

# Build with shortint and integer enabled
[group('build')]
build_tfhe_full:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer -p tfhe --all-targets

# As of 05/08/2025 this is the set of features that can be easily compiled without additional
# toolkits
# Build with msrv compiler
[group('build')]
build_tfhe_msrv:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo +{{ MIN_RUST_VERSION }} build --profile dev \
        --features=hpu,hpu-debug \
        --features=hpu-v80,integer,noise-asserts \
        --features=pbs-stats,shortint,strings,zk-pok -p tfhe

# Build the C API for shortint and integer
[group('build')]
build_c_api: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} build --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api,zk-pok \
        -p tfhe

# Build the C API for shortint and integer with experimental deterministic FFT
[group('build')]
build_c_api_experimental_deterministic_fft: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} build --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api,zk-pok,experimental-force_fft_algo_dif4 \
        -p tfhe

# Run the rust tests for the C API
[group('test')]
test_c_api_rs: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} test --profile {{ CARGO_PROFILE }} \
        --features=shortint-c-api,high-level-c-api \
        -p tfhe \
        c_api

# Run the C tests for the C API
[group('test')]
test_c_api_c: build_c_api
    ./scripts/c_api_tests.sh --cargo-profile "{{ CARGO_PROFILE }}"

# Run all the tests for the C API
[group('test')]
test_c_api: test_c_api_rs test_c_api_c

# Run all the tests for the experimental Graph API
[group('test')]
test_graph_api:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,internal-keycache,zk-pok,strings,experimental-graph -p tfhe \
        -- high_level_api::graph:: --test-threads=20

# Run all the tests for high_level_api, including the Graph API
[group('test')]
test_high_level_api: test_graph_api
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,internal-keycache,zk-pok,strings,experimental -p tfhe \
        -- high_level_api:: --skip test_noise_check

# Run the tests for strings ci
[group('test')]
test_strings:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,strings -p tfhe \
        -- strings::

# Run tests from the .md documentation
[group('test')]
test_user_doc:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
        --features=shortint,integer,internal-keycache,pbs-stats,zk-pok,strings \
        -p tfhe \
        -- test_user_docs::

# Run tests for regex_engine example
[group('test')]
test_regex_engine:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --example regex_engine -p tfhe --features=integer

# Run tests for examples
[group('test')]
test_examples: test_regex_engine

# Run regex_engine example
[group('example')]
regex_engine:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo run --profile {{ CARGO_PROFILE }} \
    --example regex_engine -p tfhe --features=integer \
    -- {{ REGEX_STRING }} {{ REGEX_PATTERN }}

# Run dark market example
[group('example')]
dark_market:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo run --profile {{ CARGO_PROFILE }} \
    --example dark_market -p tfhe \
    --features=integer,internal-keycache \
    -- fhe-modified fhe-parallel plain fhe
