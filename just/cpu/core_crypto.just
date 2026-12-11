# Recipes of the core_crypto layer and of tfhe-csprng: builds, tests and benchmarks

# Build core_crypto without experimental features
build_core:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --no-default-features -p tfhe
    @if [[ "{{ AVX512_SUPPORT }}" == "ON" ]]; then \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
            --features=avx512 -p tfhe; \
    fi

# Build core_crypto with experimental features
build_core_experimental:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --no-default-features --features=experimental -p tfhe
    @if [[ "{{ AVX512_SUPPORT }}" == "ON" ]]; then \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
            --features=experimental,avx512 -p tfhe; \
    fi

# Build tfhe_csprng
build_tfhe_csprng:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        -p tfhe-csprng --all-targets

# Run the tests of the core_crypto module including experimental ones
test_core_crypto:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --no-default-features --features=experimental,zk-pok -p tfhe -- core_crypto::
    @if [[ "{{ AVX512_SUPPORT }}" == "ON" ]]; then \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
            --features=experimental,zk-pok -p tfhe -- core_crypto::; \
    fi

# Run tfhe-csprng tests
test_tfhe_csprng:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-csprng

# Run tfhe-csprng tests on an emulated big endian system
test_tfhe_csprng_big_endian: install_cargo_cross
    RUSTFLAGS="" cross test --profile {{ CARGO_PROFILE }} \
        -p tfhe-csprng --target=powerpc64-unknown-linux-gnu

# Run the dieharder test suite on our CSPRNG implementation
dieharder_csprng: install_dieharder build_tfhe_csprng
    ./scripts/dieharder_test.sh

#
# Benchmarks
#

# Run benchmarks for CM-PBS
bench_common_mask: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench cm-bench \
    --features=experimental -p tfhe-benchmark

# Run benchmarks for keyswitch
bench_ks: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-ks \
    --features=boolean,shortint,internal-keycache -p tfhe-benchmark

# Run benchmarks for PBS
bench_pbs: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-pbs \
    --features=boolean,shortint,internal-keycache -p tfhe-benchmark

# Run benchmarks for KS-PBS
bench_ks_pbs: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-ks-pbs \
    --features=boolean,shortint,internal-keycache -p tfhe-benchmark

# Run benchmarks for PBS using FFT 128 bits
bench_pbs128: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-pbs128 \
    --features=boolean,shortint,internal-keycache -p tfhe-benchmark

# Run function to generate keys and cache them for core_crypto tests
gen_key_cache_core_crypto:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --tests --profile {{ CARGO_PROFILE }} \
        --features=experimental,internal-keycache -p tfhe -- --nocapture \
        core_crypto::keycache::generate_keys
