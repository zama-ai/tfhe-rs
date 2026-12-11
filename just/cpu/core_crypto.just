# Recipes of the core_crypto layer and of tfhe-csprng: builds and tests

# Build core_crypto without experimental features
[group('build')]
build_core:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --no-default-features -p tfhe
    @if [[ "{{ AVX512_SUPPORT }}" == "ON" ]]; then \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
            --features=avx512 -p tfhe; \
    fi

# Build core_crypto with experimental features
[group('build')]
build_core_experimental:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --no-default-features --features=experimental -p tfhe
    @if [[ "{{ AVX512_SUPPORT }}" == "ON" ]]; then \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
            --features=experimental,avx512 -p tfhe; \
    fi

# Build tfhe_csprng
[group('build')]
build_tfhe_csprng:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        -p tfhe-csprng --all-targets

# Run the tests of the core_crypto module including experimental ones
[group('test')]
test_core_crypto:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --no-default-features --features=experimental,zk-pok -p tfhe -- core_crypto::
    @if [[ "{{ AVX512_SUPPORT }}" == "ON" ]]; then \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
            --features=experimental,zk-pok -p tfhe -- core_crypto::; \
    fi

# Run tfhe-csprng tests
[group('test')]
test_tfhe_csprng:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-csprng

# Run tfhe-csprng tests on an emulated big endian system
[group('test')]
test_tfhe_csprng_big_endian: install_cargo_cross
    RUSTFLAGS="" cross test --profile {{ CARGO_PROFILE }} \
        -p tfhe-csprng --target=powerpc64-unknown-linux-gnu

# Run the dieharder test suite on our CSPRNG implementation
[group('test')]
dieharder_csprng: install_dieharder build_tfhe_csprng
    ./scripts/dieharder_test.sh

#
# Benchmarks
#

# Run function to generate keys and cache them for core_crypto tests
[group('setup')]
gen_key_cache_core_crypto:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --tests --profile {{ CARGO_PROFILE }} \
        --features=experimental,internal-keycache -p tfhe -- --nocapture \
        core_crypto::keycache::generate_keys
