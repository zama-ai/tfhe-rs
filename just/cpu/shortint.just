# Recipes of the shortint layer and of the boolean module of tfhe-experimental: builds and
# tests

GEN_KEY_CACHE_MULTI_BIT_ONLY := env("GEN_KEY_CACHE_MULTI_BIT_ONLY", "FALSE")
MULTI_BIT_ONLY := if GEN_KEY_CACHE_MULTI_BIT_ONLY == "TRUE" { "--multi-bit-only" } else { "" }

# Build the boolean module of tfhe-experimental
[group('build')]
build_boolean:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --features=boolean -p tfhe-experimental --all-targets

# Build with shortint enabled
[group('build')]
build_shortint:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --all-targets

# Run the tests of the boolean module of tfhe-experimental
[group('test')]
test_boolean:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=boolean,internal-keycache -p tfhe-experimental -- boolean::

# Run the tests for shortint ci
[group('test')]
test_shortint_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/shortint-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --tfhe-package "tfhe"

# Run the tests for shortint ci running only multibit tests
[group('test')]
test_shortint_multi_bit_ci: install_cargo_nextest
    BIG_TESTS_INSTANCE="{{ BIG_TESTS_INSTANCE }}" \
    FAST_TESTS="{{ FAST_TESTS }}" \
        ./scripts/shortint-tests.sh \
        --cargo-profile "{{ CARGO_PROFILE }}" --multi-bit --tfhe-package "tfhe"

# Run all the tests for shortint
[group('test')]
test_shortint:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,internal-keycache -p tfhe -- shortint::

# Run the script to generate keys and cache them for shortint tests
[group('setup')]
gen_key_cache:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo run --profile {{ CARGO_PROFILE }} \
        --example generates_test_keys \
        --features=shortint,experimental,internal-keycache -p tfhe \
        -- {{ MULTI_BIT_ONLY }}
