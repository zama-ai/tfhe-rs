# core_crypto recipes on the GPU backend: tests.

# Run the tests of the core_crypto module including experimental on the gpu backend
[group('test')]
test_core_crypto_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=gpu -p tfhe -- core_crypto::gpu::
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --doc --profile {{ CARGO_PROFILE }} \
        --features=gpu -p tfhe -- core_crypto::gpu::

# Run only the multi-bit core_crypto tests on the gpu backend
[group('test')]
test_core_crypto_gpu_multibit: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=gpu,gpu-experimental-pbs -p tfhe \
        -E 'test(/core_crypto::gpu::.*multi_bit/)'
