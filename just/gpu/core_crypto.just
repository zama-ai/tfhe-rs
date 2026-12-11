# core_crypto recipes on the GPU backend: tests and keyswitch/PBS benchmarks.

# Run the tests of the core_crypto module including experimental on the gpu backend
test_core_crypto_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=gpu -p tfhe -- core_crypto::gpu::
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --doc --profile {{ CARGO_PROFILE }} \
        --features=gpu -p tfhe -- core_crypto::gpu::

# Run only the multi-bit core_crypto tests on the gpu backend
test_core_crypto_gpu_multibit: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=gpu,gpu-experimental-pbs -p tfhe \
        -E 'test(/core_crypto::gpu::.*multi_bit/)'

# Run benchmarks for keyswitch on GPU backend
bench_ks_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-ks \
    --features=boolean,shortint,gpu,internal-keycache -p tfhe-benchmark --profile release_lto_off

# Run benchmarks for PBS on GPU backend
bench_pbs_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-pbs \
    --features=boolean,shortint,gpu,internal-keycache -p tfhe-benchmark --profile release_lto_off

# Run benchmarks for KS-PBS on GPU backend
bench_ks_pbs_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_PARAMS_SET={{ BENCH_PARAMS_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-ks-pbs \
    --features=boolean,shortint,gpu,internal-keycache -p tfhe-benchmark --profile release_lto_off

# Run benchmarks for PBS using FFT 128 bits on GPU
bench_pbs128_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench core_crypto-pbs128 \
    --features=boolean,shortint,gpu,internal-keycache -p tfhe-benchmark --profile release_lto_off
