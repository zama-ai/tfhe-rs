# Noise and pfail check tests (CPU, GPU and the parameter set recorded in database).

NOISE_CHECK_RECORDED_PARAM := env("NOISE_CHECK_RECORDED_PARAM", "test_meta_param_cpu_2_2_ks_pbs_pke_to_small_zkv2_tuniform_2m128")

# Run dedicated noise and pfail check tests
test_noise_check:
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,experimental -p tfhe -- sanity_check
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,experimental -p tfhe -- noise_check \
        --test-threads=1 --nocapture

# Run dedicated noise and pfail check tests on gpu backend (non-multi-bit params only)
test_noise_check_gpu: install_cargo_nextest
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu -p tfhe \
        -E 'test(gpu_sanity_check) and not test(multi_bit)'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu -p tfhe --test-threads=1 --no-capture \
        -E 'test(gpu_noise_check) and not test(multi_bit)'

# Run only the multi-bit noise and pfail check tests on gpu backend
test_noise_check_gpu_multibit: install_cargo_nextest
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu,gpu-experimental-pbs -p tfhe \
        -E 'test(gpu_sanity_check) and test(multi_bit)'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,gpu,gpu-experimental-pbs -p tfhe --test-threads=1 --no-capture \
        -E 'test(gpu_noise_check) and test(multi_bit)'

# Run shortint noise and pfail check tests on the parameter set recorded in database
test_noise_check_recorded: install_cargo_nextest
    @# First run the sanity checks to make sure the atomic patterns are correct
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,experimental -p tfhe \
        -E "test(/^shortint::.*::test_sanity_check_.*_{{ NOISE_CHECK_RECORDED_PARAM }}$/)"
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo nextest run --cargo-profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,experimental -p tfhe --no-capture \
        -E "test(/^shortint::.*::test_noise_check_.*_{{ NOISE_CHECK_RECORDED_PARAM }}$/)"
