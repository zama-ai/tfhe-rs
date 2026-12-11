# HPU (FPGA) backend: hpu_sim installation, clippy, tests on the v80 board or the simulation model,
# benchmarks.

# Install Hpu simulation binary
install_hpu_sim: install_rs_check_toolchain
    @hpu_sim --help > /dev/null 2>&1 || \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" install hpu_sim --git https://github.com/zama-ai/hpu_sim --locked --rev 09d7a24b644269fac8640f81dc9d05304b97eeaa || \
    ( echo "Unable to install hpu_sim, unknown error." && exit 1 )

# Run clippy lints on tfhe with "hpu" enabled
clippy_hpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint,integer,internal-keycache,hpu,pbs-stats \
        --all-targets \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints on tfhe with "gpu" and "hpu" enabled, once with production-only features and once with experimental features
clippy_gpu_hpu: install_rs_check_toolchain
    @printf '\n\nRunning clippy_gpu_hpu with production-only features (gpu + hpu)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint,integer,internal-keycache,gpu,gpu-zk,hpu,pbs-stats,zk-pok \
        --all-targets \
        -p tfhe -- --no-deps -D warnings
    @printf '\n\nRunning clippy_gpu_hpu with production and experimental features (gpu + hpu + gpu-experimental-pbs)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,hpu,pbs-stats,zk-pok \
        --all-targets \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints on the tfhe-hpu-backend
clippy_hpu_backend: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-hpu-backend -- --no-deps -D warnings

# Run the tests for integer ci on hpu backend
test_integer_hpu_ci: install_cargo_nextest
    cargo test --release -p tfhe --features hpu-v80 --test hpu

# Run the tests for integer ci on hpu backend and simulation model
test_integer_hpu_sim_ci: install_cargo_nextest install_hpu_sim
    set -m; \
    source ./setup_hpu.sh --config sim ; \
    coproc HPU_SIM { {{ HPU_SIM_DFLT }} --compute-params TUniform64bPFail64Psi64 > hpu_sim.log 2>&1; }; \
    HPU_TEST_ITER=1 \
    cargo test --profile devo -p tfhe --features hpu --test hpu -- u32 --skip multi_hpu --skip mhdma; \
    RET=$?; \
    kill -- -$HPU_SIM_PID 2>/dev/null; \
    exit $RET

# Run multi_hpu tests on hpu backend and simulation model
test_multi_hpu_sim_ci: install_cargo_nextest install_hpu_sim
    set -m; \
    source ./setup_hpu.sh --config multi_sim ; \
    coproc HPU_SIM { {{ HPU_SIM_DFLT }} --compute-params TUniform64bPFail64Psi64 > hpu_sim.log 2>&1; }; \
    HPU_TEST_ITER=1 \
    cargo test --profile devo -p tfhe --features hpu --test hpu -- multi_hpu_u32 mhdma_u32; \
    RET=$?; \
    kill -- -$HPU_SIM_PID 2>/dev/null; \
    exit $RET

# Run the quick tests for integer ci on hpu backend and simulation model.
test_integer_hpu_sim_ci_fast: install_cargo_nextest install_hpu_sim
    set -m; \
    source ./setup_hpu.sh --config sim ; \
    coproc HPU_SIM { {{ HPU_SIM_DFLT }} --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
    HPU_TEST_ITER=1 \
    cargo test --profile devo -p tfhe --features hpu --test hpu -- u8 --skip multi_hpu; \
    RET=$?; \
    kill -- -$HPU_SIM_PID 2>/dev/null; \
    exit $RET

# Run the quick multi_hpu tests on hpu backend and simulation model.
test_multi_hpu_sim_ci_fast: install_cargo_nextest install_hpu_sim
    set -m; \
    source ./setup_hpu.sh --config multi_sim ; \
    coproc HPU_SIM { {{ HPU_SIM_DFLT }} --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
    HPU_TEST_ITER=1 \
    cargo test --profile devo -p tfhe --features hpu --test hpu -- multi_hpu_u8; \
    RET=$?; \
    kill -- -$HPU_SIM_PID 2>/dev/null; \
    exit $RET

# Run tests for HPU from the .md documentation
test_user_doc_hpu:
    if [ "{{ HPU_CONFIG }}" = "v80" ]; then \
        source ./setup_hpu.sh --config {{ HPU_CONFIG }}; \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
            --features=internal-keycache,integer,hpu,hpu-v80 -p tfhe \
            -- test_user_docs::; \
    else \
        set -m; \
        source ./setup_hpu.sh --config {{ HPU_CONFIG }}; \
        coproc HPU_SIM { {{ HPU_SIM_DFLT }} --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
            --features=internal-keycache,integer,hpu -p tfhe \
            -- test_user_docs:: ; \
        RET=$?; \
        kill -- -$HPU_SIM_PID 2>/dev/null; \
        exit $RET; \
    fi

# Run clippy lints on tfhe-benchmark
clippy_bench_hpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=hpu,shortint,integer,internal-keycache,pbs-stats \
        -p tfhe-benchmark -- --no-deps -D warnings

# Run benchmarks for integer on HPU backend
bench_integer_hpu: install_rs_check_toolchain
    source ./setup_hpu.sh --config {{ HPU_CONFIG }}; \
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,internal-keycache,pbs-stats,hpu,hpu-v80 -p tfhe-benchmark -- --quick

# Run benchmarks for HLAPI operations on HPU
bench_hlapi_unsigned_hpu: install_rs_check_toolchain
    source ./setup_hpu.sh --config {{ HPU_CONFIG }}; \
    RUSTFLAGS="{{ RUSTFLAGS }}" \
    __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi_unsigned \
    --features=integer,internal-keycache,hpu,hpu-v80,pbs-stats -p tfhe-benchmark --

# Run benchmarks for ECR20 operations on HPU
bench_hlapi_erc7984_hpu: install_rs_check_toolchain
    source ./setup_hpu.sh --config {{ HPU_CONFIG }}; \
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,internal-keycache,hpu,hpu-v80,pbs-stats -p tfhe-benchmark -- --quick

# Pull the hpu files
pull_hpu_files:
    ./scripts/pull_lfs_data.sh backends/tfhe-hpu-backend/

# pcc stands for pre commit checks for HPU compilation
pcc_hpu: clippy_hpu clippy_hpu_backend
