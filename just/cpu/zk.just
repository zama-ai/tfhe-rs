# Recipes of the zk module of tfhe and of tfhe-zk-pok: tests and benchmarks

# Run the tests for the zk module of the TFHE-rs crate
test_zk: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,zk-pok -p tfhe -- zk::

# Run tfhe-zk-pok tests
test_zk_pok:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok

bench_msm_zk: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench zk-msm \
    --features=zk-pok -p tfhe-benchmark --profile release --

# Run benchmarks for integer encryption with ZK proofs
bench_integer_zk: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-zk-pke \
    --features=integer,internal-keycache,zk-pok,pbs-stats \
    -p tfhe-benchmark --

# Run benchmarks for the tfhe_zk_pok crate
bench_tfhe_zk_pok: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench zk-pke-v1 --bench zk-pke-v2 \
    --features=zk-pok -p tfhe-benchmark --
