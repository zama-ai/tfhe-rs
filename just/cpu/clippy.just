# Clippy recipes of the tfhe crate and of the other workspace crates, and the recipes running
# several of them

# Run clippy lints on core_crypto with and without experimental features
clippy_core: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=experimental \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --no-default-features \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --no-default-features \
        --features=experimental \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=zk-pok \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints enabling the shortint features
clippy_shortint: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint \
        --all-targets \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint,experimental \
        --all-targets \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=zk-pok,shortint \
        --all-targets \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints enabling the integer features
clippy_integer: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=integer \
        --all-targets \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=integer,experimental \
        --all-targets \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints enabling the shortint, integer
clippy: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=shortint,integer \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints enabling the shortint and the C API
clippy_c_api: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint-c-api,high-level-c-api \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints on the forward compat matrix crates
clippy_forward_compat: install_rs_check_toolchain
    for manifest in `find utils/tfhe-forward-compat-matrices -name Cargo.toml`; do \
        echo "clippy $manifest"; \
        RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
            --manifest-path $manifest -- --no-deps -D warnings; \
    done

# Run clippy on the workspace level tests
clippy_ws_tests: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --tests \
        -p tests --features=shortint,integer,zk-pok,strings -- --no-deps -D warnings

# Run clippy lints on all targets (benches, examples, etc.)
clippy_all_targets: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=shortint,integer,internal-keycache,zk-pok,strings,pbs-stats \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=shortint,integer,internal-keycache,zk-pok,strings,pbs-stats,experimental,experimental-graph \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints on tfhe-csprng
clippy_tfhe_csprng: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=parallel,software-prng -p tfhe-csprng -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=parallel -p tfhe-csprng -- --no-deps -D warnings

# Run clippy lints on each module of tfhe-experimental
clippy_experimental: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=boolean,internal-keycache \
        -p tfhe-experimental -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=crt,internal-keycache \
        -p tfhe-experimental -- --no-deps -D warnings

# Run clippy lints on tfhe-zk-pok
clippy_zk_pok: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-zk-pok -- --no-deps -D warnings

# Run clippy lints on param_dedup tool
clippy_param_dedup: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p param_dedup -- --no-deps -D warnings

# WARNING: This target is not directly run in CI. When adding a subtarget here,
# MAKE SURE TO ALSO ADD IT TO A PCC BATCH BELOW
# Run all clippy targets
clippy_all: clippy_rustdoc clippy clippy_shortint clippy_integer clippy_all_targets clippy_c_api clippy_js_wasm_api clippy_tasks clippy_core clippy_tfhe_csprng clippy_experimental clippy_zk_pok clippy_zk_pok_wasm clippy_trivium clippy_princev2 clippy_versionable clippy_safe_serialize clippy_tfhe_lints clippy_ws_tests clippy_bench clippy_param_dedup clippy_benchmark_spec clippy_benchmark_spec_js clippy_benchmark_parser clippy_data_extractor clippy_test_vectors clippy_backward_compat_data clippy_wasm_par_mq clippy_fuzz

# Run main clippy targets
clippy_fast: clippy_rustdoc clippy clippy_all_targets clippy_c_api clippy_js_wasm_api clippy_tasks clippy_core clippy_tfhe_csprng
