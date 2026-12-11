# GPU recipes shared by every layer: CUDA backend lint, format, check, build and test, sanitizers,
# summary benchmarks and the GPU pre-commit checks.

# tfhe-cuda-backend
TFHECUDA_SRC := "backends/tfhe-cuda-backend/cuda"
TFHECUDA_BUILD := TFHECUDA_SRC + "/build"
ZKCUDA_SRC := "backends/zk-cuda-backend/cuda"
SEMGREP_LINT_VENV := "venv_semgrep_lint"
GPU_WORKFLOWS_TABLE_VENV := "venv_gpu_workflows_table"

# Create venv with semgrep and the python requirements of the GPU lint checks
semgrep_lint_setup_venv:
    ./scripts/python_venv.sh create-with-requirements "{{ SEMGREP_LINT_VENV }}" scripts/gpu-lint-requirements.txt

# Run semgrep and lint checks on CUDA backend code
semgrep_and_lint_gpu_code: semgrep_lint_setup_venv
    find "{{ TFHECUDA_SRC }}" -name '*.h' -o -name '*.cuh' -o -name '*.cu' \
        | grep -v '/cmake-build-debug/' \
        | grep -v '/build/' \
        | xargs {{ SEMGREP_LINT_VENV }}/bin/semgrep --error --config "{{ TFHECUDA_SRC }}/.semgrep/release-ordering.yaml" --scan-unknown-extensions
    {{ SEMGREP_LINT_VENV }}/bin/python "scripts/gpu/check_scratch_cleanup.py"

# Run semver checks on tfhe-cuda-backend
semver_check_cuda_backend:
    cargo install cargo-semver-checks@{{ CARGO_SEMVER_CHECKS_VERSION }} --locked
    DOCS_RS=1 cargo semver-checks --package tfhe-cuda-backend

# Run semver checks on tfhe-cuda-common
semver_check_cuda_common:
    cargo install cargo-semver-checks@{{ CARGO_SEMVER_CHECKS_VERSION }} --locked
    DOCS_RS=1 cargo semver-checks --package tfhe-cuda-common

# Check that new code is documented with doxygen style-comments
check_documentation_up_to_date_gpu: setup_python_venv
    {{ PYTHON_VENV }}/bin/python ci/check_doxygen_gpu.py

# Create venv with the python requirements of the GPU workflows table
gpu_workflows_table_setup_venv:
    ./scripts/python_venv.sh create-with-requirements "{{ GPU_WORKFLOWS_TABLE_VENV }}" ci/gpu_workflows_table_requirements.txt

# Generate a PDF table of GPU CI workflows from workflow YAML files
gpu_workflows_report_pdf: gpu_workflows_table_setup_venv
    {{ GPU_WORKFLOWS_TABLE_VENV }}/bin/python ci/gpu_workflows_table.py | {{ GPU_WORKFLOWS_TABLE_VENV }}/bin/python ci/csv_to_ods.py workflows_auto.ods
    libreoffice --headless --convert-to pdf workflows_auto.ods

# Format rust and cuda code
fmt_gpu: install_rs_check_toolchain
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" fmt
    cd "{{ TFHECUDA_SRC }}" && ./format_tfhe_cuda_backend.sh
    cd "{{ ZKCUDA_SRC }}" && ./format_zk_cuda_backend.sh

# Check rust and cuda code format
check_fmt_gpu: install_rs_check_toolchain
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" fmt --check
    cd "{{ TFHECUDA_SRC }}" && ./format_tfhe_cuda_backend.sh -c
    cd "{{ ZKCUDA_SRC }}" && ./format_zk_cuda_backend.sh -c

# Run clippy lints on tfhe with "gpu" enabled, once with production-only features and once with experimental features
clippy_gpu: install_rs_check_toolchain
    @printf '\n\nRunning clippy_gpu with production-only features (gpu)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint,integer,internal-keycache,gpu,gpu-zk,pbs-stats,zk-pok \
        --all-targets \
        -p tfhe -- --no-deps -D warnings
    @printf '\n\nRunning clippy_gpu with production and experimental features (gpu + gpu-experimental-pbs)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,pbs-stats,zk-pok \
        --all-targets \
        -p tfhe -- --no-deps -D warnings

# Run check on tfhe with "gpu" enabled, once with production-only features and once with experimental features
check_gpu: install_rs_check_toolchain
    @printf '\n\nRunning check_gpu with production-only features (gpu)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" check \
        --features=shortint,integer,internal-keycache,gpu,gpu-zk,pbs-stats \
        --all-targets \
        -p tfhe
    @printf '\n\nRunning check_gpu with production and experimental features (gpu + gpu-experimental-pbs)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" check \
        --features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,pbs-stats \
        --all-targets \
        -p tfhe

# Run clippy lints on doctests enabling the shortint, integer and zk-pok, once with production-only features and once with experimental features
clippy_rustdoc_gpu: install_rs_check_toolchain
    if [[ "{{ OS }}" != "Linux" ]]; then \
        echo "WARNING: skipped clippy_rustdoc_gpu, unsupported OS {{ OS }}"; \
        exit 0; \
    fi && \
    printf '\n\nRunning clippy_rustdoc_gpu with production-only features (gpu)\n\n\n' && \
    CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
        cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" test --doc \
        --features=shortint,integer,zk-pok,pbs-stats,strings,experimental,experimental-graph,gpu,gpu-zk \
        -p tfhe -- --nocapture && \
    printf '\n\nRunning clippy_rustdoc_gpu with production and experimental features (gpu + gpu-experimental-pbs)\n\n\n' && \
    CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
        cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" test --doc \
        --features=shortint,integer,zk-pok,pbs-stats,strings,experimental,experimental-graph,gpu,gpu-zk,gpu-experimental-pbs \
        -p tfhe -- --nocapture

# Run clippy lints on the tfhe-cuda-backend
clippy_cuda_backend: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-cuda-backend -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p zk-cuda-backend -- --no-deps -D warnings

# Check rust bindings are up to date for tfhe-cuda-backend and tfhe-cuda-common
check_rust_bindings_did_not_change:
    cargo build -p tfhe-cuda-backend && {{ JUST }} fmt_gpu && \
    git diff --quiet HEAD -- backends/tfhe-cuda-backend/src/bindings.rs || \
    ( echo "Generated bindings have changed! Please run 'git add backends/tfhe-cuda-backend/src/bindings.rs' \
    and commit the changes." && exit 1 )
    git diff --quiet HEAD -- backends/tfhe-cuda-common/src/cuda_bind.rs || \
    ( echo "Generated bindings have changed! Please run 'git add backends/tfhe-cuda-common/src/cuda_bind.rs' \
    and commit the changes." && exit 1 )

# Run the internal tests of the CUDA backend
test_cuda_backend:
    mkdir -p "{{ TFHECUDA_BUILD }}" && \
        cd "{{ TFHECUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON && \
        make -j "{{ CPU_COUNT }}" && \
        make test

# Build the CUDA backend with experimental PBS and run only the multi-bit gtests
test_cuda_backend_multibit:
    mkdir -p "{{ TFHECUDA_BUILD }}" && \
        cd "{{ TFHECUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON \
            -DTFHE_CUDA_EXPERIMENTAL_PBS=ON && \
        make -j "{{ CPU_COUNT }}" && \
        ./tests_and_benchmarks/tests/test_tfhe_cuda_backend --gtest_filter='MultiBit*'

# Run the tests of the core_crypto module including experimental on the gpu backend
test_gpu: test_core_crypto_gpu test_integer_gpu test_cuda_backend test_zk_cuda_backend

# Build the CUDA backend GTest binary used by the compute-sanitizer targets
build_gpu_sanitizer_gtest:
    mkdir -p "{{ TFHECUDA_BUILD }}" && \
        cd "{{ TFHECUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON \
            -DTFHE_CUDA_EXPERIMENTAL_PBS=ON && \
        make -j "{{ CPU_COUNT }}" test_tfhe_cuda_backend

# Run compute-sanitizer racecheck on GPU tests (Rust u128 PBS + CUDA backend GTest PBS/KS)
test_gpu_racecheck: install_cargo_nextest build_gpu_sanitizer_gtest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    SANITIZER_GTEST_EXE="{{ justfile_directory() }}/{{ TFHECUDA_BUILD }}/tests_and_benchmarks/tests/test_tfhe_cuda_backend" \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --racecheck

# Run compute-sanitizer initcheck on GPU tests (Rust u128 PBS + CUDA backend GTest PBS/KS)
test_gpu_initcheck: install_cargo_nextest build_gpu_sanitizer_gtest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    SANITIZER_GTEST_EXE="{{ justfile_directory() }}/{{ TFHECUDA_BUILD }}/tests_and_benchmarks/tests/test_tfhe_cuda_backend" \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --initcheck

# Run compute-sanitizer synccheck on GPU tests (Rust u128 PBS + CUDA backend GTest PBS/KS)
test_gpu_synccheck: install_cargo_nextest build_gpu_sanitizer_gtest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    SANITIZER_GTEST_EXE="{{ justfile_directory() }}/{{ TFHECUDA_BUILD }}/tests_and_benchmarks/tests/test_tfhe_cuda_backend" \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --synccheck

# The relaxed flavor is opted into process-wide, and the 128-bit PBS panics on any
# shape other than the noise-squashing one, so the filter is narrowed to the single
# classical PBS128 test instead of the default racecheck set. Needs an sm_90 GPU.
# Run compute-sanitizer racecheck on the 128-bit PBS with the relaxed (host-driven TBC) flavor
test_gpu_racecheck_relaxed_pbs128: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    export TFHE_RS_GPU_PBS128_RELAXED=1 && \
    export SANITIZER_TEST_FILTER_GPU_RACECHECK='test_bootstrap_u128_with_squashing' && \
    export SANITIZER_TEST_EXCLUDES_GPU_RACECHECK='' && \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --racecheck

# Run compute-sanitizer initcheck on the 128-bit PBS with the relaxed (host-driven TBC) flavor
test_gpu_initcheck_relaxed_pbs128: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    export TFHE_RS_GPU_PBS128_RELAXED=1 && \
    export SANITIZER_TEST_FILTER_GPU_INITCHECK='test_bootstrap_u128_with_squashing' && \
    export SANITIZER_TEST_EXCLUDES_GPU_INITCHECK='' && \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --initcheck

# Run compute-sanitizer synccheck on the 128-bit PBS with the relaxed (host-driven TBC) flavor
test_gpu_synccheck_relaxed_pbs128: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    export TFHE_RS_GPU_PBS128_RELAXED=1 && \
    export SANITIZER_TEST_FILTER_GPU_SYNCCHECK='test_bootstrap_u128_with_squashing' && \
    export SANITIZER_TEST_EXCLUDES_GPU_SYNCCHECK='' && \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --synccheck

# Build tests in debug without running them, once with production-only features and once with experimental features
check_compile_tests_benches_gpu:
    @printf '\n\nRunning check_compile_tests_benches_gpu with production-only features (gpu)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --no-run \
        --features=experimental,shortint,integer,internal-keycache,gpu,zk-pok \
        -p tfhe
    @printf '\n\nRunning check_compile_tests_benches_gpu with production and experimental features (gpu + gpu-experimental-pbs)\n\n\n'
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --no-run \
        --features=experimental,shortint,integer,internal-keycache,gpu,zk-pok,gpu-experimental-pbs \
        -p tfhe
    @printf '\n\nBuilding the CUDA backend tests and benchmarks with production-only features\n\n\n'
    mkdir -p "{{ TFHECUDA_BUILD }}" && \
        cd "{{ TFHECUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Debug -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON -DTFHE_CUDA_BACKEND_BUILD_BENCHMARKS=ON \
            -DTFHE_CUDA_EXPERIMENTAL_PBS=OFF && \
        make -j "{{ CPU_COUNT }}"
    @printf '\n\nBuilding the CUDA backend tests and benchmarks with production and experimental features\n\n\n'
    mkdir -p "{{ TFHECUDA_BUILD }}" && \
        cd "{{ TFHECUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Debug -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON -DTFHE_CUDA_BACKEND_BUILD_BENCHMARKS=ON \
            -DTFHE_CUDA_EXPERIMENTAL_PBS=ON && \
        make -j "{{ CPU_COUNT }}"

# Run clippy lints on tfhe-benchmark (the "gpu" feature of tfhe-benchmark always implies tfhe's "gpu-experimental-pbs")
clippy_bench_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=gpu,boolean,shortint,integer,internal-keycache,pbs-stats,zk-pok \
        -p tfhe-benchmark -- --no-deps -D warnings

# Run summary benchmarks on GPU
bench_summary_gpu: install_rs_check_toolchain
    # Arithmetic operations: addition, multiplication, division, comparison
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR=FAST_DEFAULT __TFHE_RS_BENCH_BIT_SIZES_SET=FAST __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::add|::mul|::gt|::div_rem'

    # Noise squash
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-noise-squash \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::noise_squash::'

    # Noise squash and compression
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-noise-squash \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::decomp_noise_squash_comp::'

    # The ERC7984 benchmarks below only run in latency mode. This is because
    # summary benchmarks must use the multi-process-multi-group throughput target
    # to measure throughput. That target must be followed by specific post-processing steps.
    # Thus that target is run in a separate step in benchmark_summary.yml.
    # ERC7984
    if [[ "{{ BENCH_TYPE }}" == "latency" || "{{ BENCH_TYPE }}" == "both" ]]; then \
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE=latency __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,gpu,internal-keycache -p tfhe-benchmark --profile release_lto_off -- '::transfer::overflow'; \
    fi

    # ERC7984 (all transfer flavors)
    if [[ "{{ BENCH_TYPE }}" == "latency" || "{{ BENCH_TYPE }}" == "both" ]]; then \
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE=latency __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,gpu,internal-keycache -p tfhe-benchmark --profile release_lto_off -- '::transfer::'; \
    fi

    # DEX
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-dex \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::no_cmux::'

    # ZK
    # Proof and verify are done on GPUs (gpu-zk enables the GPU prover and verifier)
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR=fast_default __TFHE_RS_BENCH_BIT_SIZES_SET=fast \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-zk-pke \
    --features=integer,internal-keycache,gpu,gpu-zk,pbs-stats,zk-pok -p tfhe-benchmark --

    # Compression
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-glwe_packing_compression \
    --features=integer,internal-keycache,gpu,pbs-stats -p tfhe-benchmark --profile release_lto_off --

    # Bitonic shuffle (64b/16b, 64b/32b, 160b/16b value/key @ 16 elements)
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-bitonic-shuffle \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- 'tfhe::hlapi::bitonic_shuffle::cuda::'

    # Key-Value store (summary: N=64, u64 key, u64 value)
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-kvstore \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- 'kv_store::(get|update|map)::'

    # Vector find (contains + match_value, FheUint64 + FheUint8, @ 50 and 1000 elements)
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-vector-find \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# pcc stands for pre commit checks for GPU compilation
pcc_gpu: check_rust_bindings_did_not_change clippy_rustdoc_gpu clippy_gpu clippy_cuda_backend clippy_bench_gpu check_compile_tests_benches_gpu test_integer_hl_test_gpu_check_warnings check_publish_dry_run

# fast version of pre commit checks for GPU compilation
pcc_gpu_ci: check_rust_bindings_did_not_change clippy_rustdoc_gpu clippy_gpu clippy_cuda_backend clippy_bench_gpu test_integer_hl_test_gpu_check_warnings check_publish_dry_run
