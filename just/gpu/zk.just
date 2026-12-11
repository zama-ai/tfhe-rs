# Zero-knowledge proof recipes on the GPU backend: zk-cuda-backend build and tests, sanitizers, zk-pok
# and integer zk tests, and benchmarks.

ZKCUDA_BUILD := ZKCUDA_SRC + "/build"
ZKCUDARS_SRC := "backends/zk-cuda-backend/src"

# Run semver checks on zk-cuda-backend
semver_check_zk_cuda_backend:
    cargo install cargo-semver-checks@{{ CARGO_SEMVER_CHECKS_VERSION }} --locked
    DOCS_RS=1 cargo semver-checks --package zk-cuda-backend

# Run the internal tests of the CUDA ZK backend
test_zk_cuda_backend:
    mkdir -p "{{ ZKCUDA_BUILD }}" && \
        cd "{{ ZKCUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
        make -j "{{ CPU_COUNT }}" && \
        make test
    cd "{{ ZKCUDARS_SRC }}" && \
        cargo test --release

# Build and run ZK CUDA backend tests with Compute Sanitizer racecheck
test_zk_cuda_backend_race_check:
    mkdir -p "{{ ZKCUDA_BUILD }}" && \
        cd "{{ ZKCUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
        make -j "{{ CPU_COUNT }}" test_fp test_fp2 test_msm test_point_ops && \
        for t in test_fp test_fp2 test_msm test_point_ops; do \
            compute-sanitizer --tool racecheck --target-processes all \
                ./tests_and_benchmarks/tests/$t || exit 1; \
        done

# Build and run ZK CUDA backend tests with Compute Sanitizer memcheck
test_zk_cuda_backend_memcheck:
    mkdir -p "{{ ZKCUDA_BUILD }}" && \
        cd "{{ ZKCUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
        make -j "{{ CPU_COUNT }}" test_fp test_fp2 test_msm test_point_ops && \
        for t in test_fp test_fp2 test_msm test_point_ops; do \
            compute-sanitizer --tool memcheck --leak-check=full \
                --error-exitcode=1 --target-processes=all \
                ./tests_and_benchmarks/tests/$t || exit 1; \
        done

# Run compute-sanitizer memcheck on Rust zk-pok GPU tests
test_zk_pok_gpu_sanitizer: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    export SANITIZER_CARGO_PACKAGE=tfhe-zk-pok && \
    export SANITIZER_CARGO_FEATURES_GPU=gpu && \
    export SANITIZER_TEST_FILTER_GPU='gpu::' && \
    export SANITIZER_TEST_EXCLUDES_GPU='conversion_roundtrip|scalar_validation|long_run' && \
    export SANITIZER_TEST_EXE_GLOB='tfhe_zk_pok-*' && \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --gpu

# Run valgrind on Rust zk-pok GPU tests (CPU-side leaks)
test_zk_pok_gpu_valgrind: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    export SANITIZER_CARGO_PACKAGE=tfhe-zk-pok && \
    export SANITIZER_CARGO_FEATURES_GPU_DEBUG=gpu && \
    export SANITIZER_TEST_FILTER_CPU='gpu::' && \
    export SANITIZER_TEST_EXCLUDES_CPU='conversion_roundtrip|scalar_validation|long_run' && \
    export SANITIZER_TEST_EXE_GLOB='tfhe_zk_pok-*' && \
    export TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE && \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --cpu

# Run tfhe-zk-pok GPU-accelerated tests
test_zk_pok_experimental_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok --features gpu -- gpu --skip long_run

# Run long-run ZK GPU/CPU equivalence tests (multiple seeds)
test_zk_pok_experimental_long_run_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok --features gpu -- \
        test_pke_v2_long_run --test-threads=1 --nocapture

test_zk_pok_experimental_short_run_gpu:
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok --features gpu -- \
        test_pke_v2_gpu_cpu_equivalence --test-threads=1 --nocapture

# Run tfhe-zk-pok tests
test_integer_zk_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,zk-pok,gpu -p tfhe -- \
        integer::gpu::zk::

# Run tfhe-zk-pok tests
test_integer_zk_experimental_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,zk-pok,gpu,gpu-zk -p tfhe -- \
        integer::gpu::zk::

# Run all GPU MSM integration tests (CPU vs GPU comparison + integration test)
test_zk_cuda: test_zk_cuda_backend test_zk_pok_experimental_gpu test_integer_zk_gpu test_integer_zk_experimental_gpu

# GPU benchmarks need --profile release for correct measurements
bench_msm_zk_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench zk-msm \
    --features=gpu,gpu-zk,zk-pok -p tfhe-benchmark --profile release -- zk::cuda::msm

# GPU benchmarks need --profile release for correct measurements
bench_integer_zk_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-zk-pke \
    --features=integer,internal-keycache,gpu,pbs-stats,zk-pok -p tfhe-benchmark --profile release --

# GPU benchmarks need --profile release for correct measurements
bench_integer_zk_experimental_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-zk-pke \
    --features=integer,internal-keycache,gpu,gpu-zk,pbs-stats,zk-pok -p tfhe-benchmark --profile release --

# Run benchmarks for the tfhe_zk_pok crate using GPU acceleration
bench_tfhe_zk_pok_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench zk-pke-v1 --bench zk-pke-v2 \
    --features=gpu-zk -p tfhe-benchmark --profile release
