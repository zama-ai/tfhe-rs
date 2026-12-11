# Zero-knowledge proof recipes on the GPU backend: zk-cuda-backend build and tests, sanitizers, zk-pok
# and integer zk tests.

ZKCUDA_BUILD := ZKCUDA_SRC + "/build"
ZKCUDARS_SRC := "backends/zk-cuda-backend/src"

# Run semver checks on zk-cuda-backend
[group('check')]
semver_check_zk_cuda_backend:
    cargo install cargo-semver-checks@{{ CARGO_SEMVER_CHECKS_VERSION }} --locked
    DOCS_RS=1 cargo semver-checks --package zk-cuda-backend

# Run the internal tests of the CUDA ZK backend
[group('test')]
test_zk_cuda_backend:
    mkdir -p "{{ ZKCUDA_BUILD }}" && \
        cd "{{ ZKCUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
        make -j "{{ CPU_COUNT }}" && \
        make test
    cd "{{ ZKCUDARS_SRC }}" && \
        cargo test --release

# Build and run ZK CUDA backend tests with Compute Sanitizer racecheck
[group('test')]
test_zk_cuda_backend_race_check:
    mkdir -p "{{ ZKCUDA_BUILD }}" && \
        cd "{{ ZKCUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
        make -j "{{ CPU_COUNT }}" test_fp test_fp2 test_msm test_point_ops test_device && \
        for t in test_fp test_fp2 test_msm test_point_ops test_device; do \
            compute-sanitizer --tool racecheck --error-exitcode=1 --target-processes=all \
                ./tests_and_benchmarks/tests/$t || exit 1; \
        done
    cd "{{ ZKCUDARS_SRC }}" && \
        cargo test --release --no-run && \
        compute-sanitizer --tool racecheck --error-exitcode=1 --target-processes=all \
            cargo test --release

# Build and run ZK CUDA backend tests with Compute Sanitizer memcheck
[group('sanitizers')]
test_zk_cuda_backend_memcheck:
    mkdir -p "{{ ZKCUDA_BUILD }}" && \
        cd "{{ ZKCUDA_BUILD }}" && \
        cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
        make -j "{{ CPU_COUNT }}" test_fp test_fp2 test_msm test_point_ops test_device && \
        for t in test_fp test_fp2 test_msm test_point_ops test_device; do \
            compute-sanitizer --tool memcheck --leak-check=full \
                --error-exitcode=1 --target-processes=all \
                ./tests_and_benchmarks/tests/$t || exit 1; \
        done
    cd "{{ ZKCUDARS_SRC }}" && \
        cargo test --release --no-run && \
        compute-sanitizer --tool memcheck --leak-check=full \
            --error-exitcode=1 --target-processes=all \
            cargo test --release

# Run compute-sanitizer memcheck on Rust zk-pok GPU tests
[group('sanitizers')]
test_zk_pok_gpu_sanitizer: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    export SANITIZER_CARGO_PACKAGE=tfhe-zk-pok && \
    export SANITIZER_CARGO_FEATURES_GPU=gpu && \
    export SANITIZER_TEST_FILTER_GPU='gpu::|proofs::pke_v2::tests::|curve_api::msm::' && \
    export SANITIZER_TEST_EXCLUDES_GPU='conversion_roundtrip|infinity_round_trip|fp_modulus_wrapper|msm_gpu_length_mismatch|scalar_validation|long_run|test_compute_crs_params|test_crs_usable|pke_v2::tests::(test_pke|test_pke_legacy_hash|test_pke_bad_noise|test_big_params)$' && \
    export SANITIZER_TEST_EXE_GLOB='tfhe_zk_pok-*' && \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --memcheck

# Run valgrind on Rust zk-pok GPU tests (CPU-side leaks)
[group('sanitizers')]
test_zk_pok_gpu_valgrind: install_cargo_nextest
    export RUSTFLAGS="-C target-cpu=x86-64" && \
    export CARGO_PROFILE="{{ CARGO_PROFILE }}" && \
    export SANITIZER_CARGO_PACKAGE=tfhe-zk-pok && \
    export SANITIZER_CARGO_FEATURES_GPU_DEBUG=gpu && \
    export SANITIZER_TEST_FILTER_CPU='gpu::|proofs::pke_v2::tests::|curve_api::msm::' && \
    export SANITIZER_TEST_EXCLUDES_CPU='conversion_roundtrip|scalar_validation|long_run|test_wnaf_msm_g[12]_matches_arkworks|pke_v2::tests::(test_pke|test_pke_legacy_hash|test_pke_bad_noise|test_big_params)$' && \
    export SANITIZER_TEST_EXE_GLOB='tfhe_zk_pok-*' && \
    export TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE && \
        "{{ GPU_CHECK_MEMORY_SCRIPT }}" --cpu

# Run tfhe-zk-pok GPU-accelerated tests
[group('test')]
test_zk_pok_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok --features gpu -- gpu proofs::pke_v2::tests:: curve_api::msm:: --skip long_run

# Run the long-run ZK GPU/CPU equivalence tests (multiple seeds)
[group('test')]
test_zk_pok_long_run_gpu:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok --features gpu -- \
        test_pke_v2_long_run --test-threads=1 --nocapture

# Run the ZK GPU/CPU equivalence test with the minimal number of seeds
[group('test')]
test_zk_pok_short_run_gpu:
    TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-zk-pok --features gpu -- \
        test_pke_v2_gpu_cpu_equivalence --test-threads=1 --nocapture

# Run the integer ZK tests without the gpu-zk feature, with the classical and the multi-bit PBS: GPU expansion, CPU prover and CPU verifier
[group('test')]
test_integer_zk_gpu_expand:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,zk-pok,gpu,gpu-experimental-pbs -p tfhe -- \
        integer::gpu::zk:: \
        integer::ciphertext::test::zk::test_proven_compact_ciphertext_list_re_rand_cpu_gpu_compatibility \
        integer::key_switching_key::test::test_cpk_encrypt_cast_

# Run the integer ZK tests with the gpu-zk feature: GPU prover, GPU verifier and GPU expansion
[group('test')]
test_integer_zk_gpu_prove_verify_expand:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,zk-pok,gpu,gpu-zk -p tfhe -- \
        integer::gpu::zk::

# Run the CPU ZK tests of core_crypto, shortint and integer with the gpu-zk feature: GPU prover and GPU verifier
[group('test')]
test_zk_gpu_prove_verify:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --lib \
        --features=shortint,integer,zk-pok,gpu-zk -p tfhe -- \
        core_crypto::algorithms::test::lwe_encryption::test_lwe_compact_public_encrypt_prove_verify_decrypt_custom_mod_ \
        core_crypto::algorithms::test::lwe_encryption::test_par_compact_lwe_list_public_key_encryption_and_proof \
        shortint::ciphertext::zk:: \
        integer::ciphertext::compact_list::zk_pok_tests:: \
        integer::ciphertext::test::zk:: \
        --skip zkv1
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} --doc \
        --features=shortint,integer,zk-pok,gpu-zk -p tfhe -- \
        core_crypto::algorithms::lwe_encryption::encrypt_and_prove_lwe \
        core_crypto::algorithms::lwe_encryption::par_encrypt_and_prove_lwe

# Run all ZK GPU tests: the CUDA ZK backend, tfhe-zk-pok, the integer ZK tests, the CPU ZK tests with the GPU prover and verifier, and the high_level_api compact list tests
[group('test')]
test_zk_cuda: test_zk_cuda_backend test_zk_pok_gpu test_integer_zk_gpu_expand test_integer_zk_gpu_prove_verify_expand test_zk_gpu_prove_verify test_high_level_api_gpu_compact_list test_user_doc_gpu_zk
