# CUDA backend benchmarks, the multi-group ones run scripts/gpu/run_multi_group_gpu_bench.sh.
# Submodule of the bench module: `just bench gpu <recipe>`.

# Recipes run from the repository root, two levels up from this submodule file
set working-directory := '../..'

import '../common.just'
import '../deps.just'

BENCH_TARGET := env("BENCH_TARGET", "invalid")
PROTOCOL_BENCH_STREAMS := env("PROTOCOL_BENCH_STREAMS", "16")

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

# Run benchmarks for integer on GPU backend
bench_integer_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for signed integer on GPU backend
bench_signed_integer_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-signed \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

bench_integer_compression_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-glwe_packing_compression \
    --features=integer,internal-keycache,gpu,pbs-stats -p tfhe-benchmark --profile release_lto_off --

bench_integer_compression_128b_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench glwe_packing_compression_128b-integer-bench \
    --features=integer,internal-keycache,gpu,pbs-stats -p tfhe-benchmark --

# Run benchmarks for integer rerand on GPU backend
bench_integer_rerand_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-rerand \
    --features=integer,internal-keycache,gpu,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for AES on GPU backend
bench_integer_aes_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-aes \
    --features=integer,internal-keycache,gpu -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for AES256 on GPU backend
bench_integer_aes256_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-aes256 \
    --features=integer,internal-keycache,gpu -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for PRINCEv2 on GPU backend
bench_integer_prince_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-prince \
    --features=integer,internal-keycache,gpu -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for integer on GPU backend using multi-bit parameters
bench_integer_multi_bit_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE=MULTI_BIT \
    __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for signed integer on GPU backend using multi-bit parameters
bench_signed_integer_multi_bit_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_PARAM_TYPE=MULTI_BIT \
    __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-signed \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Runs integer benchmarks in one process per gpu and aggregates results
bench_integer_multi_group_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh integer ""

# Runs signed integer benchmarks in one process per gpu and aggregates results
bench_signed_integer_multi_group_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh integer-signed ""

# Run benchmarks for integer operations on GPU
bench_hlapi_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi_unsigned \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for integer operations on GPU
bench_hlapi_custom_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench {{ BENCH_TARGET }} \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for ERC7984 operations on GPU
bench_hlapi_erc7984_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for ERC7984 operations on GPU with classical parameters
bench_hlapi_erc7984_gpu_classical: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE=classical \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-erc7984 \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Runs ERC7984 bench in one process per gpu and aggregates results
bench_hlapi_erc7984_multi_group_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-erc7984 "${__TFHE_RS_BENCH_ERC7984_FILTER:-{{ if BENCH_PARAM_TYPE =~ "multi_bit" { "::transfer::overflow" } else { "::transfer::(whitepaper|no_cmux)" } }}}"

# Runs ERC7984 bench in two processes in parallel on a single GPU (use to debug bench_hlapi_erc7984_multi_group_gpu)
bench_hlapi_erc7984_multi_group_fake_multi_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE=throughput BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-erc7984 ::transfer::overflow 2

# Run benchmarks for DEX operations on GPU
bench_hlapi_dex_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-dex \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for DEX operations on GPU with classical parameters
bench_hlapi_dex_gpu_classical: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-dex \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for noise squash operation on GPU
bench_hlapi_noise_squash_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-noise-squash \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Run the full protocol transaction benchmarks on a single GPU
bench_hlapi_protocol_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS={{ PROTOCOL_BENCH_TRANSACTIONS }} \
    TFHE_RS_BENCH_PROTOCOL_STREAMS={{ PROTOCOL_BENCH_STREAMS }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-protocol \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Runs the protocol bench in one process per gpu and aggregates results
bench_hlapi_protocol_multi_group_gpu: install_rs_check_toolchain
    TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS={{ PROTOCOL_BENCH_TRANSACTIONS }} TFHE_RS_BENCH_PROTOCOL_STREAMS={{ PROTOCOL_BENCH_STREAMS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE={{ BENCH_TYPE }} BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-protocol ""

# Runs the protocol bench in two processes in parallel on a single GPU (use to debug bench_hlapi_protocol_multi_group_gpu)
bench_hlapi_protocol_multi_group_fake_multi_gpu: install_rs_check_toolchain
    TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS={{ PROTOCOL_BENCH_TRANSACTIONS }} TFHE_RS_BENCH_PROTOCOL_STREAMS={{ PROTOCOL_BENCH_STREAMS }} \
    RUSTFLAGS="{{ RUSTFLAGS }}" CARGO_RS_CHECK_TOOLCHAIN={{ CARGO_RS_CHECK_TOOLCHAIN }} BENCH_TYPE=throughput BENCH_PARAM_TYPE={{ BENCH_PARAM_TYPE }} BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} BIT_SIZES_SET={{ BIT_SIZES_SET }} \
    ./scripts/gpu/run_multi_group_gpu_bench.sh hlapi-protocol "" 2

# Run benchmarks for Key-Value Store operations on GPU
bench_hlapi_kvstore_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench hlapi-kvstore \
    --features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# GPU benchmarks need --profile release for correct measurements
bench_msm_zk_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench zk-msm \
    --features=gpu,gpu-zk,zk-pok -p tfhe-benchmark --profile release -- zk::cuda::msm

# GPU benchmarks need --profile release for correct measurements
# Run benchmarks for integer encryption with ZK proofs on GPU, without the gpu-zk feature: GPU expansion, CPU prover and CPU verifier
bench_integer_zk_expand_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_BIT_SIZES_SET={{ BIT_SIZES_SET }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-zk-pke \
    --features=integer,internal-keycache,gpu,pbs-stats,zk-pok -p tfhe-benchmark --profile release --

# GPU benchmarks need --profile release for correct measurements
# Run benchmarks for integer encryption with ZK proofs on GPU, with the gpu-zk feature: GPU prover, GPU verifier and GPU expansion
bench_integer_zk_prove_verify_expand_gpu: install_rs_check_toolchain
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
