# HPU benchmarks, on the v80 board or the simulation model. Submodule of the bench module:
# `just bench hpu <recipe>`.

# Recipes run from the repository root, two levels up from this submodule file
set working-directory := '../..'

import '../common.just'
import '../deps.just'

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
