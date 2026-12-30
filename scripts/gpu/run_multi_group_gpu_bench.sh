#!/usr/bin/env bash

# Runs a bench in one process per gpu, each pinned to its own GPU and cores.
#
# Usage:
#   run_multi_group_gpu_bench.sh BENCH_NAME BENCH_FILTER [GROUP_COUNT]
#       BENCH_NAME: cargo bench target, BENCH_FILTER: criterion filter (may be empty)
#       GROUP_COUNT: group count to run on gpu 0 instead of one per gpu, to debug without a
#       multi-gpu machine
#
# Environment:
#   RUSTFLAGS, CARGO_RS_CHECK_TOOLCHAIN: flags and toolchain of the build
#   BENCH_TYPE, BENCH_PARAM_TYPE, BENCH_OP_FLAVOR, BIT_SIZES_SET: passed to the bench as
#   __TFHE_RS_BENCH_TYPE, __TFHE_RS_PARAM_TYPE, __TFHE_RS_BENCH_OP_FLAVOR and
#   __TFHE_RS_BENCH_BIT_SIZES_SET

set -e

if [ "$#" -lt 2 ] || [ "$#" -gt 3 ]; then
    echo "usage: $0 BENCH_NAME BENCH_FILTER [GROUP_COUNT]"
    exit 1
fi

BENCH_NAME="$1"
GROUP_COUNT="${3:-}"

# This next line must be kept here: the code can not remove this file without a risk of concurrency issues
# we don't know which process starts first and which one deletes the files - file deletion may also be not atomic)
rm -f /dev/shm/sem.tfhe_bench_*
# Single build: each group runs the same binary, criterion outputs split via CARGO_TARGET_DIR
NUM_GROUPS=${GROUP_COUNT:-$(nvidia-smi --query-gpu=name --format=csv,noheader | wc -l)}
[ "$NUM_GROUPS" -ge 2 ] || { echo "Error: this bench runs one process per gpu and needs at least 2 gpus, detected $NUM_GROUPS (use the single-process gpu target instead)"; exit 1; }
CARGO_TARGET_DIR=target_p0 RUSTFLAGS="${RUSTFLAGS}" \
cargo ${CARGO_RS_CHECK_TOOLCHAIN} bench \
--bench "${BENCH_NAME}" \
--features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --no-run || exit 1
BENCH_BIN=$(CARGO_TARGET_DIR=target_p0 RUSTFLAGS="${RUSTFLAGS}" \
cargo ${CARGO_RS_CHECK_TOOLCHAIN} bench \
--bench "${BENCH_NAME}" \
--features=integer,gpu,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --no-run --message-format=json 2>/dev/null \
| grep -o '"executable":"[^"]*'"${BENCH_NAME//-/_}"'[^"]*"' | cut -d'"' -f4)
[ -x "$BENCH_BIN" ] || { echo "Error: bench executable not found"; exit 1; }
BENCH_FILTER="$2"
CORES_PER_GROUP=$(( $(nproc) / NUM_GROUPS ))
trap "echo 'User interrupted the benchmark, stopping all workers!'; rm -f /dev/shm/sem.tfhe_bench_*; kill 0" INT TERM
for i in $(seq 0 $((NUM_GROUPS - 1))); do
    CORE_LIST="$((i * CORES_PER_GROUP))-$(((i + 1) * CORES_PER_GROUP - 1))"
    if [ -n "$GROUP_COUNT" ]; then GPU_ID=0; else GPU_ID=$i; fi
    echo "Starting benchmark group $i with CUDA_VISIBLE_DEVICES=$GPU_ID on cores $CORE_LIST"
    (cd tfhe-benchmark && CUDA_VISIBLE_DEVICES=$GPU_ID CUDA_DEVICE_MAX_CONNECTIONS=32 CARGO_TARGET_DIR=target_p$i RAYON_NUM_THREADS=$CORES_PER_GROUP __TFHE_RS_BENCH_TYPE=${BENCH_TYPE} __TFHE_RS_PARAM_TYPE=${BENCH_PARAM_TYPE} __TFHE_RS_BENCH_OP_FLAVOR=${BENCH_OP_FLAVOR} __TFHE_RS_BENCH_BIT_SIZES_SET=${BIT_SIZES_SET} __TFHE_RS_BENCH_GPU_PROCESS_COUNT=$NUM_GROUPS \
    taskset -c $CORE_LIST "$BENCH_BIN" --bench "$BENCH_FILTER") &
done
wait
