#!/usr/bin/env bash
#
# Build fuzz harnesses with AFL instrumentation.
#
# Usage:
#   ./build.sh              # build CPU harnesses only
#   ./build.sh --corpusgen  # also run corpusgen to generate corpus + aux data
#   ./build.sh --gpu        # build GPU harness only (requires CUDA + afl++)
#   ./build.sh --gpu --corpusgen  # build GPU harness + generate GPU corpus
#   ./build.sh --corpusgen --state DIR  # resume from the state in DIR (see state.sh),
#                                       # run corpusgen only if DIR holds no valid state
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"

# ── Parse arguments ────────────────────────────────────────────────────────
usage() {
    echo "Usage: $0 [OPTIONS]"
    echo ""
    echo "Build all fuzz harnesses with AFL instrumentation."
    echo ""
    echo "Options:"
    echo "  --corpusgen    Also run corpusgen to (re)generate corpus + aux data"
    echo "  --gpu          Build the GPU harness (harness-cuda-compute);"
    echo "                 requires CUDA + afl++"
    echo "                 Combined with --corpusgen: also runs gpu-corpusgen (CPU-only)"
    echo "  --state DIR    Restore corpus + aux data from a state saved by state.sh; with"
    echo "                 --corpusgen, corpusgen only runs if DIR holds no valid state"
    echo "  -h, --help     Show this help message"
}

CORPUSGEN=0
GPU=0
STATE_DIR=""
while [[ $# -gt 0 ]]; do
    case "$1" in
        --corpusgen) CORPUSGEN=1; shift ;;
        --gpu)       GPU=1; shift ;;
        # Made absolute: the script changes directory before using it.
        --state)     [[ "$2" == /* ]] && STATE_DIR="$2" || STATE_DIR="$PWD/$2"; shift 2 ;;
        -h|--help)   usage; exit 0 ;;
        *)           echo "Unknown option: $1" >&2; usage >&2; exit 1 ;;
    esac
done

cd "$REPO_ROOT"

TARGET_DIR="$(cargo metadata --format-version=1 --no-deps \
    | python3 -c 'import sys, json; print(json.load(sys.stdin)["target_directory"])')"

# ── Step 0: restore a previous state, or optionally (re)generate corpus + aux data ──
if [[ -n "$STATE_DIR" ]]; then
    if "$SCRIPT_DIR/state.sh" restore "$STATE_DIR"; then
        # The restored corpus is only valid with the restored keys: never regenerate them.
        CORPUSGEN=0
    elif [[ "$CORPUSGEN" == "1" ]]; then
        echo "==> Falling back to a fresh corpus"
    fi
fi

if [[ "$CORPUSGEN" == "1" ]]; then
    echo "fresh start" > "$SCRIPT_DIR/state_origin"
    if [[ "$GPU" == "1" ]]; then
        echo "==> Building and running gpu-corpusgen"
        cargo run --release -p corpusgen --bin gpu-corpusgen
        echo "    GPU corpus and aux_data written"
    else
        echo "==> Building and running corpusgen"
        cargo run --release -p corpusgen --bin corpusgen
        echo "    corpus and aux_data written"
    fi
fi

# ── Build harnesses with full AFL instrumentation ──────────────────────────
HARNESSES=()
if [[ "$GPU" == "1" ]]; then
    HARNESSES+=(harness-cuda-compute)
else
    HARNESSES=(harness-deser harness-verify harness-compute)
fi

# ── Build harnesses with full AFL instrumentation ──────────────────────────
for harness in "${HARNESSES[@]}"; do
    echo "==> Building $harness"
    case "$harness" in
        harness-cuda-*)
            # Instrument host-side C++ via AFL's clang wrappers so NVCC uses them as -ccbin.
            AFL_CXX=afl-clang-fast++ cargo afl build -vv --release -j16 -p "$harness" --features gpu
            ;;
        *)
            cargo afl build --release -p "$harness"
            ;;
    esac
done

BUILD_OK=1
for harness in "${HARNESSES[@]}"; do
    bin="$TARGET_DIR/release/$harness"
    if [[ -x "$bin" ]]; then
        echo "==> Built: $bin"
    else
        echo "ERROR: expected binary not found: $bin" >&2
        BUILD_OK=0
    fi
done
(( BUILD_OK )) || exit 1
echo "==> All harnesses built successfully"
