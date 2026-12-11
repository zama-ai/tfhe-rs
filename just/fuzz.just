# AFL fuzzing of the deserialization harnesses in utils/fuzz (CPU and GPU) and clippy on the fuzzing
# crates.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

# Length of a campaign in seconds, run.sh default if empty
FUZZ_DURATION_SECONDS := env("FUZZ_DURATION_SECONDS", "")
# Per-instance logs mode of run.sh, run.sh default if empty
FUZZ_LOG_MODE := env("FUZZ_LOG_MODE", "")

# Run clippy lints on fuzzing crates
clippy_fuzz: install_rs_check_toolchain
    @find utils/fuzz -name Cargo.toml -not -path '*/target/*' | while read crate; do \
        for features in "" --all-features; do \
            echo "checking $(dirname $crate) $features"; \
            DOCS_RS=1 RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
                $features --manifest-path $crate -- --no-deps -D warnings || exit 1; \
        done; \
    done

# Configure kernel for AFL fuzzing (one-shot per runner boot)
fuzz_system_config: install_cargo_afl
    cargo afl system-config

# Verify AFL kernel settings are in place; print fix command if not
check_fuzz_system_config:
    @# AFL only aborts when core_pattern pipes to an external handler ("|" prefix); any other
    @# value (empty, "core", "core.%p"...) is acceptable.
    @cp=$(cat /proc/sys/kernel/core_pattern 2>/dev/null); \
    case "$cp" in \
        \|*) \
            echo "ERROR: AFL refuses to start because kernel.core_pattern pipes to a crash reporter ('$cp')." >&2; \
            echo "Run this first (needs sudo, persists until reboot):" >&2; \
            echo "  just fuzz fuzz_system_config" >&2; \
            exit 1;; \
    esac

# Build AFL harnesses and seed corpus (auxiliary keys, CRS, public key)
fuzz_precampaign: install_cargo_afl
    cd utils/fuzz && ./build.sh --corpusgen

# Build AFL harnesses but do NOT seed corpus
fuzz_build: install_cargo_afl
    cd utils/fuzz && ./build.sh

# Run an AFL fuzzing campaign (override length with FUZZ_DURATION_SECONDS, per-instance logs with FUZZ_LOG_MODE)
fuzz_run: install_cargo_afl check_fuzz_system_config
    cd utils/fuzz && ./run.sh {{ if FUZZ_DURATION_SECONDS != "" { "--duration-seconds " + FUZZ_DURATION_SECONDS } else { "" } }} \
        {{ if FUZZ_LOG_MODE != "" { "--logs " + FUZZ_LOG_MODE } else { "" } }}

# Postprocess a finished campaign: save crashes, minimize corpus, write summary.md
fuzz_postcampaign: install_cargo_afl
    cd utils/fuzz && ./postcampaign.sh

# Remove all artifacts produced by a campaign (keeps corpus/ and aux_data/)
fuzz_clean:
    rm -rf utils/fuzz/sync_dir utils/fuzz/stored_corpus utils/fuzz/stored_crashes utils/fuzz/summary.md

# Also wipe seed corpus and generated aux data (keys/CRS); next run must re-seed
fuzz_clean_all: fuzz_clean
    rm -rf utils/fuzz/corpus utils/fuzz/aux_data

# Postprocess a finished GPU campaign: save crashes, minimize corpus, write summary.md
fuzz_gpu_postcampaign: install_cargo_afl
    cd utils/fuzz && ./postcampaign.sh --gpu

# Build GPU AFL harness and seed GPU corpus (corpus gen runs on CPU)
fuzz_gpu_precampaign: install_cargo_afl
    cd utils/fuzz && ./build.sh --gpu --corpusgen

# Build GPU AFL harness but do NOT seed corpus
fuzz_gpu_build: install_cargo_afl
    cd utils/fuzz && ./build.sh --gpu

# Run GPU AFL harness: 2 instances per GPU, auto-detected via nvidia-smi
fuzz_gpu_run: check_fuzz_system_config
    cd utils/fuzz && ./run.sh --gpu {{ if FUZZ_DURATION_SECONDS != "" { "--duration-seconds " + FUZZ_DURATION_SECONDS } else { "" } }}

# Reproduce GPU crashes from a CI artifact: just fuzz fuzz_gpu_reproduce <unpacked-artifact-dir>
fuzz_gpu_reproduce GPU_FUZZ_ARTIFACT:
    TFHE_CUDA_FUZZING=1 cargo build -p harness-cuda-compute --features gpu
    @harness=cuda-compute; \
    crashes="{{ GPU_FUZZ_ARTIFACT }}/stored_crashes/$harness"; \
    if [ ! -d "$crashes" ]; then \
        echo "==> $harness: no crashes dir at $crashes, nothing to reproduce"; \
        exit 0; \
    fi; \
    total=$(ls "$crashes" | wc -l); \
    echo "==> $harness: reproducing $total crash(es) from $crashes"; \
    failed=0; \
    for f in "$crashes"/*; do \
        echo "--- $(basename $f)"; \
        if RUST_BACKTRACE=1 TFHE_FUZZ_AUX_DIR="{{ GPU_FUZZ_ARTIFACT }}/aux_data" \
                ./target/debug/harness-$harness < "$f"; then \
            echo "    (no crash)"; \
        else \
            failed=$((failed + 1)); \
        fi; \
    done; \
    echo "==> $harness: $failed/$total inputs crashed"
