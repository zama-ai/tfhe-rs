# Backward and forward compatibility: versioning crates, backward compat data, test vectors and the
# custom tfhe-rs lints (utils/tfhe-lints) that snapshot and check serialized types.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

# make reads TFHE_VERSION from the environment or the command line, it has no default
BACKWARD_COMPAT_DATA_GEN_VERSION := env("TFHE_VERSION", "")
CORRUPTED_INPUTS_TEST := "tests/corrupted_inputs_deserialization"
TEST_VECTORS_DIR := "apps/test-vectors"
CURRENT_TFHE_VERSION := `grep '^version[[:space:]]*=' tfhe/Cargo.toml | cut -d '=' -f 2 | xargs`
MATRIX_DIR := env("MATRIX_DIR", "utils/tfhe-forward-compat-matrices")

# Crate targets: -p <crate> -- <features>
# Add new crates here and in tfhe_lints, tfhe_lints_crate and the backward_snapshot* recipes below.
LINT_CRATE_NAMES := "tfhe tfhe-zk-pok tfhe-csprng tfhe-safe-serialize"
LINT_TFHE_ARGS := "-p tfhe -- --features=shortint,integer,strings,zk-pok,experimental"
LINT_TFHE_ZK_POK_ARGS := "-p tfhe-zk-pok"
LINT_TFHE_CSPRNG_ARGS := "-p tfhe-csprng -- --all-features"
LINT_TFHE_SAFE_SERIALIZE_ARGS := "-p tfhe-safe-serialize"

TFHE_LINTS_TOOLCHAIN := `sed -n 's/^channel = "\(.*\)"$/\1/p' utils/tfhe-lints/rust-toolchain`

# Temporary directories of the backward_snapshot* recipes, created once per just invocation
WORKTREE_DIR := `mktemp -u`
_BASE_DIR := `mktemp -d`
_HEAD_DIR := `mktemp -d`

# Run clippy lints on tfhe-versionable
clippy_versionable: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-versionable-derive -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-versionable -- --no-deps -D warnings

# Run clippy lints on tfhe-safe-serialize
clippy_safe_serialize: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-safe-serialize -- --no-deps -D warnings

# the toolchain is selected with toolchain.toml
# Run clippy lints on tfhe-backward-compat-data
clippy_backward_compat_data: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-backward-compat-data -- --no-deps -D warnings
    @# Some old crates are x86 specific, only run in that case
    @if uname -a | grep -q x86; then \
        for crate in `ls -1 {{ BACKWARD_COMPAT_DATA_DIR }}/crates/ | grep generate_`; do \
            echo "checking $crate"; \
            RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" -Z unstable-options \
                -C {{ BACKWARD_COMPAT_DATA_DIR }}/crates/$crate clippy --all --all-targets -- --no-deps -D warnings; \
        done \
    else \
        echo "Cannot run clippy for backward compat crate on non x86 platform for now."; \
    fi

# Run clippy lints on the test vectors app
clippy_test_vectors: install_rs_check_toolchain
    cd apps/test-vectors; RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-test-vectors -- --no-deps -D warnings

# Run the tests for safe serialization
test_safe_serialization: install_cargo_nextest
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,internal-keycache -p tfhe -- safe_serialization::

# Run tests for tfhe-versionable subcrate
test_versionable:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --all-targets -p tfhe-versionable

# Run tests for tfhe-safe-serialize subcrate
test_safe_serialize:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --all-targets -p tfhe-safe-serialize

# The backward compat data folder holds historical binary data but also rust code to generate and load them.
# Re-generate backward compatibility data
gen_backward_compat_data:
    {{ BACKWARD_COMPAT_DATA_DIR }}/gen_data.sh {{ BACKWARD_COMPAT_DATA_GEN_VERSION }}

# Instantiate a new backward data crate for the current TFHE-rs version, if it does not already exists
new_backward_compat_crate:
    cd {{ BACKWARD_COMPAT_DATA_DIR }} && cargo run -p add_new_version -- --tfhe-version {{ CURRENT_TFHE_VERSION }}

test_backward_compatibility_ci:
    TFHE_BACKWARD_COMPAT_DATA_DIR="../{{ BACKWARD_COMPAT_DATA_DIR }}" RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint,integer,zk-pok,strings -p tests test_backward_compatibility -- --nocapture

# Same as test_backward_compatibility_ci but tries to clone the data repo first if needed
test_backward_compatibility: pull_backward_compat_data test_backward_compatibility_ci

test_corrupted_inputs_ci:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer,zk-pok,strings -p tests test_corrupted_inputs_deserialization -- --nocapture

# Same as test_corrupted_inputs_ci but pulls data first
test_corrupted_inputs: pull_corrupted_inputs_data test_corrupted_inputs_ci

# Generate the test vectors and update the hash file
gen_test_vectors:
    ./scripts/test_vectors.sh generate apps/test-vectors

# Generate the test vectors and check that the content matches the hash file
# `comm` is used to compare the checksums, and will also notify of any added file
check_test_vectors:
    @# Test vectors are not compatible between architectures
    @if uname -a | grep -q x86; then \
        ./scripts/test_vectors.sh check apps/test-vectors; \
    else \
        echo "Cannot check test vectors on non x86 platform for now."; \
    fi

# Pull the data files needed for backward compatibility tests
pull_backward_compat_data:
    ./scripts/pull_lfs_data.sh {{ BACKWARD_COMPAT_DATA_DIR }}

# Pull the data files needed for corrupted inputs deserialization tests
pull_corrupted_inputs_data:
    ./scripts/pull_lfs_data.sh {{ CORRUPTED_INPUTS_TEST }}

# Pull the data files needed for backward compatibility tests
pull_test_vectors:
    ./scripts/pull_lfs_data.sh {{ TEST_VECTORS_DIR }}

# Generate the forward compatibility matrices
generate_forward_compat_matrix:
    cargo run --release --manifest-path "{{ MATRIX_DIR }}/orchestrator/Cargo.toml"

# Test the matrix report and baseline handling
test_forward_compat_report:
    cargo test --manifest-path "{{ MATRIX_DIR }}/forward-common/Cargo.toml"
    cargo test --manifest-path "{{ MATRIX_DIR }}/orchestrator/Cargo.toml"

# Install custom tfhe-rs lints
install_cargo_dylint: install_tfhe_lints_toolchain
    cargo +{{ TFHE_LINTS_TOOLCHAIN }} install --locked cargo-dylint dylint-link --version 6.3.0

# Install the nightly toolchain required by tfhe-lints (from utils/tfhe-lints/rust-toolchain)
install_tfhe_lints_toolchain:
    cd utils/tfhe-lints && rustup toolchain install

# Run clippy lints on tfhe-lints
clippy_tfhe_lints: install_cargo_dylint install_tfhe_lints_toolchain
    cd utils/tfhe-lints && \
    cargo clippy --all-targets -- --no-deps -D warnings

# Run test on tfhe-lints
test_tfhe_lints: install_cargo_dylint install_tfhe_lints_toolchain
    cd utils/tfhe-lints && \
    cargo test

# Run custom tfhe-rs lints on all crates
tfhe_lints: install_cargo_dylint install_tfhe_lints_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints --no-deps {{ LINT_TFHE_ARGS }}
    RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints --no-deps {{ LINT_TFHE_ZK_POK_ARGS }}
    RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints --no-deps {{ LINT_TFHE_CSPRNG_ARGS }}
    RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints --no-deps {{ LINT_TFHE_SAFE_SERIALIZE_ARGS }}

# Run custom tfhe-rs lints on a single crate. Required: CRATE (tfhe, tfhe-zk-pok, tfhe-csprng)
tfhe_lints_crate CRATE: install_cargo_dylint install_tfhe_lints_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints --no-deps \
        {{ if CRATE == "tfhe" { LINT_TFHE_ARGS } else if CRATE == "tfhe-zk-pok" { LINT_TFHE_ZK_POK_ARGS } else if CRATE == "tfhe-csprng" { LINT_TFHE_CSPRNG_ARGS } else if CRATE == "tfhe-safe-serialize" { LINT_TFHE_SAFE_SERIALIZE_ARGS } else { error("Unknown crate: " + CRATE + ". Expected: tfhe, tfhe-zk-pok, tfhe-csprng, tfhe-safe-serialize") } }}

# Generate snapshots for all crates. Required: SNAPSHOT_OUTPUT_DIR
backward_snapshot SNAPSHOT_OUTPUT_DIR: install_cargo_dylint install_tfhe_lints_toolchain
    @mkdir -p {{ SNAPSHOT_OUTPUT_DIR }}
    cargo clean {{ prepend("-p ", LINT_CRATE_NAMES) }} --profile dev
    TFHE_BACKWARD_COMPAT_DATA_DIR={{ SNAPSHOT_OUTPUT_DIR }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_ARGS }}
    TFHE_BACKWARD_COMPAT_DATA_DIR={{ SNAPSHOT_OUTPUT_DIR }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_ZK_POK_ARGS }}
    TFHE_BACKWARD_COMPAT_DATA_DIR={{ SNAPSHOT_OUTPUT_DIR }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_CSPRNG_ARGS }}
    TFHE_BACKWARD_COMPAT_DATA_DIR={{ SNAPSHOT_OUTPUT_DIR }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_SAFE_SERIALIZE_ARGS }}

# Generate snapshots from a worktree at BASE_REF. Required: BASE_REF, SNAPSHOT_OUTPUT_DIR
backward_snapshot_worktree BASE_REF SNAPSHOT_OUTPUT_DIR: install_cargo_dylint install_tfhe_lints_toolchain
    git worktree add {{ WORKTREE_DIR }} {{ BASE_REF }}
    @mkdir -p {{ SNAPSHOT_OUTPUT_DIR }}
    cd {{ WORKTREE_DIR }} && TFHE_BACKWARD_COMPAT_DATA_DIR={{ absolute_path(SNAPSHOT_OUTPUT_DIR) }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_ARGS }}
    cd {{ WORKTREE_DIR }} && TFHE_BACKWARD_COMPAT_DATA_DIR={{ absolute_path(SNAPSHOT_OUTPUT_DIR) }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_ZK_POK_ARGS }}
    cd {{ WORKTREE_DIR }} && TFHE_BACKWARD_COMPAT_DATA_DIR={{ absolute_path(SNAPSHOT_OUTPUT_DIR) }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_CSPRNG_ARGS }}
    cd {{ WORKTREE_DIR }} && TFHE_BACKWARD_COMPAT_DATA_DIR={{ absolute_path(SNAPSHOT_OUTPUT_DIR) }} RUSTFLAGS="{{ RUSTFLAGS }} -Dwarnings" cargo dylint --lib tfhe_lints_snapshot --no-deps {{ LINT_TFHE_SAFE_SERIALIZE_ARGS }}
    git worktree remove --force {{ WORKTREE_DIR }}

# Generate a diff report. Required: BASE_SNAPSHOT_DIR, HEAD_SNAPSHOT_DIR, OUTPUT_FILE
backward_snapshot_report BASE_SNAPSHOT_DIR HEAD_SNAPSHOT_DIR OUTPUT_FILE:
    cargo run -p tfhe-backward-compat-checker -- diff-report \
        --base-dir {{ BASE_SNAPSHOT_DIR }} \
        --head-dir {{ HEAD_SNAPSHOT_DIR }} \
        --output {{ OUTPUT_FILE }}

# Check backward compat. Required: BASE_SNAPSHOT_DIR, HEAD_SNAPSHOT_DIR
backward_snapshot_check BASE_SNAPSHOT_DIR HEAD_SNAPSHOT_DIR:
    cargo run -p tfhe-backward-compat-checker -- check \
        --base-dir {{ BASE_SNAPSHOT_DIR }} \
        --head-dir {{ HEAD_SNAPSHOT_DIR }}

# Check backward compat of current code against BASE_REF. Required: BASE_REF
backward_correctness BASE_REF: (backward_snapshot_worktree BASE_REF _BASE_DIR) (backward_snapshot _HEAD_DIR) (backward_snapshot_check _BASE_DIR _HEAD_DIR)

# Generate a backward compat diff report against BASE_REF. Required: BASE_REF, OUTPUT_FILE
backward_report BASE_REF OUTPUT_FILE: (backward_snapshot_worktree BASE_REF _BASE_DIR) (backward_snapshot _HEAD_DIR) (backward_snapshot_report _BASE_DIR _HEAD_DIR OUTPUT_FILE)
