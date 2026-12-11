# Release helpers: the tasks crate (cargo xtask), release status and version checks, publish dry run.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

# Crate and tag checked by check_release_ready, set by the release workflows
PACKAGE := env("PACKAGE", "")
TAG := env("TAG", "")

# Run clippy lints on helper tasks crate.
clippy_tasks: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        -p tasks -- --no-deps -D warnings

# Checks that local workspace dependency versions are consistent
check_local_workspace_version:
    RUSTFLAGS="" cargo xtask check-local-workspace-version

# Same toolchain, profile and flags as `cargo xtask`: what is tested is what the recipes run, and
# its build is shared with them.
# Run tests for the helper tasks crate
test_tasks:
    RUSTFLAGS="" cargo test -p tasks

# Show which released crates need a version bump, a tag or a publish
release_status:
    RUSTFLAGS="" cargo xtask release-status

# Check PACKAGE is ready to be released from tag TAG
check_release_ready:
    RUSTFLAGS="" cargo xtask release-status --release-gate "{{ TAG }}" --crates "{{ PACKAGE }}"

# In a pull_request workflow actions/checkout produces a merge commit whose first parent
# is the base branch, so HEAD^1 is the changes the pull request introduces. Locally
# there is no such commit, and --pr-gate falls back to this branch's fork point.
# Check that modified CUDA crates had their version bumped
check_cuda_version_bump:
    RUSTFLAGS="" cargo xtask release-status --files \
        --pr-gate {{ if env("GITHUB_BASE_REF", "") != "" { "HEAD^1" } else { "" } }} \
        --crates tfhe-cuda-common tfhe-cuda-backend zk-cuda-backend

# Dry-run the publication of the crates that have something to release
check_publish_dry_run:
    ./scripts/check_publish_dry_run.sh
