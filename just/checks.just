# Formatting, lint and repository checks. The pre-commit check bundles (pcc, fpcc, conformance)
# are in the root justfile.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

WORKFLOW_YAML_FILES := "'.github/**/*.{yml,yaml}'"

DEPENDABOT_COVERAGE_VENV := "venv_dependabot_coverage"

# Space separated, as make's $(shell) would give
CARGO_LOCK_DIRS := `git ls-files '*Cargo.lock' | xargs -n1 dirname | tr '\n' ' '`

# All lock dirs except backward-compat generate_* crates (pinned to historical versions).
FLOATING_LOCK_DIRS := `git ls-files '*Cargo.lock' | grep -v 'crates/generate_' | xargs -n1 dirname | tr '\n' ' '`

# Format rust code
fmt: fmt_internal

# Check rust code format
check_fmt: (fmt_internal "--check")

# internal recipe for fmt
[private]
fmt_internal FMT_CHECK="": install_rs_check_toolchain
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" fmt {{ FMT_CHECK }}
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" -Z unstable-options -C utils/tfhe-lints fmt {{ FMT_CHECK }}
    for manifest in `find utils/tfhe-forward-compat-matrices -name Cargo.toml`; do \
        dir=`dirname $manifest`; \
        echo "fmt $dir"; \
        cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" -Z unstable-options -C $dir fmt {{ FMT_CHECK }}; \
    done
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" -Z unstable-options -C apps/trivium fmt {{ FMT_CHECK }}
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" -Z unstable-options -C apps/princev2 fmt {{ FMT_CHECK }}
    for crate in `ls -1 {{ BACKWARD_COMPAT_DATA_DIR }}/crates/ | grep generate_`; do \
        echo "fmt $crate"; \
        cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" -Z unstable-options -C {{ BACKWARD_COMPAT_DATA_DIR }}/crates/$crate fmt {{ FMT_CHECK }}; \
    done

# Format c tests
fmt_c_tests:
    find tfhe/c_api_tests/ -regex '.*\.\(cpp\|hpp\|cu\|c\|h\)' -exec clang-format -style=file -i {} \;

# Format TOML files
fmt_toml: install_taplo
    taplo fmt

# Format every just file in the repo
fmt_just:
    git ls-files -z -- '*justfile' '*Justfile' '*.just' \
      | xargs -0 -n1 {{ quote(just_executable()) }} --fmt --justfile

# Check formatting of every just file (fails if any file needs formatting)
check_fmt_just:
    git ls-files -z -- '*justfile' '*Justfile' '*.just' \
      | xargs -0 -n1 {{ quote(just_executable()) }} --fmt --check --justfile

# Check C tests format
check_fmt_c_tests:
    find tfhe/c_api_tests/ -regex '.*\.\(cpp\|hpp\|cu\|c\|h\)' -exec clang-format --dry-run --Werror -style=file {} \;

# Check TOML files format
check_fmt_toml: install_taplo
    @RUST_LOG=warn taplo fmt --check || \
    { echo "TOML files format check failed. Please run 'just checks fmt_toml'"; exit 1; }

# Check for typos in codebase
check_typos: install_typos_checker
    @git ls-files ":!*.png" ":!*.cbor" ":!*.bcode" ":!*.ico" ":!*/twiddles.cu" ":!*/fft16x16x4_twiddles.cuh" ":!*.hpu" ":!*/pbs128_golden_data/*.rs" ":!ci/csv_to_ods.py" | typos --file-list - && echo "No typos found"

# Fix newline at end of file issues to be UNIX compliant
fix_newline: check_linelint_installed
    linelint -a .

# Check for newline at end of file to be UNIX compliant
check_newline: check_linelint_installed
    linelint .

# Check for newline at end of file to be UNIX compliant
check_newline_ci: check_linelint_installed_ci
    ./linelint .

# Run static linter on GitHub workflows
lint_workflow: check_actionlint_installed
    actionlint

# Check that GitHub workflow jobs calling make or just install just first
check_workflows_setup_just:
    ./scripts/check_workflows_setup_just.sh

# Check that every make target has a just recipe and that the workflows only call existing recipes
check_just_recipes:
    ./scripts/check_just_recipes.sh

# Format GitHub workflows and actions YAML files
fmt_workflow: check_nvm_installed
    source scripts/activate_node.sh {{ NODE_VERSION }} && npm ci --prefix ci --ignore-scripts && \
    ci/node_modules/.bin/prettier --write {{ WORKFLOW_YAML_FILES }}

# Check does not go through the nvm install, since the GH runner already has npm available
# however we do make sure safe chain is activated to benefit from the protection
# Check GitHub workflows and actions YAML files format
check_fmt_workflow:
    source scripts/activate_safe_chain.sh && npm ci --prefix ci --ignore-scripts && \
    ci/node_modules/.bin/prettier --check {{ WORKFLOW_YAML_FILES }} || \
    { echo "Workflow files format check failed. Please run 'just checks fmt_workflow'"; exit 1; }

# Run zizmor security checker on GitHub workflows
check_workflow_security: install_zizmor
    zizmor --persona pedantic .

# Run the trivy-iac scan from ci-templates, at the commit pinned in ci_lint.yml (needs Docker)
check_iac_security:
    @sha=$(sed -n 's|.*ci-templates/.github/actions/trivy-iac@\([0-9a-f]\{40\}\).*|\1|p' .github/workflows/ci_lint.yml); \
    [ -n "$sha" ] || { echo "trivy-iac pin not found in ci_lint.yml"; exit 1; }; \
    dir="${TMPDIR:-/tmp}/ci-templates-$sha"; \
    if [ ! -f "$dir/.github/actions/trivy-iac/scan.sh" ]; then \
        rm -rf "$dir" && git init -q "$dir" && \
        git -C "$dir" fetch -q --depth 1 https://github.com/zama-ai/ci-templates.git "$sha" && \
        git -C "$dir" checkout -q FETCH_HEAD || exit 1; \
    fi; \
    MISCONFIG_SCANNERS=terraform "$dir/.github/actions/trivy-iac/scan.sh"

# Create venv with the python requirements of the dependabot coverage check
dependabot_coverage_setup_venv:
    ./scripts/python_venv.sh create-with-requirements {{ DEPENDABOT_COVERAGE_VENV }} scripts/dependabot-coverage-requirements.txt

# Check that the dependabot configuration tracks all the dependency manifests
check_dependabot_coverage: dependabot_coverage_setup_venv
    {{ DEPENDABOT_COVERAGE_VENV }}/bin/python scripts/check_dependabot_coverage.py

# Check all Cargo.lock files are up to date with their Cargo.toml
check_cargo_lock:
    @for dir in {{ CARGO_LOCK_DIRS }}; do \
        echo "checking Cargo.lock for $dir"; \
        ( cd $dir && cargo metadata --locked --format-version 1 > /dev/null ) || \
        ( echo "Cargo.lock for $dir is out of date. Update it with:" && \
          echo "  just checks update_cargo_lock" && \
          echo "then commit the updated Cargo.lock." && exit 1 ); \
    done

# Update all Cargo.lock files to match their Cargo.toml
update_cargo_lock:
    @for dir in {{ CARGO_LOCK_DIRS }}; do \
        echo "updating Cargo.lock for $dir"; \
        ( cd $dir && cargo metadata --format-version 1 > /dev/null ); \
    done

# Run cargo audit to check vulnerable dependencies
audit_dependencies: install_cargo_audit
    cargo audit

# Run cargo-deny on licenses
check_licenses: install_cargo_deny
    cargo deny check licenses

# Build & lint tfhe-rs against the latest semver-compatible deps
check_floating_deps:
    @for dir in {{ FLOATING_LOCK_DIRS }}; do \
        rm -f $dir/Cargo.lock; \
    done
    {{ JUST }} clippy_all

# Checks exported "current" shortint parameter module is correct
check_parameter_export_ok: setup_python_venv
    {{ PYTHON_VENV }}/bin/python ./scripts/check_current_param_export.py

# Build tests in debug without running them
check_compile_tests:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --no-run \
        --features=experimental,shortint,integer,internal-keycache \
        -p tfhe

# Build C API tests without running them
[linux]
[macos]
check_compile_tests_c_api:
    @{{ JUST }} cpu::build_c_api && \
    ./scripts/c_api_tests.sh --build-only --cargo-profile "{{ CARGO_PROFILE }}"

# Skip building the C API tests, supported on Linux and macOS only
[windows]
check_compile_tests_c_api:

# Check we did not invert the h and f in tfhe
no_tfhe_typo:
    @./scripts/no_tfhe_typo.sh

# Check we did not leave dbg macro calls in the rust code
no_dbg_log:
    @./scripts/no_dbg_calls.sh
