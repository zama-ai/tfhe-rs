SHELL:=$(shell /usr/bin/env which bash)
# Enable stop on error
# the c flag is to run the script inline
# https://www.gnu.org/software/make/manual/html_node/Choosing-the-Shell.html
# POSIX conforming mode
.SHELLFLAGS := -ec
OS:=$(shell uname)
RS_CHECK_TOOLCHAIN:=$(shell cat nightly-toolchain.txt | tr -d '\n')
CARGO_RS_CHECK_TOOLCHAIN:=+$(RS_CHECK_TOOLCHAIN)
CARGO_BUILD_JOBS=default
CPU_COUNT=$(shell ./scripts/cpu_count.sh)
CARGO_PROFILE?=release
MIN_RUST_VERSION:=$(shell grep '^rust-version[[:space:]]*=' Cargo.toml | cut -d '=' -f 2 | xargs)
AVX512_SUPPORT?=OFF
WASM_RUSTFLAGS:=
BIG_TESTS_INSTANCE?=FALSE
GEN_KEY_CACHE_MULTI_BIT_ONLY?=FALSE
PARSE_INTEGER_BENCH_CSV_FILE?=tfhe_rs_integer_benches.csv
FAST_TESTS?=FALSE
BIT_SIZES_SET?=ALL
# Comma separated parameter tiers of the CPU integer tests to run, e.g. 0 or 1,2. When empty,
# tier 0 (prod params). FAST_TESTS keeps only the default operations of the tiers
TIERS?=
# Test profile of the radix test harness: cpu_light, cpu_baseline, cpu_extensive or cpu_fhevm.
# When empty, the harness uses cpu_baseline
TFHE_RS_TEST_PROFILE?=
BENCH_OP_FLAVOR?=DEFAULT
BENCH_TYPE?=latency
BENCH_PARAM_TYPE?=classical
BENCH_PARAMS_SET?=default
BENCH_CUSTOM_COMMAND:=
BENCH_TARGET?=invalid
# Node major (or any more specific version prefix) to install. CI resolves it to the most recent
# matching release with `make node_latest_version` and exports the result as NODE_VERSION so that
# the Node cache key and every make recipe of a job pin that exact release.
NODE_VERSION?=26
# Mirror used by nvm and by `node_latest_version`, see https://github.com/nvm-sh/nvm#use-a-mirror-of-node-binaries
export NVM_NODEJS_ORG_MIRROR?=https://nodejs.org/dist
# CI=true is standard across code hosting providers like github/gitlab
# it makes it easier to cache data for later retrieval, where home directories are unstable
# depending on runner configuration
export NVM_DIR?=$(shell [ "$$CI" = "true" ] && echo "$$PWD/.nvm" || echo "$$HOME/.nvm")
# Aikido Safe-Chain wraps the package managers (npm, npx, ...) to block malicious packages.
# The pinned version, its installation script and the script checksum are constants: `override`
# makes sure they cannot be changed from the environment or the command line, only by editing them
# here (update the checksum along with the version).
override SAFE_CHAIN_VERSION:=1.5.6
override SAFE_CHAIN_INSTALL_SCRIPT_URL:=https://github.com/AikidoSec/safe-chain/releases/download/$(SAFE_CHAIN_VERSION)/install-safe-chain.sh
override SAFE_CHAIN_INSTALL_SCRIPT_SHA256:=cba28f8ae8bccc8f1e8bab18982cff8dbe2e812a9f04be756618a6c252482673
SAFE_CHAIN_DIR?=$(HOME)/.safe-chain
# Safe-Chain has a dedicated setup mode for CI pipelines (executable shims on the PATH instead of
# aliases in the shell startup files), select it when running in CI
SAFE_CHAIN_INSTALL_FLAGS:=$(if $(filter true,$(CI)),--ci,)
# Shell snippet making sure Aikido Safe-Chain is installed and that its shims wrap the package
# managers (npm, npx, pip, python...) for the rest of the recipe, sub-makes included. It must come
# after the setup of the tools to wrap (`nvm use`, venv activation) on purpose: those put the real
# npm/python first on the PATH, in front of Safe-Chain shims that may already be there.
define activate_safe_chain
( [ -x "$(SAFE_CHAIN_DIR)"/bin/safe-chain ] || $(MAKE) install_aikido_safe_chain ) && \
( [ -d "$(SAFE_CHAIN_DIR)"/shims ] || "$(SAFE_CHAIN_DIR)"/bin/safe-chain setup-ci ) && \
export PATH="$(SAFE_CHAIN_DIR)/shims:$(SAFE_CHAIN_DIR)/bin:$$PATH"
endef
# Shell snippet starting the recipes that need Node: it activates NODE_VERSION through nvm, then
# Safe-Chain, see activate_safe_chain
define activate_node
source "$(NVM_DIR)"/nvm.sh && \
nvm install $(NODE_VERSION) && \
nvm use $(NODE_VERSION) && \
$(activate_safe_chain)
endef
BACKWARD_COMPAT_DATA_DIR=utils/tfhe-backward-compat-data
BACKWARD_COMPAT_DATA_GEN_VERSION:=$(TFHE_VERSION)
CORRUPTED_INPUTS_TEST=tests/corrupted_inputs_deserialization
TEST_VECTORS_DIR=apps/test-vectors
CURRENT_TFHE_VERSION:=$(shell grep '^version[[:space:]]*=' tfhe/Cargo.toml | cut -d '=' -f 2 | xargs)
WASM_PACK_VERSION="0.15.0"
WASM_BINDGEN_VERSION:=$(shell cargo tree --target wasm32-unknown-unknown -e all --prefix none | grep "wasm-bindgen v" | head -n 1 | cut -d 'v' -f2)
WEB_RUNNER_DIR=web-test-runner
WEB_SERVER_DIR=tfhe/web_wasm_parallel_tests
TAPLO_VERSION=0.10.0
TYPOS_VERSION=1.48.0
ZIZMOR_VERSION=1.22.0
WORKFLOW_YAML_FILES='.github/**/*.{yml,yaml}'
CARGO_SEMVER_CHECKS_VERSION=0.47.0
CARGO_AFL_VERSION=0.18.2
CARGO_AUDIT_VERSION=0.22.2
CARGO_CROSS_VERSION=0.2.5
CARGO_DENY_VERSION=0.20.2
CARGO_MLC_VERSION=1.3.0
CARGO_NEXTEST_VERSION=0.9.151
# This is done to avoid forgetting it, we still precise the RUSTFLAGS in the commands to be able to
# copy paste the command in the terminal and change them if required without forgetting the flags
export RUSTFLAGS?=-C target-cpu=native

include utils/tfhe-lints/Makefile
include make/transciphering.mk
include make/compatibility.mk
include make/python.mk
include make/noise_check.mk

# venv to use for this Makefile
# Not taken from the environment on purpose, pass it on the command line: make ... PYTHON_VENV=path
PYTHON_VENV=venv

ifeq ($(GEN_KEY_CACHE_MULTI_BIT_ONLY),TRUE)
		MULTI_BIT_ONLY=--multi-bit-only
else
		MULTI_BIT_ONLY=
endif

# Variables used only for regex_engine example
REGEX_STRING?=''
REGEX_PATTERN?=''

# tfhe-cuda-backend
TFHECUDA_SRC=backends/tfhe-cuda-backend/cuda
TFHECUDA_BUILD=$(TFHECUDA_SRC)/build
ZKCUDA_SRC=backends/zk-cuda-backend/cuda
ZKCUDA_BUILD=$(ZKCUDA_SRC)/build
ZKCUDARS_SRC=backends/zk-cuda-backend/src

# tfhe-hpu-backend
HPU_CONFIG=v80
HPU_SIM_DFLT=TOKIO_WORKER_THREADS=1 hpu_sim --duration 500_s --timing-mode lt --timescale 1_ns

# Prints out recipe name at the beginning of the execution and print it out again at the end if a failure occurs.
define run_recipe_with_details
	@echo "Running recipe: $1"
	@$(MAKE) $1 --no-print-directory || { echo "Recipe '$@' failed"; exit 1; }
endef

.PHONY: rs_check_toolchain # Echo the rust toolchain used for checks
rs_check_toolchain:
	@echo $(RS_CHECK_TOOLCHAIN)

.PHONY: install_rs_check_toolchain # Install the toolchain used for checks
install_rs_check_toolchain:
	@rustup toolchain list | grep -q "$(RS_CHECK_TOOLCHAIN)" || \
	rustup toolchain install --profile default "$(RS_CHECK_TOOLCHAIN)" || \
	( echo "Unable to install $(RS_CHECK_TOOLCHAIN) toolchain, check your rustup installation. \
	Rustup can be downloaded at https://rustup.rs/" && exit 1 )

.PHONY: install_rs_latest_nightly_toolchain # Install the nightly toolchain used to build docs using same version as docs.rs
# We don't check that it exists, because we always want the latest
# and the command below will install/update
install_rs_latest_nightly_toolchain:
	rustup toolchain install --profile default nightly || \
	( echo "Unable to install nightly toolchain, check your rustup installation. \
	Rustup can be downloaded at https://rustup.rs/" && exit 1 )

.PHONY: install_rs_msrv_toolchain # Install the msrv toolchain
install_rs_msrv_toolchain:
	@rustup toolchain install --profile default "$(MIN_RUST_VERSION)" || \
	( echo "Unable to install $(MIN_RUST_VERSION) toolchain, check your rustup installation. \
	Rustup can be downloaded at https://rustup.rs/" && exit 1 )

.PHONY: install_build_wasm32_target # Install the wasm32 toolchain used for builds
install_build_wasm32_target:
	rustup target add wasm32-unknown-unknown || \
	( echo "Unable to install wasm32-unknown-unknown target toolchain, check your rustup installation. \
	Rustup can be downloaded at https://rustup.rs/" && exit 1 )

.PHONY: install_check_wasm32_target # Install the wasm32 toolchain used for checks
install_check_wasm32_target:
	rustup target add wasm32-unknown-unknown --toolchain "$(RS_CHECK_TOOLCHAIN)" || \
	( echo "Unable to install wasm32-unknown-unknown target toolchain, check your rustup installation. \
	Rustup can be downloaded at https://rustup.rs/" && exit 1 )

.PHONY: install_cargo_nextest # Install cargo nextest used for shortint tests
install_cargo_nextest:
	cargo install --locked --version $(CARGO_NEXTEST_VERSION) cargo-nextest

.PHONY: install_wasm_bindgen_cli # Install wasm-bindgen-cli to get access to the test runner
install_wasm_bindgen_cli:
	cargo install --locked wasm-bindgen-cli --version "$(WASM_BINDGEN_VERSION)"

.PHONY: check_default_toolchain_msrv # Check that the toolchain in `rust-toolchain.toml` matches the MSRV
check_default_toolchain_msrv:
	./scripts/check_default_toolchain_msrv.sh

.PHONY: install_wasm_pack # Install wasm-pack to build JS packages
install_wasm_pack:
	@wasm-pack --version | grep "$(WASM_PACK_VERSION)" > /dev/null 2>&1 || \
	cargo install --locked wasm-pack@$(WASM_PACK_VERSION) || \
	( echo "Unable to install cargo wasm-pack, unknown error." && exit 1 )

.PHONY: install_node # Install last version of NodeJS via nvm
install_node:
	@# macOS is zsh now
	@if [[ "$(OS)" == "Darwin" ]]; then\
		"$(MAKE)" install_node_zsh;\
	else \
		"$(MAKE)" install_node_bash;\
	fi

.PHONY: install_node_bash # Install last version of NodeJS via nvm for bash
install_node_bash: target_shell = bash
install_node_bash: install_node_impl

.PHONY: install_node_zsh # Install last version of NodeJS via nvm for zsh
install_node_zsh: target_shell = zsh
install_node_zsh: install_node_impl

.PHONY: install_node_impl # Install last version of NodeJS via nvm for a given input shell
install_node_impl:
	curl -o nvm_install.sh https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.3/install.sh
	@echo "2ed5e94ba12434370f0358800deb69f514e8bce90f13beb0e1b241d42c6abafd nvm_install.sh" > nvm_checksum
	@sha256sum -c nvm_checksum
	@rm nvm_checksum
	@if ! [ -d "$(NVM_DIR)" ]; then mkdir -p "$(NVM_DIR)"; fi
	$(SHELL) nvm_install.sh
	@rm nvm_install.sh
	$(target_shell) -i -c 'source "$(NVM_DIR)"/nvm.sh && nvm install $(NODE_VERSION)' || \
	( echo "Unable to install node, unknown error." && exit 1 )

.PHONY: node_version # Return Node version that will be installed
node_version:
	@echo "$(NODE_VERSION)"

.PHONY: node_latest_version # Resolve NODE_VERSION to the most recent matching Node release (requires network access)
node_latest_version:
	@curl -fsSL "$(NVM_NODEJS_ORG_MIRROR)/index.tab" | \
	awk -F'\t' -v wanted="$(NODE_VERSION)" \
		'NR > 1 && ($$1 == "v" wanted || index($$1, "v" wanted ".") == 1) { print substr($$1, 2) }' | \
	sort -t '.' -k 1,1n -k 2,2n -k 3,3n | tail -n 1 | grep . || \
	( echo "Unable to resolve the latest Node $(NODE_VERSION) release from $(NVM_NODEJS_ORG_MIRROR)" >&2 && exit 1 )

.PHONY: install_dieharder # Install dieharder for apt distributions or macOS
install_dieharder:
	@dieharder -h > /dev/null 2>&1 || \
	if [[ "$(OS)" == "Linux" ]]; then \
		sudo apt update && sudo apt install -y dieharder; \
	elif [[ "$(OS)" == "Darwin" ]]; then\
		brew install dieharder; \
	fi || ( echo "Unable to install dieharder, unknown error." && exit 1 )

.PHONY: install_cargo_audit # Check dependencies
install_cargo_audit:
	cargo install --locked --version $(CARGO_AUDIT_VERSION) cargo-audit

.PHONY: install_cargo_deny # Install cargo-deny for license checks
install_cargo_deny:
	cargo install --locked --version $(CARGO_DENY_VERSION) cargo-deny

.PHONY: install_cargo_afl # Install cargo-afl and build its AFL LLVM runtime for the active rustc
install_cargo_afl: install_rs_msrv_toolchain
	@# Skip the install if the pinned version is already on disk; cargo install otherwise.
	@cargo afl --version 2>/dev/null | grep -q "$(CARGO_AFL_VERSION)" \
		|| cargo install --locked --version $(CARGO_AFL_VERSION) cargo-afl
	@# `cargo afl config --build` is fatal (not idempotent) when the runtime is already built
	@# for the active rustc; treat "already built" as success so this stays callable as a dep.
	@if output=$$(cargo afl config --build 2>&1); then \
		echo "$$output"; \
	elif echo "$$output" | grep -q "already built"; then \
		:; \
	else \
		echo "$$output" >&2; \
		exit 1; \
	fi

.PHONY: install_taplo # Check Cargo.toml format
install_taplo:
	@taplo --version | grep -q -F "$(TAPLO_VERSION)" || \
	cargo install --locked taplo-cli@$(TAPLO_VERSION)

.PHONY: install_typos_checker # Install typos checker
install_typos_checker:
	@typos --version | grep -q -F "$(TYPOS_VERSION)" || \
	cargo install --locked typos-cli@$(TYPOS_VERSION)

.PHONY: install_zizmor # Install zizmor workflow security checker
install_zizmor:
	@zizmor --version | grep -q -F "$(ZIZMOR_VERSION)" || \
	cargo install --locked zizmor@$(ZIZMOR_VERSION)

.PHONY: zizmor_version # Return zizmor version that will be installed
zizmor_version:
	@echo "$(ZIZMOR_VERSION)"

.PHONY: install_cargo_cross # Install cross for big endian tests
install_cargo_cross:
	cargo install --locked --version $(CARGO_CROSS_VERSION) cross

.PHONY: install_linelint_ci # Install Linelint newline linter at repository root for CI pipeline
install_linelint_ci:
	wget -O linelint https://github.com/fernandrone/linelint/releases/download/0.0.6/linelint-linux-amd64
	@echo "16b70fb7b471d6f95cbdc0b4e5dc2b0ac9e84ba9ecdc488f7bdf13df823aca4b linelint" > linelint_checksum && \
	sha256sum -c linelint_checksum && \
	rm linelint_checksum && \
	chmod +x linelint

.PHONY: fetch_aikido_safe_chain # Fetch Aikido Safe-Chain installation script for Linux
fetch_aikido_safe_chain:
	curl -fsSL -o safe_chain_install.sh "$(SAFE_CHAIN_INSTALL_SCRIPT_URL)"
	echo "$(SAFE_CHAIN_INSTALL_SCRIPT_SHA256)  safe_chain_install.sh" | sha256sum -c -

.PHONY: install_aikido_safe_chain # Install Aikido Safe-Chain to protect against NPM supply-chain attacks, uses the CI setup mode when CI=true
install_aikido_safe_chain: fetch_aikido_safe_chain
	sh safe_chain_install.sh $(SAFE_CHAIN_INSTALL_FLAGS)

.PHONY: install_hpu_sim # Install Hpu simulation binary
install_hpu_sim: install_rs_check_toolchain
	@hpu_sim --help > /dev/null 2>&1 || \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" install hpu_sim --git https://github.com/zama-ai/hpu_sim --locked --rev 09d7a24b644269fac8640f81dc9d05304b97eeaa || \
	( echo "Unable to install hpu_sim, unknown error." && exit 1 )

.PHONY: check_linelint_installed # Check if linelint newline linter is installed
check_linelint_installed:
	@printf "\n" | linelint - > /dev/null 2>&1 || \
	( echo "Unable to locate linelint. Try installing it: https://github.com/fernandrone/linelint/releases" && exit 1 )

.PHONY: check_linelint_installed_ci # Check if linelint newline linter is installed for CI pipeline
check_linelint_installed_ci:
	@printf "\n" | ./linelint - > /dev/null 2>&1 || \
	( echo "Unable to locate linelint. Run 'make install_linelint_ci'" && exit 1 )

.PHONY: check_actionlint_installed # Check if actionlint workflow linter is installed
check_actionlint_installed:
	@actionlint --version > /dev/null 2>&1 || \
	( echo "Unable to locate actionlint. Try installing it: https://github.com/rhysd/actionlint/releases" && exit 1 )

.PHONY: check_nvm_installed # Check if Node Version Manager is installed
check_nvm_installed:
	@source "$(NVM_DIR)"/nvm.sh && nvm --version > /dev/null 2>&1 || \
	( echo "Unable to locate Node. Run 'make install_node'" && exit 1 )

.PHONY: install_mlc # Install mlc (Markup Link Checker)
install_mlc:
	cargo install --locked --version $(CARGO_MLC_VERSION) mlc

fmt: FMT_CHECK =
.PHONY: fmt # Format rust code
fmt: fmt_internal

check_fmt: FMT_CHECK = --check
.PHONY: check_fmt # Check rust code format
check_fmt: fmt_internal

.PHONY: fmt_internal # internal recipe for fmt
fmt_internal: install_rs_check_toolchain
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" fmt $(FMT_CHECK)
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" -Z unstable-options -C utils/tfhe-lints fmt $(FMT_CHECK)
	for manifest in `find utils/tfhe-forward-compat-matrices -name Cargo.toml`; do \
		dir=`dirname $$manifest`; \
		echo "fmt $$dir"; \
		cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" -Z unstable-options -C $$dir fmt $(FMT_CHECK); \
	done
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" -Z unstable-options -C apps/trivium fmt $(FMT_CHECK)
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" -Z unstable-options -C apps/princev2 fmt $(FMT_CHECK)
	for crate in `ls -1 $(BACKWARD_COMPAT_DATA_DIR)/crates/ | grep generate_`; do \
		echo "fmt $$crate"; \
		cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" -Z unstable-options -C $(BACKWARD_COMPAT_DATA_DIR)/crates/$$crate fmt $(FMT_CHECK); \
	done

.PHONY: fmt_js # Format javascript code
fmt_js: check_nvm_installed
	$(activate_node) && \
	$(MAKE) -C tfhe/web_wasm_parallel_tests fmt && \
	$(MAKE) -C tfhe/js_on_wasm_tests fmt && \
	$(MAKE) -C utils/wasm-par-mq fmt

SEMGREP_LINT_VENV=venv_semgrep_lint
.PHONY: semgrep_lint_setup_venv # Create venv with semgrep and the python requirements of the GPU lint checks
semgrep_lint_setup_venv:
	$(call create_python_venv_with_requirements,$(SEMGREP_LINT_VENV),scripts/gpu-lint-requirements.txt)

.PHONY: semgrep_and_lint_gpu_code # Run semgrep and lint checks on CUDA backend code
semgrep_and_lint_gpu_code: semgrep_lint_setup_venv
	find "$(TFHECUDA_SRC)" -name '*.h' -o -name '*.cuh' -o -name '*.cu' \
		| grep -v '/cmake-build-debug/' \
		| grep -v '/build/' \
		| xargs $(SEMGREP_LINT_VENV)/bin/semgrep --error --config "$(TFHECUDA_SRC)/.semgrep/release-ordering.yaml" --scan-unknown-extensions
	$(SEMGREP_LINT_VENV)/bin/python "scripts/gpu/check_scratch_cleanup.py"

.PHONY: semver_check_cuda_backend # Run semver checks on tfhe-cuda-backend
semver_check_cuda_backend:
	cargo install cargo-semver-checks@$(CARGO_SEMVER_CHECKS_VERSION) --locked
	DOCS_RS=1 cargo semver-checks --package tfhe-cuda-backend

.PHONY: semver_check_zk_cuda_backend # Run semver checks on zk-cuda-backend
semver_check_zk_cuda_backend:
	cargo install cargo-semver-checks@$(CARGO_SEMVER_CHECKS_VERSION) --locked
	DOCS_RS=1 cargo semver-checks --package zk-cuda-backend

.PHONY: semver_check_cuda_common # Run semver checks on tfhe-cuda-common
semver_check_cuda_common:
	cargo install cargo-semver-checks@$(CARGO_SEMVER_CHECKS_VERSION) --locked
	DOCS_RS=1 cargo semver-checks --package tfhe-cuda-common

.PHONY: check_documentation_up_to_date_gpu # Check that new code is documented with doxygen style-comments
check_documentation_up_to_date_gpu: setup_python_venv
	$(PYTHON_VENV)/bin/python ci/check_doxygen_gpu.py

GPU_WORKFLOWS_TABLE_VENV=venv_gpu_workflows_table
.PHONY: gpu_workflows_table_setup_venv # Create venv with the python requirements of the GPU workflows table
gpu_workflows_table_setup_venv:
	$(call create_python_venv_with_requirements,$(GPU_WORKFLOWS_TABLE_VENV),ci/gpu_workflows_table_requirements.txt)

.PHONY: gpu_workflows_report_pdf # Generate a PDF table of GPU CI workflows from workflow YAML files
gpu_workflows_report_pdf: gpu_workflows_table_setup_venv
	$(GPU_WORKFLOWS_TABLE_VENV)/bin/python ci/gpu_workflows_table.py | $(GPU_WORKFLOWS_TABLE_VENV)/bin/python ci/csv_to_ods.py workflows_auto.ods
	libreoffice --headless --convert-to pdf workflows_auto.ods

.PHONY: fmt_gpu # Format rust and cuda code
fmt_gpu: install_rs_check_toolchain
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" fmt
	cd "$(TFHECUDA_SRC)" && ./format_tfhe_cuda_backend.sh
	cd "$(ZKCUDA_SRC)" && ./format_zk_cuda_backend.sh

.PHONY: fmt_c_tests # Format c tests
fmt_c_tests:
	find tfhe/c_api_tests/ -regex '.*\.\(cpp\|hpp\|cu\|c\|h\)' -exec clang-format -style=file -i {} \;

.PHONY: fmt_toml # Format TOML files
fmt_toml: install_taplo
	taplo fmt

.PHONY: check_fmt_c_tests # Check C tests format
check_fmt_c_tests:
	find tfhe/c_api_tests/ -regex '.*\.\(cpp\|hpp\|cu\|c\|h\)' -exec clang-format --dry-run --Werror -style=file {} \;

.PHONY: check_fmt_gpu # Check rust and cuda code format
check_fmt_gpu: install_rs_check_toolchain
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" fmt --check
	cd "$(TFHECUDA_SRC)" && ./format_tfhe_cuda_backend.sh -c
	cd "$(ZKCUDA_SRC)" && ./format_zk_cuda_backend.sh -c

.PHONY: check_fmt_js # Check javascript code format
check_fmt_js: check_nvm_installed
	$(activate_node) && \
	$(MAKE) -C tfhe/web_wasm_parallel_tests check_fmt && \
	$(MAKE) -C tfhe/js_on_wasm_tests check_fmt && \
	$(MAKE) -C utils/wasm-par-mq check_fmt

.PHONY: check_fmt_toml # Check TOML files format
check_fmt_toml: install_taplo
	@RUST_LOG=warn taplo fmt --check || \
	{ echo "TOML files format check failed. Please run 'make fmt_toml'"; exit 1; }

.PHONY: check_typos # Check for typos in codebase
check_typos: install_typos_checker
	@git ls-files ":!*.png" ":!*.cbor" ":!*.bcode" ":!*.ico" ":!*/twiddles.cu" ":!*/fft16x16x4_twiddles.cuh" ":!*.hpu" ":!*/pbs128_golden_data/*.rs" ":!ci/csv_to_ods.py" | typos --file-list - && echo "No typos found"

.PHONY: clippy_gpu # Run clippy lints on tfhe with "gpu" enabled, once with production-only features and once with experimental features
clippy_gpu: install_rs_check_toolchain
	@printf '\n\nRunning clippy_gpu with production-only features (gpu)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,pbs-stats,zk-pok \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	@printf '\n\nRunning clippy_gpu with gpu + gpu-experimental-pbs\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,pbs-stats,zk-pok \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	@printf '\n\nRunning clippy_gpu with gpu + gpu-experimental-transciphering\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-transciphering,pbs-stats,zk-pok \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	@printf '\n\nRunning clippy_gpu with gpu + gpu-experimental-ops\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-ops,pbs-stats,zk-pok \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	@printf '\n\nRunning clippy_gpu with gpu + gpu-experimental-pbs + gpu-experimental-transciphering + gpu-experimental-ops\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,gpu-experimental-transciphering,gpu-experimental-ops,pbs-stats,zk-pok \
		--all-targets \
		-p tfhe -- --no-deps -D warnings

.PHONY: check_gpu # Run check on tfhe with "gpu" enabled, once with production-only features and once with experimental features
check_gpu: install_rs_check_toolchain
	@printf '\n\nRunning check_gpu with production-only features (gpu)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" check \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,pbs-stats \
		--all-targets \
		-p tfhe
	@printf '\n\nRunning check_gpu with gpu + gpu-experimental-pbs\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" check \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,pbs-stats \
		--all-targets \
		-p tfhe
	@printf '\n\nRunning check_gpu with gpu + gpu-experimental-transciphering\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" check \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-transciphering,pbs-stats \
		--all-targets \
		-p tfhe
	@printf '\n\nRunning check_gpu with gpu + gpu-experimental-ops\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" check \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-ops,pbs-stats \
		--all-targets \
		-p tfhe
	@printf '\n\nRunning check_gpu with gpu + gpu-experimental-pbs + gpu-experimental-transciphering + gpu-experimental-ops\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" check \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,gpu-experimental-transciphering,gpu-experimental-ops,pbs-stats \
		--all-targets \
		-p tfhe

.PHONY: clippy_hpu # Run clippy lints on tfhe with "hpu" enabled
clippy_hpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,hpu,pbs-stats \
		--all-targets \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy_gpu_hpu # Run clippy lints on tfhe with "gpu" and "hpu" enabled, once with production-only features and once with experimental features
clippy_gpu_hpu: install_rs_check_toolchain
	@printf '\n\nRunning clippy_gpu_hpu with production-only features (gpu + hpu)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,hpu,pbs-stats,zk-pok \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	@printf '\n\nRunning clippy_gpu_hpu with production and experimental features (gpu + hpu + gpu-experimental-pbs + gpu-experimental-transciphering)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,gpu-experimental-transciphering,hpu,pbs-stats,zk-pok \
		--all-targets \
		-p tfhe -- --no-deps -D warnings

.PHONY: fix_newline # Fix newline at end of file issues to be UNIX compliant
fix_newline: check_linelint_installed
	linelint -a .

.PHONY: check_newline # Check for newline at end of file to be UNIX compliant
check_newline: check_linelint_installed
	linelint .

.PHONY: check_newline_ci # Check for newline at end of file to be UNIX compliant
check_newline_ci: check_linelint_installed_ci
	./linelint .

.PHONY: lint_workflow # Run static linter on GitHub workflows
lint_workflow: check_actionlint_installed
	actionlint

.PHONY: fmt_workflow # Format GitHub workflows and actions YAML files
fmt_workflow: check_nvm_installed
	$(activate_node) && npm ci --prefix ci --ignore-scripts && \
	ci/node_modules/.bin/prettier --write $(WORKFLOW_YAML_FILES)

# Check does not go through the nvm install, since the GH runner already has npm available
# however we do make sure safe chain is activated to benefit from the protection
.PHONY: check_fmt_workflow # Check GitHub workflows and actions YAML files format
check_fmt_workflow:
	$(activate_safe_chain) && npm ci --prefix ci --ignore-scripts && \
	ci/node_modules/.bin/prettier --check $(WORKFLOW_YAML_FILES) || \
	{ echo "Workflow files format check failed. Please run 'make fmt_workflow'"; exit 1; }

.PHONY: check_workflow_security # Run zizmor security checker on GitHub workflows
check_workflow_security: install_zizmor
	zizmor --persona pedantic .

.PHONY: check_iac_security # Run the trivy-iac scan from ci-templates, at the commit pinned in ci_lint.yml (needs Docker)
check_iac_security:
	@sha=$$(sed -n 's|.*ci-templates/.github/actions/trivy-iac@\([0-9a-f]\{40\}\).*|\1|p' .github/workflows/ci_lint.yml); \
	[ -n "$$sha" ] || { echo "trivy-iac pin not found in ci_lint.yml"; exit 1; }; \
	dir="$${TMPDIR:-/tmp}/ci-templates-$$sha"; \
	if [ ! -f "$$dir/.github/actions/trivy-iac/scan.sh" ]; then \
		rm -rf "$$dir" && git init -q "$$dir" && \
		git -C "$$dir" fetch -q --depth 1 https://github.com/zama-ai/ci-templates.git "$$sha" && \
		git -C "$$dir" checkout -q FETCH_HEAD || exit 1; \
	fi; \
	MISCONFIG_SCANNERS=terraform "$$dir/.github/actions/trivy-iac/scan.sh"

DEPENDABOT_COVERAGE_VENV=venv_dependabot_coverage
.PHONY: dependabot_coverage_setup_venv # Create venv with the python requirements of the dependabot coverage check
dependabot_coverage_setup_venv:
	$(call create_python_venv_with_requirements,$(DEPENDABOT_COVERAGE_VENV),scripts/dependabot-coverage-requirements.txt)

.PHONY: check_dependabot_coverage # Check that the dependabot configuration tracks all the dependency manifests
check_dependabot_coverage: dependabot_coverage_setup_venv
	$(DEPENDABOT_COVERAGE_VENV)/bin/python scripts/check_dependabot_coverage.py

.PHONY: clippy_core # Run clippy lints on core_crypto with and without experimental features
clippy_core: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=experimental \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--no-default-features \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--no-default-features \
		--features=experimental \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=zk-pok \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy_shortint # Run clippy lints enabling the shortint features
clippy_shortint: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint,experimental \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=zk-pok,shortint \
		--all-targets \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy_integer # Run clippy lints enabling the integer features
clippy_integer: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=integer \
		--all-targets \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=integer,experimental \
		--all-targets \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy # Run clippy lints enabling the shortint, integer
clippy: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=shortint,integer \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy_rustdoc # Run clippy lints on doctests of tfhe (shortint, integer, zk-pok) and tfhe-experimental
clippy_rustdoc: install_rs_check_toolchain
	if [[ "$(OS)" != "Linux" && "$(OS)" != "Darwin" ]]; then \
		echo "WARNING: skipped clippy_rustdoc, unsupported OS $(OS)"; \
		exit 0; \
	fi && \
	CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
		cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" test --doc \
		--features=shortint,integer,zk-pok,pbs-stats,strings,experimental,experimental-graph \
		-p tfhe -- --nocapture && \
	CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
		cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" test --doc \
		--features=boolean,crt,internal-keycache \
		-p tfhe-experimental -- --nocapture

.PHONY: clippy_rustdoc_gpu # Run clippy lints on doctests enabling the shortint, integer and zk-pok, once with production-only features and once with experimental features
clippy_rustdoc_gpu: install_rs_check_toolchain
	if [[ "$(OS)" != "Linux" ]]; then \
		echo "WARNING: skipped clippy_rustdoc_gpu, unsupported OS $(OS)"; \
		exit 0; \
	fi && \
	printf '\n\nRunning clippy_rustdoc_gpu with production-only features (gpu)\n\n\n' && \
	CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
		cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" test --doc \
		--features=shortint,integer,zk-pok,pbs-stats,strings,experimental,experimental-graph,gpu,gpu-zk \
		-p tfhe -- --nocapture && \
	printf '\n\nRunning clippy_rustdoc_gpu with production and experimental features (gpu + gpu-experimental-pbs + gpu-experimental-transciphering)\n\n\n' && \
	CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
		cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" test --doc \
		--features=shortint,integer,zk-pok,pbs-stats,strings,experimental,experimental-graph,gpu,gpu-zk,gpu-experimental-pbs,gpu-experimental-transciphering \
		-p tfhe -- --nocapture

.PHONY: clippy_c_api # Run clippy lints enabling the shortint and the C API
clippy_c_api: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint-c-api,high-level-c-api \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy_js_wasm_api # Run clippy lints enabling the shortint, integer and the js wasm API
clippy_js_wasm_api: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=integer-js-wasm-api \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=integer-js-wasm-api,zk-pok \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=integer-js-wasm-api,zk-pok,parallel-wasm-api \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=integer-js-wasm-api,zk-pok,cross-origin-wasm-api \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=shortint-js-wasm-api \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--features=integer-client-js-wasm-api,zk-pok \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy_tasks # Run clippy lints on helper tasks crate.
clippy_tasks: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		-p tasks -- --no-deps -D warnings

.PHONY: clippy_trivium # Run clippy lints on Trivium app
clippy_trivium: install_rs_check_toolchain
	cd apps/trivium; RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-trivium -- --no-deps -D warnings

.PHONY: clippy_forward_compat # Run clippy lints on the forward compat matrix crates
clippy_forward_compat: install_rs_check_toolchain
	for manifest in `find utils/tfhe-forward-compat-matrices -name Cargo.toml`; do \
		echo "clippy $$manifest"; \
		RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
			--manifest-path $$manifest -- --no-deps -D warnings; \
	done

.PHONY: clippy_princev2 # Run clippy lints on PRINCEv2 app
clippy_princev2: install_rs_check_toolchain
	cd apps/princev2; RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-princev2 -- --no-deps -D warnings

.PHONY: clippy_ws_tests # Run clippy on the workspace level tests
clippy_ws_tests: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --tests \
		-p tests --features=shortint,integer,zk-pok,strings -- --no-deps -D warnings

.PHONY: clippy_all_targets # Run clippy lints on all targets (benches, examples, etc.)
clippy_all_targets: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=shortint,integer,internal-keycache,zk-pok,strings,pbs-stats \
		-p tfhe -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=shortint,integer,internal-keycache,zk-pok,strings,pbs-stats,experimental,experimental-graph \
		-p tfhe -- --no-deps -D warnings

.PHONY: clippy_tfhe_csprng # Run clippy lints on tfhe-csprng
clippy_tfhe_csprng: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=parallel,software-prng -p tfhe-csprng -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=parallel -p tfhe-csprng -- --no-deps -D warnings

.PHONY: clippy_experimental # Run clippy lints on each module of tfhe-experimental
clippy_experimental: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=boolean,internal-keycache \
		-p tfhe-experimental -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=crt,internal-keycache \
		-p tfhe-experimental -- --no-deps -D warnings

.PHONY: clippy_zk_pok # Run clippy lints on tfhe-zk-pok
clippy_zk_pok: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-zk-pok -- --no-deps -D warnings

.PHONY: clippy_zk_pok_wasm # Run clippy lints on tfhe-zk-pok for wasm32 target
clippy_zk_pok_wasm: install_rs_check_toolchain install_check_wasm32_target
	RUSTFLAGS="$(WASM_RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--target wasm32-unknown-unknown \
		-p tfhe-zk-pok -- --no-deps -D warnings
	RUSTFLAGS="$(WASM_RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy \
		--target wasm32-unknown-unknown \
		-p tfhe-zk-pok --features cross-origin-wasm -- --no-deps -D warnings

.PHONY: clippy_versionable # Run clippy lints on tfhe-versionable
clippy_versionable: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-versionable-derive -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-versionable -- --no-deps -D warnings

.PHONY: clippy_safe_serialize # Run clippy lints on tfhe-safe-serialize
clippy_safe_serialize: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-safe-serialize -- --no-deps -D warnings

.PHONY: clippy_param_dedup # Run clippy lints on param_dedup tool
clippy_param_dedup: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p param_dedup -- --no-deps -D warnings

.PHONY: clippy_fuzz # Run clippy lints on fuzzing crates
clippy_fuzz: install_rs_check_toolchain
	@find utils/fuzz -name Cargo.toml -not -path '*/target/*' | while read crate; do \
		for features in "" --all-features; do \
			echo "checking $$(dirname $$crate) $$features"; \
			DOCS_RS=1 RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
				$$features --manifest-path $$crate -- --no-deps -D warnings || exit 1; \
		done; \
	done

.PHONY: fuzz_system_config # Configure kernel for AFL fuzzing (one-shot per runner boot)
fuzz_system_config: install_cargo_afl
	cargo afl system-config

.PHONY: check_fuzz_system_config # Verify AFL kernel settings are in place; print fix command if not
check_fuzz_system_config:
	@# AFL only aborts when core_pattern pipes to an external handler ("|" prefix); any other
	@# value (empty, "core", "core.%p"...) is acceptable.
	@cp=$$(cat /proc/sys/kernel/core_pattern 2>/dev/null); \
	case "$$cp" in \
		\|*) \
			echo "ERROR: AFL refuses to start because kernel.core_pattern pipes to a crash reporter ('$$cp')." >&2; \
			echo "Run this first (needs sudo, persists until reboot):" >&2; \
			echo "  make fuzz_system_config" >&2; \
			exit 1;; \
	esac

.PHONY: fuzz_precampaign # Build AFL harnesses and seed corpus (auxiliary keys, CRS, public key)
fuzz_precampaign: install_cargo_afl
	cd utils/fuzz && ./build.sh --corpusgen

.PHONY: fuzz_build # Build AFL harnesses but do NOT seed corpus
fuzz_build: install_cargo_afl
	cd utils/fuzz && ./build.sh

.PHONY: fuzz_run # Run an AFL fuzzing campaign (override length with FUZZ_DURATION_SECONDS, per-instance logs with FUZZ_LOG_MODE)
fuzz_run: install_cargo_afl check_fuzz_system_config
	cd utils/fuzz && ./run.sh $(if $(FUZZ_DURATION_SECONDS),--duration-seconds $(FUZZ_DURATION_SECONDS)) \
		$(if $(FUZZ_LOG_MODE),--logs $(FUZZ_LOG_MODE))

.PHONY: fuzz_postcampaign # Postprocess a finished campaign: save crashes, minimize corpus, write summary.md
fuzz_postcampaign: install_cargo_afl
	cd utils/fuzz && ./postcampaign.sh

.PHONY: fuzz_clean # Remove all artifacts produced by a campaign (keeps corpus/ and aux_data/)
fuzz_clean:
	rm -rf utils/fuzz/sync_dir utils/fuzz/stored_corpus utils/fuzz/stored_crashes utils/fuzz/summary.md

.PHONY: fuzz_clean_all # Also wipe seed corpus and generated aux data (keys/CRS); next run must re-seed
fuzz_clean_all: fuzz_clean
	rm -rf utils/fuzz/corpus utils/fuzz/aux_data

.PHONY: fuzz_gpu_postcampaign # Postprocess a finished GPU campaign: save crashes, minimize corpus, write summary.md
fuzz_gpu_postcampaign: install_cargo_afl
	cd utils/fuzz && ./postcampaign.sh --gpu

.PHONY: fuzz_gpu_precampaign # Build GPU AFL harness and seed GPU corpus (corpus gen runs on CPU)
fuzz_gpu_precampaign: install_cargo_afl
	cd utils/fuzz && ./build.sh --gpu --corpusgen

.PHONY: fuzz_gpu_build # Build GPU AFL harness but do NOT seed corpus
fuzz_gpu_build: install_cargo_afl
	cd utils/fuzz && ./build.sh --gpu

.PHONY: fuzz_gpu_run # Run GPU AFL harness: 2 instances per GPU, auto-detected via nvidia-smi
fuzz_gpu_run: check_fuzz_system_config
	cd utils/fuzz && ./run.sh --gpu $(if $(FUZZ_DURATION_SECONDS),--duration-seconds $(FUZZ_DURATION_SECONDS))

.PHONY: fuzz_gpu_reproduce # Reproduce GPU crashes from a CI artifact: GPU_FUZZ_ARTIFACT=<unpacked-artifact-dir>
fuzz_gpu_reproduce:
	$(if $(GPU_FUZZ_ARTIFACT),,$(error GPU_FUZZ_ARTIFACT is not set. Usage: make fuzz_gpu_reproduce GPU_FUZZ_ARTIFACT=<unpacked-artifact-dir>))
	TFHE_CUDA_FUZZING=1 cargo build -p harness-cuda-compute --features gpu
	@harness=cuda-compute; \
	crashes="$(GPU_FUZZ_ARTIFACT)/stored_crashes/$$harness"; \
	if [ ! -d "$$crashes" ]; then \
		echo "==> $$harness: no crashes dir at $$crashes, nothing to reproduce"; \
		exit 0; \
	fi; \
	total=$$(ls "$$crashes" | wc -l); \
	echo "==> $$harness: reproducing $$total crash(es) from $$crashes"; \
	failed=0; \
	for f in "$$crashes"/*; do \
		echo "--- $$(basename $$f)"; \
		if RUST_BACKTRACE=1 TFHE_FUZZ_AUX_DIR="$(GPU_FUZZ_ARTIFACT)/aux_data" \
				./target/debug/harness-$$harness < "$$f"; then \
			echo "    (no crash)"; \
		else \
			failed=$$((failed + 1)); \
		fi; \
	done; \
	echo "==> $$harness: $$failed/$$total inputs crashed"

.PHONY: clippy_wasm_par_mq # Run clippy lints on wasm-par-mq and its examples
clippy_wasm_par_mq: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets --all-features \
		-p wasm-par-mq -p wasm-par-mq-web-tests -p wasm-par-mq-example-msm -- --no-deps -D warnings

.PHONY: clippy_backward_compat_data # Run clippy lints on tfhe-backward-compat-data
clippy_backward_compat_data: install_rs_check_toolchain # the toolchain is selected with toolchain.toml
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-backward-compat-data -- --no-deps -D warnings
	@# Some old crates are x86 specific, only run in that case
	@if uname -a | grep -q x86; then \
		for crate in `ls -1 $(BACKWARD_COMPAT_DATA_DIR)/crates/ | grep generate_`; do \
			echo "checking $$crate"; \
			RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" -Z unstable-options \
				-C $(BACKWARD_COMPAT_DATA_DIR)/crates/$$crate clippy --all --all-targets -- --no-deps -D warnings; \
		done \
	else \
		echo "Cannot run clippy for backward compat crate on non x86 platform for now."; \
	fi

CARGO_LOCK_DIRS := $(shell git ls-files '*Cargo.lock' | xargs -n1 dirname)
# All lock dirs except backward-compat generate_* crates (pinned to historical versions).
FLOATING_LOCK_DIRS := $(shell git ls-files '*Cargo.lock' | grep -v 'crates/generate_' | xargs -n1 dirname)

.PHONY: check_cargo_lock # Check all Cargo.lock files are up to date with their Cargo.toml
check_cargo_lock:
	@for dir in $(CARGO_LOCK_DIRS); do \
		echo "checking Cargo.lock for $$dir"; \
		( cd $$dir && cargo metadata --locked --format-version 1 > /dev/null ) || \
		( echo "Cargo.lock for $$dir is out of date. Update it with:" && \
		  echo "  make update_cargo_lock" && \
		  echo "then commit the updated Cargo.lock." && exit 1 ); \
	done

.PHONY: update_cargo_lock # Update all Cargo.lock files to match their Cargo.toml
update_cargo_lock:
	@for dir in $(CARGO_LOCK_DIRS); do \
		echo "updating Cargo.lock for $$dir"; \
		( cd $$dir && cargo metadata --format-version 1 > /dev/null ); \
	done

.PHONY: clippy_test_vectors # Run clippy lints on the test vectors app
clippy_test_vectors: install_rs_check_toolchain
	cd apps/test-vectors; RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-test-vectors -- --no-deps -D warnings

# WARNING: This target is not directly run in CI. When adding a subtarget here,
# MAKE SURE TO ALSO ADD IT TO A PCC BATCH BELOW
.PHONY: clippy_all # Run all clippy targets
clippy_all: clippy_rustdoc clippy clippy_shortint clippy_integer clippy_all_targets \
clippy_c_api clippy_js_wasm_api clippy_tasks clippy_core clippy_tfhe_csprng clippy_experimental clippy_zk_pok clippy_zk_pok_wasm clippy_trivium clippy_princev2 \
clippy_versionable clippy_safe_serialize clippy_tfhe_lints clippy_ws_tests clippy_bench clippy_param_dedup \
clippy_benchmark_spec clippy_benchmark_spec_js clippy_benchmark_parser clippy_data_extractor clippy_test_vectors clippy_backward_compat_data clippy_wasm_par_mq \
clippy_fuzz

.PHONY: clippy_fast # Run main clippy targets
clippy_fast: clippy_rustdoc clippy clippy_all_targets clippy_c_api clippy_js_wasm_api clippy_tasks \
clippy_core clippy_tfhe_csprng

.PHONY: clippy_cuda_backend # Run clippy lints on the tfhe-cuda-backend
clippy_cuda_backend: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-cuda-backend -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p zk-cuda-backend -- --no-deps -D warnings

.PHONY: clippy_hpu_backend # Run clippy lints on the tfhe-hpu-backend
clippy_hpu_backend: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		-p tfhe-hpu-backend -- --no-deps -D warnings

.PHONY: check_rust_bindings_did_not_change # Check rust bindings are up to date for tfhe-cuda-backend and tfhe-cuda-common
check_rust_bindings_did_not_change:
	cargo build -p tfhe-cuda-backend && "$(MAKE)" fmt_gpu && \
	git diff --quiet HEAD -- backends/tfhe-cuda-backend/src/bindings.rs || \
	( echo "Generated bindings have changed! Please run 'git add backends/tfhe-cuda-backend/src/bindings.rs' \
	and commit the changes." && exit 1 )
	git diff --quiet HEAD -- backends/tfhe-cuda-common/src/cuda_bind.rs || \
	( echo "Generated bindings have changed! Please run 'git add backends/tfhe-cuda-common/src/cuda_bind.rs' \
	and commit the changes." && exit 1 )

.PHONY: audit_dependencies # Run cargo audit to check vulnerable dependencies
audit_dependencies: install_cargo_audit
	cargo audit

.PHONY: check_licenses # Run cargo-deny on licenses
check_licenses: install_cargo_deny
	cargo deny check licenses

.PHONY: check_floating_deps # Build & lint tfhe-rs against the latest semver-compatible deps
check_floating_deps:
	@for dir in $(FLOATING_LOCK_DIRS); do \
		rm -f $$dir/Cargo.lock; \
	done
	$(MAKE) clippy_all

.PHONY: build_core # Build core_crypto without experimental features
build_core:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
		--no-default-features -p tfhe
	@if [[ "$(AVX512_SUPPORT)" == "ON" ]]; then \
		RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
			--features=avx512 -p tfhe; \
	fi

.PHONY: build_core_experimental # Build core_crypto with experimental features
build_core_experimental:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
		--no-default-features --features=experimental -p tfhe
	@if [[ "$(AVX512_SUPPORT)" == "ON" ]]; then \
		RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
			--features=experimental,avx512 -p tfhe; \
	fi

.PHONY: build_boolean # Build the boolean module of tfhe-experimental
build_boolean:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
		--features=boolean -p tfhe-experimental --all-targets

.PHONY: build_shortint # Build with shortint enabled
build_shortint:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
		--features=shortint -p tfhe --all-targets

.PHONY: build_integer # Build with integer enabled
build_integer:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
		--features=integer -p tfhe --all-targets

.PHONY: build_tfhe_full # Build with shortint and integer enabled
build_tfhe_full:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
		--features=shortint,integer -p tfhe --all-targets

# As of 05/08/2025 this is the set of features that can be easily compiled without additional
# toolkits
.PHONY: build_tfhe_msrv # Build with msrv compiler
build_tfhe_msrv:
	RUSTFLAGS="$(RUSTFLAGS)" cargo +$(MIN_RUST_VERSION) build --profile dev \
		--features=hpu,hpu-debug \
		--features=hpu-v80,integer,noise-asserts \
		--features=pbs-stats,shortint,strings,zk-pok -p tfhe

.PHONY: build_c_api # Build the C API for shortint and integer
build_c_api: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) build --profile $(CARGO_PROFILE) \
		--features=shortint-c-api,high-level-c-api,zk-pok \
		-p tfhe

.PHONY: build_c_api_gpu # Build the C API for shortint and integer
build_c_api_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) build --profile $(CARGO_PROFILE) \
		--features=shortint-c-api,high-level-c-api,zk-pok,gpu,gpu-zk \
		-p tfhe

.PHONY: build_c_api_experimental_deterministic_fft # Build the C API for shortint and integer with experimental deterministic FFT
build_c_api_experimental_deterministic_fft: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) build --profile $(CARGO_PROFILE) \
		--features=shortint-c-api,high-level-c-api,zk-pok,experimental-force_fft_algo_dif4 \
		-p tfhe

# wasm pkg build rules
include make/wasm.mk
include make/benchmark_utils.mk

.PHONY: build_tfhe_csprng # Build tfhe_csprng
build_tfhe_csprng:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --profile $(CARGO_PROFILE) \
		-p tfhe-csprng --all-targets

.PHONY: test_core_crypto # Run the tests of the core_crypto module including experimental ones
test_core_crypto:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--no-default-features --features=experimental,zk-pok -p tfhe -- core_crypto::
	@if [[ "$(AVX512_SUPPORT)" == "ON" ]]; then \
		RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
			--features=experimental,zk-pok -p tfhe -- core_crypto::; \
	fi

.PHONY: test_cuda_backend # Run the internal tests of the CUDA backend
test_cuda_backend:
	mkdir -p "$(TFHECUDA_BUILD)" && \
		cd "$(TFHECUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Release -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON && \
		"$(MAKE)" -j "$(CPU_COUNT)" && \
		"$(MAKE)" test

.PHONY: test_cuda_backend_multibit # Build the CUDA backend with experimental PBS and run only the multi-bit gtests
test_cuda_backend_multibit:
	mkdir -p "$(TFHECUDA_BUILD)" && \
		cd "$(TFHECUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Release -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON \
			-DTFHE_CUDA_EXPERIMENTAL_PBS=ON && \
		"$(MAKE)" -j "$(CPU_COUNT)" && \
		./tests_and_benchmarks/tests/test_tfhe_cuda_backend --gtest_filter='MultiBit*'

.PHONY: test_zk_cuda_backend # Run the internal tests of the CUDA ZK backend
test_zk_cuda_backend:
	mkdir -p "$(ZKCUDA_BUILD)" && \
		cd "$(ZKCUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
		"$(MAKE)" -j "$(CPU_COUNT)" && \
		"$(MAKE)" test
	cd "$(ZKCUDARS_SRC)" && \
		cargo test --release

.PHONY: test_zk_cuda_backend_race_check # Build and run ZK CUDA backend tests with Compute Sanitizer racecheck
test_zk_cuda_backend_race_check:
	mkdir -p "$(ZKCUDA_BUILD)" && \
		cd "$(ZKCUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
		"$(MAKE)" -j "$(CPU_COUNT)" test_fp test_fp2 test_msm test_point_ops test_device && \
		for t in test_fp test_fp2 test_msm test_point_ops test_device; do \
			compute-sanitizer --tool racecheck --error-exitcode=1 --target-processes=all \
				./tests_and_benchmarks/tests/$$t || exit 1; \
		done
	cd "$(ZKCUDARS_SRC)" && \
		cargo test --release --no-run && \
		compute-sanitizer --tool racecheck --error-exitcode=1 --target-processes=all \
			cargo test --release

.PHONY: test_zk_cuda_backend_memcheck # Build and run ZK CUDA backend tests with Compute Sanitizer memcheck
test_zk_cuda_backend_memcheck:
	mkdir -p "$(ZKCUDA_BUILD)" && \
		cd "$(ZKCUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Release -DZK_CUDA_BACKEND_BUILD_TESTS=ON && \
		"$(MAKE)" -j "$(CPU_COUNT)" test_fp test_fp2 test_msm test_point_ops test_device && \
		for t in test_fp test_fp2 test_msm test_point_ops test_device; do \
			compute-sanitizer --tool memcheck --leak-check=full \
				--error-exitcode=1 --target-processes=all \
				./tests_and_benchmarks/tests/$$t || exit 1; \
		done
	cd "$(ZKCUDARS_SRC)" && \
		cargo test --release --no-run && \
		compute-sanitizer --tool memcheck --leak-check=full \
			--error-exitcode=1 --target-processes=all \
			cargo test --release


.PHONY: test_gpu # Run the tests of the core_crypto module including experimental on the gpu backend
test_gpu: test_core_crypto_gpu test_integer_gpu test_cuda_backend test_zk_cuda_backend

.PHONY: test_core_crypto_gpu # Run the tests of the core_crypto module including experimental on the gpu backend
test_core_crypto_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=gpu -p tfhe -- core_crypto::gpu::
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --doc --profile $(CARGO_PROFILE) \
		--features=gpu -p tfhe -- core_crypto::gpu::

.PHONY: test_core_crypto_gpu_multibit # Run only the multi-bit core_crypto tests on the gpu backend
test_core_crypto_gpu_multibit: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--features=gpu,gpu-experimental-pbs -p tfhe \
		-E 'test(/core_crypto::gpu::.*multi_bit/)'

.PHONY: test_integer_gpu # Run the tests of the integer module including experimental on the gpu backend
test_integer_gpu: install_cargo_nextest
	TEST_THREADS=2 \
	DOCTEST_THREADS=4 \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --backend "gpu" \
		--tfhe-package "tfhe" --all-but-noise

.PHONY: test_integer_gpu_debug # Run the tests of the integer module with Debug flags for CUDA
test_integer_gpu_debug:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile release_lto_off \
		--features=integer,gpu-debug,gpu-experimental-ops -vv -p tfhe -- integer::gpu::server_key:: --test-threads=1 --nocapture
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --doc --profile release_lto_off \
		--features=integer,gpu-debug,gpu-experimental-ops -p tfhe -- integer::gpu::server_key::

GPU_CHECK_MEMORY_SCRIPT=scripts/gpu/check_memory_errors.sh

.PHONY: test_high_level_api_gpu_valgrind # Run the tests of the integer module with Debug flags for CUDA
test_high_level_api_gpu_valgrind: install_cargo_nextest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && "$(GPU_CHECK_MEMORY_SCRIPT)" --cpu

.PHONY: test_high_level_api_gpu_memcheck # Run compute-sanitizer memcheck on high-level API GPU tests
test_high_level_api_gpu_memcheck: install_cargo_nextest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && "$(GPU_CHECK_MEMORY_SCRIPT)" --memcheck

.PHONY: build_gpu_sanitizer_gtest # Build the CUDA backend GTest binary used by the compute-sanitizer targets
build_gpu_sanitizer_gtest:
	mkdir -p "$(TFHECUDA_BUILD)" && \
		cd "$(TFHECUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Release -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON \
			-DTFHE_CUDA_EXPERIMENTAL_PBS=ON && \
		"$(MAKE)" -j "$(CPU_COUNT)" test_tfhe_cuda_backend

.PHONY: test_gpu_racecheck # Run compute-sanitizer racecheck on GPU tests (Rust u128 PBS + CUDA backend GTest PBS/KS)
test_gpu_racecheck: install_cargo_nextest build_gpu_sanitizer_gtest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	SANITIZER_GTEST_EXE="$(CURDIR)/$(TFHECUDA_BUILD)/tests_and_benchmarks/tests/test_tfhe_cuda_backend" \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --racecheck

.PHONY: test_gpu_initcheck # Run compute-sanitizer initcheck on GPU tests (Rust u128 PBS + CUDA backend GTest PBS/KS)
test_gpu_initcheck: install_cargo_nextest build_gpu_sanitizer_gtest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	SANITIZER_GTEST_EXE="$(CURDIR)/$(TFHECUDA_BUILD)/tests_and_benchmarks/tests/test_tfhe_cuda_backend" \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --initcheck

.PHONY: test_gpu_synccheck # Run compute-sanitizer synccheck on GPU tests (Rust u128 PBS + CUDA backend GTest PBS/KS)
test_gpu_synccheck: install_cargo_nextest build_gpu_sanitizer_gtest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	SANITIZER_GTEST_EXE="$(CURDIR)/$(TFHECUDA_BUILD)/tests_and_benchmarks/tests/test_tfhe_cuda_backend" \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --synccheck

# The relaxed flavor is opted into process-wide, and the 128-bit PBS panics on any
# shape other than the noise-squashing one, so the filter is narrowed to the single
# classical PBS128 test instead of the default racecheck set. Needs an sm_90 GPU.
.PHONY: test_gpu_racecheck_relaxed_pbs128 # Run compute-sanitizer racecheck on the 128-bit PBS with the relaxed (host-driven TBC) flavor
test_gpu_racecheck_relaxed_pbs128: install_cargo_nextest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	export TFHE_RS_GPU_PBS128_RELAXED=1 && \
	export SANITIZER_TEST_FILTER_GPU_RACECHECK='test_bootstrap_u128_with_squashing' && \
	export SANITIZER_TEST_EXCLUDES_GPU_RACECHECK='' && \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --racecheck

.PHONY: test_gpu_initcheck_relaxed_pbs128 # Run compute-sanitizer initcheck on the 128-bit PBS with the relaxed (host-driven TBC) flavor
test_gpu_initcheck_relaxed_pbs128: install_cargo_nextest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	export TFHE_RS_GPU_PBS128_RELAXED=1 && \
	export SANITIZER_TEST_FILTER_GPU_INITCHECK='test_bootstrap_u128_with_squashing' && \
	export SANITIZER_TEST_EXCLUDES_GPU_INITCHECK='' && \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --initcheck

.PHONY: test_gpu_synccheck_relaxed_pbs128 # Run compute-sanitizer synccheck on the 128-bit PBS with the relaxed (host-driven TBC) flavor
test_gpu_synccheck_relaxed_pbs128: install_cargo_nextest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	export TFHE_RS_GPU_PBS128_RELAXED=1 && \
	export SANITIZER_TEST_FILTER_GPU_SYNCCHECK='test_bootstrap_u128_with_squashing' && \
	export SANITIZER_TEST_EXCLUDES_GPU_SYNCCHECK='' && \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --synccheck

.PHONY: test_zk_pok_gpu_sanitizer # Run compute-sanitizer memcheck on Rust zk-pok GPU tests
test_zk_pok_gpu_sanitizer: install_cargo_nextest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	export SANITIZER_CARGO_PACKAGE=tfhe-zk-pok && \
	export SANITIZER_CARGO_FEATURES_GPU=gpu && \
	export SANITIZER_TEST_FILTER_GPU='gpu::|proofs::pke_v2::tests::|curve_api::msm::' && \
	export SANITIZER_TEST_EXCLUDES_GPU='conversion_roundtrip|infinity_round_trip|fp_modulus_wrapper|msm_gpu_length_mismatch|scalar_validation|long_run|test_compute_crs_params|test_crs_usable|pke_v2::tests::(test_pke|test_pke_legacy_hash|test_pke_bad_noise|test_big_params)$$' && \
	export SANITIZER_TEST_EXE_GLOB='tfhe_zk_pok-*' && \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --memcheck

.PHONY: test_zk_pok_gpu_valgrind # Run valgrind on Rust zk-pok GPU tests (CPU-side leaks)
test_zk_pok_gpu_valgrind: install_cargo_nextest
	export RUSTFLAGS="-C target-cpu=x86-64" && \
	export CARGO_PROFILE="$(CARGO_PROFILE)" && \
	export SANITIZER_CARGO_PACKAGE=tfhe-zk-pok && \
	export SANITIZER_CARGO_FEATURES_GPU_DEBUG=gpu && \
	export SANITIZER_TEST_FILTER_CPU='gpu::|proofs::pke_v2::tests::|curve_api::msm::' && \
	export SANITIZER_TEST_EXCLUDES_CPU='conversion_roundtrip|scalar_validation|long_run|test_wnaf_msm_g[12]_matches_arkworks|pke_v2::tests::(test_pke|test_pke_legacy_hash|test_pke_bad_noise|test_big_params)$$' && \
	export SANITIZER_TEST_EXE_GLOB='tfhe_zk_pok-*' && \
	export TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE && \
		"$(GPU_CHECK_MEMORY_SCRIPT)" --cpu

.PHONY: test_integer_hl_test_gpu_check_warnings # Build the integer HL GPU tests, once with production-only features and once with experimental features, failing on any CUDA compilation warning
test_integer_hl_test_gpu_check_warnings:
	@printf '\n\nRunning test_integer_hl_test_gpu_check_warnings with production-only features (gpu-debug)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo build \
		--features=integer,internal-keycache,gpu-debug,zk-pok -vv -p tfhe &> /tmp/gpu_compile_output
	WARNINGS=$$(cat /tmp/gpu_compile_output | grep ": warning #" | grep "\[tfhe-cuda-backend" | grep -v "inline qualifier" || true) && \
	if [[ "$${WARNINGS}" != "" ]]; then \
		echo "FAILING BECAUSE CUDA COMPILATION WARNINGS WERE DETECTED: " && \
		echo "$${WARNINGS}" && exit 1; \
	fi
	@printf '\n\nRunning test_integer_hl_test_gpu_check_warnings with production and experimental features (gpu-debug + gpu-experimental-pbs + gpu-experimental-transciphering + gpu-experimental-ops)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo build \
		--features=integer,internal-keycache,gpu-debug,zk-pok,gpu-experimental-pbs,gpu-experimental-transciphering,gpu-experimental-ops -vv -p tfhe &> /tmp/gpu_compile_output
	WARNINGS=$$(cat /tmp/gpu_compile_output | grep ": warning #" | grep "\[tfhe-cuda-backend" | grep -v "inline qualifier" || true) && \
	if [[ "$${WARNINGS}" != "" ]]; then \
		echo "FAILING BECAUSE CUDA COMPILATION WARNINGS WERE DETECTED: " && \
		echo "$${WARNINGS}" && exit 1; \
	fi


.PHONY: test_integer_long_run_gpu # Run the long run integer tests on the gpu backend
test_integer_long_run_gpu: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	LONG_TESTS=TRUE \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --avx512-support "$(AVX512_SUPPORT)" \
		--tfhe-package "tfhe" --backend "gpu"

.PHONY: test_integer_experimental_long_run_gpu # Run the long run integer tests on the gpu backend with the GPU experimental features (multi-bit PBS + transciphering)
test_integer_experimental_long_run_gpu: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	LONG_TESTS=TRUE \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --avx512-support "$(AVX512_SUPPORT)" \
		--tfhe-package "tfhe" --backend "gpu" --experimental

.PHONY: test_integer_short_run_gpu # Run the short long-run integer tests (classical params only) on the gpu backend
test_integer_short_run_gpu: install_cargo_nextest
	TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_random_op_sequence_param_message_2_carry_2_ks_pbs_tuniform_2m128 integer::gpu::server_key::radix::tests_long_run::test_signed_random_op_sequence::test_gpu_signed_random_op_sequence_param_message_2_carry_2_ks_pbs_tuniform_2m128 --test-threads=1 --nocapture

.PHONY: build_debug_integer_short_run_gpu # Run the long run integer tests on the gpu backend
build_debug_integer_short_run_gpu: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo test -vv --no-run --profile debug_lto_off \
		--features=integer,gpu-debug-fake-multi-gpu,gpu-experimental-pbs,gpu-experimental-ops -p tfhe
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile debug_lto_off \
		--features=integer,gpu-debug-fake-multi-gpu,gpu-experimental-pbs,gpu-experimental-ops -p tfhe -- integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_short_random --list
	@echo "To debug fake-multi-gpu short run tests run:"
	@echo "TFHE_RS_LONGRUN_TESTS_SEED=<SEED_FROM_CI> TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE <executable> integer::gpu::server_key::radix::tests_long_run::test_random_op_sequence::test_gpu_short_random_op_sequence_param_gpu_multi_bit_group_4_message_2_carry_2_ks_pbs_tuniform_2m128 --nocapture"
	@echo "Where <executable> = the one printed in the () in the 'Running unittests src/lib.rs ()' line above"

.PHONY: test_integer_compression
test_integer_compression:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer -p tfhe -- integer::ciphertext::compressed_ciphertext_list::tests::
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --doc --profile $(CARGO_PROFILE) \
		--features=integer -p tfhe -- integer::ciphertext::compress

.PHONY: test_integer_compression_gpu
test_integer_compression_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu -p tfhe -- integer::gpu::ciphertext::compressed_ciphertext_list::tests::
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --doc --profile $(CARGO_PROFILE) \
		--features=integer,gpu -p tfhe -- integer::gpu::ciphertext::compress

.PHONY: test_integer_gpu_ci # Run the tests for integer ci on gpu backend
test_integer_gpu_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --backend "gpu" \
		--tfhe-package "tfhe"

.PHONY: test_unsigned_integer_gpu_ci # Run the tests for unsigned integer ci on gpu backend
test_unsigned_integer_gpu_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --backend "gpu" \
		--unsigned-only --tfhe-package "tfhe"

.PHONY: test_signed_integer_gpu_ci # Run the tests for signed integer ci on gpu backend
test_signed_integer_gpu_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --backend "gpu" \
		--signed-only --tfhe-package "tfhe"

.PHONY: test_integer_goldschmidt_golden_trace_gpu # Check every Goldschmidt division iterate against the Lean-generated golden trace on gpu backend
test_integer_goldschmidt_golden_trace_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu-goldschmidt-trace,gpu-experimental-ops -p tfhe --lib -- \
		integer::gpu::server_key::radix::goldschmidt_division::tests::test_goldschmidt_division_golden_trace \
		--exact --nocapture

.PHONY: test_signed_integer_fake_multi_gpu # Run the tests for signed integer ci on gpu backend
test_signed_integer_fake_multi_gpu: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --backend "gpu" --gpufeature "gpu-debug-fake-multi-gpu" \
		--signed-only --tfhe-package "tfhe"


.PHONY: test_integer_experimental_gpu_ci # Run the tests for integer ci on gpu backend with the GPU experimental features (multi-bit PBS + transciphering)
test_integer_experimental_gpu_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --experimental --backend "gpu" \
		--tfhe-package "tfhe"

.PHONY: test_unsigned_integer_experimental_gpu_ci # Run the tests for unsigned integer ci on gpu backend with the GPU experimental features (multi-bit PBS + transciphering)
test_unsigned_integer_experimental_gpu_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --experimental --backend "gpu" \
		--unsigned-only --tfhe-package "tfhe"

.PHONY: test_signed_integer_experimental_gpu_ci # Run the tests for signed integer ci on gpu backend with the GPU experimental features (multi-bit PBS + transciphering)
test_signed_integer_experimental_gpu_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --experimental --backend "gpu" \
		--signed-only --tfhe-package "tfhe"

.PHONY: test_integer_hpu_ci # Run the tests for integer ci on hpu backend
test_integer_hpu_ci: install_cargo_nextest
	cargo test --release -p tfhe --features hpu-v80 --test hpu

.PHONY: test_integer_hpu_sim_ci # Run the tests for integer ci on hpu backend and simulation model
test_integer_hpu_sim_ci: install_cargo_nextest install_hpu_sim
	set -m; \
	source ./setup_hpu.sh --config sim ; \
	coproc HPU_SIM { $(HPU_SIM_DFLT) --compute-params TUniform64bPFail64Psi64 > hpu_sim.log 2>&1; }; \
	HPU_TEST_ITER=1 \
	cargo test --profile devo -p tfhe --features hpu --test hpu -- u32 --skip multi_hpu --skip mhdma; \
	RET=$$?; \
	kill -- -$$HPU_SIM_PID 2>/dev/null; \
	exit $$RET

.PHONY: test_multi_hpu_sim_ci # Run multi_hpu tests on hpu backend and simulation model
test_multi_hpu_sim_ci: install_cargo_nextest install_hpu_sim
	set -m; \
	source ./setup_hpu.sh --config multi_sim ; \
	coproc HPU_SIM { $(HPU_SIM_DFLT) --compute-params TUniform64bPFail64Psi64 > hpu_sim.log 2>&1; }; \
	HPU_TEST_ITER=1 \
	cargo test --profile devo -p tfhe --features hpu --test hpu -- multi_hpu_u32 mhdma_u32; \
	RET=$$?; \
	kill -- -$$HPU_SIM_PID 2>/dev/null; \
	exit $$RET

.PHONY: test_integer_hpu_sim_ci_fast # Run the quick tests for integer ci on hpu backend and simulation model.
test_integer_hpu_sim_ci_fast: install_cargo_nextest install_hpu_sim
	set -m; \
	source ./setup_hpu.sh --config sim ; \
	coproc HPU_SIM { $(HPU_SIM_DFLT) --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
	HPU_TEST_ITER=1 \
	cargo test --profile devo -p tfhe --features hpu --test hpu -- u8 --skip multi_hpu; \
	RET=$$?; \
	kill -- -$$HPU_SIM_PID 2>/dev/null; \
	exit $$RET

.PHONY: test_multi_hpu_sim_ci_fast # Run the quick multi_hpu tests on hpu backend and simulation model.
test_multi_hpu_sim_ci_fast: install_cargo_nextest install_hpu_sim
	set -m; \
	source ./setup_hpu.sh --config multi_sim ; \
	coproc HPU_SIM { $(HPU_SIM_DFLT) --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
	HPU_TEST_ITER=1 \
	cargo test --profile devo -p tfhe --features hpu --test hpu -- multi_hpu_u8; \
	RET=$$?; \
	kill -- -$$HPU_SIM_PID 2>/dev/null; \
	exit $$RET

.PHONY: test_boolean # Run the tests of the boolean module of tfhe-experimental
test_boolean:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=boolean,internal-keycache -p tfhe-experimental -- boolean::

.PHONY: test_crt # Run the tests of the crt module of tfhe-experimental
test_crt:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=crt,internal-keycache -p tfhe-experimental -- crt::

.PHONY: test_c_api_rs # Run the rust tests for the C API
test_c_api_rs: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) test --profile $(CARGO_PROFILE) \
		--features=shortint-c-api,high-level-c-api \
		-p tfhe \
		c_api

.PHONY: test_c_api_c # Run the C tests for the C API
test_c_api_c: build_c_api
	./scripts/c_api_tests.sh --cargo-profile "$(CARGO_PROFILE)"

.PHONY: test_c_api # Run all the tests for the C API
test_c_api: test_c_api_rs test_c_api_c

.PHONY: test_c_api_gpu # Run the C tests for the C API
test_c_api_gpu: build_c_api_gpu
	./scripts/c_api_tests.sh --gpu --cargo-profile "$(CARGO_PROFILE)"

.PHONY: test_shortint_ci # Run the tests for shortint ci
test_shortint_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/shortint-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --tfhe-package "tfhe"

.PHONY: test_shortint_multi_bit_ci # Run the tests for shortint ci running only multibit tests
test_shortint_multi_bit_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
		./scripts/shortint-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --multi-bit --tfhe-package "tfhe"

.PHONY: test_shortint # Run all the tests for shortint
test_shortint:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,internal-keycache -p tfhe -- shortint::

.PHONY: test_transciphering # Run all the tests for the transciphering module
test_transciphering:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint -p tfhe -- transciphering::

.PHONY: test_integer_ci # Run the tests for integer ci
test_integer_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
	TIERS="$(TIERS)" \
	TFHE_RS_TEST_PROFILE="$(TFHE_RS_TEST_PROFILE)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --avx512-support "$(AVX512_SUPPORT)" \
		--tfhe-package "tfhe"

.PHONY: test_unsigned_integer_ci # Run the tests for unsigned integer ci
test_unsigned_integer_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
	TIERS="$(TIERS)" \
	TFHE_RS_TEST_PROFILE="$(TFHE_RS_TEST_PROFILE)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --avx512-support "$(AVX512_SUPPORT)" \
		--unsigned-only --tfhe-package "tfhe"

.PHONY: test_signed_integer_ci # Run the tests for signed integer ci
test_signed_integer_ci: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	FAST_TESTS="$(FAST_TESTS)" \
	TIERS="$(TIERS)" \
	TFHE_RS_TEST_PROFILE="$(TFHE_RS_TEST_PROFILE)" \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --avx512-support "$(AVX512_SUPPORT)" \
		--signed-only --tfhe-package "tfhe"

.PHONY: test_integer_long_run # Run the long run integer tests
test_integer_long_run: install_cargo_nextest
	BIG_TESTS_INSTANCE="$(BIG_TESTS_INSTANCE)" \
	LONG_TESTS=TRUE \
		./scripts/integer-tests.sh \
		--cargo-profile "$(CARGO_PROFILE)" --avx512-support "$(AVX512_SUPPORT)" \
		--tfhe-package "tfhe"

.PHONY: test_noise_check # Run dedicated noise and pfail check tests
test_noise_check:
	@# First run the sanity checks to make sure the atomic patterns are correct
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,integer,experimental -p tfhe -- sanity_check
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,integer,experimental -p tfhe -- noise_check \
		--test-threads=1 --nocapture

.PHONY: test_noise_check_gpu # Run dedicated noise and pfail check tests on gpu backend (non-multi-bit params only)
test_noise_check_gpu: install_cargo_nextest
	@# First run the sanity checks to make sure the atomic patterns are correct
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--features=shortint,integer,gpu -p tfhe \
		-E 'test(gpu_sanity_check) and not test(multi_bit)'
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--features=shortint,integer,gpu -p tfhe --test-threads=1 --no-capture \
		-E 'test(gpu_noise_check) and not test(multi_bit)'

.PHONY: test_noise_check_gpu_multibit # Run only the multi-bit noise and pfail check tests on gpu backend
test_noise_check_gpu_multibit: install_cargo_nextest
	@# First run the sanity checks to make sure the atomic patterns are correct
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--features=shortint,integer,gpu,gpu-experimental-pbs -p tfhe \
		-E 'test(gpu_sanity_check) and test(multi_bit)'
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--features=shortint,integer,gpu,gpu-experimental-pbs -p tfhe --test-threads=1 --no-capture \
		-E 'test(gpu_noise_check) and test(multi_bit)'

.PHONY: test_safe_serialization # Run the tests for safe serialization
test_safe_serialization: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,integer,internal-keycache -p tfhe -- safe_serialization::

.PHONY: test_zk # Run the tests for the zk module of the TFHE-rs crate
test_zk: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,zk-pok -p tfhe -- zk::

.PHONY: test_integer # Run all the tests for integer
test_integer:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,internal-keycache -p tfhe -- integer::

.PHONY: test_graph_api # Run all the tests for the experimental Graph API
test_graph_api:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,integer,internal-keycache,zk-pok,strings,experimental-graph -p tfhe \
		-- high_level_api::graph:: --test-threads=20

.PHONY: test_high_level_api # Run all the tests for high_level_api, including the Graph API
test_high_level_api: test_graph_api
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,integer,internal-keycache,zk-pok,strings,experimental -p tfhe \
		-- high_level_api:: --skip test_noise_check

test_high_level_api_gpu_fast: install_cargo_nextest # Run all the GPU tests for high_level_api except test_uniformity for oprf which is too long
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--test-threads=4 --features=integer,internal-keycache,gpu,zk-pok,experimental -p tfhe \
		-E "test(/high_level_api::.*gpu.*/) and not test(/uniformity/) and not test(/long_run/)"


test_high_level_api_gpu: install_cargo_nextest # Run all the GPU tests for high_level_api
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--test-threads=4 --features=integer,internal-keycache,gpu,zk-pok,experimental -p tfhe \
		-E "test(/high_level_api::.*gpu.*/) and not test(/long_run/)"

.PHONY: test_high_level_api_gpu_multibit # Run only the multi-bit subset of the GPU HLAPI tests
test_high_level_api_gpu_multibit: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--test-threads=4 --features=integer,internal-keycache,gpu-experimental-pbs,zk-pok,experimental -p tfhe \
		-E "test(/high_level_api::.*gpu.*/) and test(/multi_?bit/) and not test(/long_run/)"

.PHONY: test_high_level_api_noise_squash_relaxed_pbs128_gpu # Run the GPU noise squashing tests of high_level_api with the experimental relaxed 128-bit PBS
test_high_level_api_noise_squash_relaxed_pbs128_gpu: install_cargo_nextest
	TFHE_RS_GPU_PBS128_RELAXED=1 RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--test-threads=4 --features=integer,internal-keycache,gpu,gpu-experimental-pbs,zk-pok -p tfhe \
		-E "test(/high_level_api::tests::noise_squashing::.*gpu.*/)"

.PHONY: test_high_level_api_fake_multi_gpu # Run the classical (non-multi-bit) subset of the GPU HLAPI tests with fake multi-gpu emulation
test_high_level_api_fake_multi_gpu: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--test-threads=4 --features=integer,internal-keycache,gpu-debug-fake-multi-gpu,zk-pok,experimental -p tfhe \
		-E "test(/high_level_api::.*gpu.*/) and not test(/long_run/) and not test(/multi_?bit/)"

# Hardware work queues of the protocol tests that keep several transactions in flight: the CUDA
# default of 8 serializes their streams and halves the throughput with 8 transactions in flight
PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS?=32

.PHONY: test_protocol_long_run_gpu # Run the long run protocol workflow test on the gpu backend
test_protocol_long_run_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_long_run --test-threads=1 --nocapture

.PHONY: test_protocol_multi_bit_long_run_gpu # Run the multi-bit protocol workflow tests on the gpu backend
test_protocol_multi_bit_long_run_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu-experimental-pbs,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_transfer_workflow_multi_bit \
		--test-threads=1 --nocapture

.PHONY: test_protocol_short_run_gpu # Run the protocol workflow test on the gpu backend, fewer iterations
test_protocol_short_run_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_long_run --test-threads=1 --nocapture

.PHONY: test_protocol_multi_bit_short_run_gpu # Run the multi-bit protocol workflow and random operations tests on the gpu backend, fewer iterations
test_protocol_multi_bit_short_run_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu-experimental-pbs,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_transfer_workflow_multi_bit \
		high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_multi_bit \
		--test-threads=1 --nocapture

# Transaction count of the protocol stress run, tuned for about 30 minutes on an H100
PROTOCOL_STRESS_TRANSACTIONS?=10000

.PHONY: test_protocol_stress_gpu # Stress the gpu with concurrent protocol transactions, classical params
test_protocol_stress_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	TFHE_RS_PROTOCOL_TRANSACTIONS=$(PROTOCOL_STRESS_TRANSACTIONS) \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_long_run::test_gpu_protocol_erc7984_concurrent_transfer_workflow_classical \
		--test-threads=1 --nocapture

.PHONY: test_protocol_random_ops_long_run_gpu # Run the long run random operations protocol test on the gpu backend
test_protocol_random_ops_long_run_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_random_ops_long_run --test-threads=1 --nocapture

.PHONY: test_protocol_random_ops_short_run_gpu # Run the random operations protocol test on the gpu backend, fewer iterations
test_protocol_random_ops_short_run_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_random_ops_long_run --test-threads=1 --nocapture

# Wall clock budget of the concurrent random operations run, 24 hours by default
PROTOCOL_RANDOM_OPS_DURATION_SECS?=86400

.PHONY: test_protocol_random_ops_concurrent_gpu # Soak the gpu with concurrent random operation transactions for PROTOCOL_RANDOM_OPS_DURATION_SECS
test_protocol_random_ops_concurrent_gpu:
	CUDA_DEVICE_MAX_CONNECTIONS=$(PROTOCOL_CUDA_DEVICE_MAX_CONNECTIONS) \
	TFHE_RS_PROTOCOL_DURATION_SECS=$(PROTOCOL_RANDOM_OPS_DURATION_SECS) \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_concurrent_classical \
		--exact --test-threads=1 --nocapture

# cargo test runs the test binary from tfhe/, so REPLAY is resolved to an absolute path first
.PHONY: test_protocol_random_ops_replay_gpu # Replay a failing transaction: make test_protocol_random_ops_replay_gpu REPLAY=<report.json>
test_protocol_random_ops_replay_gpu:
	@if [ -z "$(REPLAY)" ]; then \
		echo "usage: make test_protocol_random_ops_replay_gpu REPLAY=<report.json>"; exit 1; \
	fi
	@if [ ! -f "$(REPLAY)" ]; then \
		echo "no failure report at $(REPLAY)"; exit 1; \
	fi
	TFHE_RS_PROTOCOL_REPLAY="$$(realpath "$(REPLAY)")" \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,gpu,gpu-experimental-ops -p tfhe -- \
		high_level_api::tests::gpu_protocol_random_ops_long_run::test_gpu_protocol_random_ops_replay \
		--exact --test-threads=1 --nocapture

test_list_gpu: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest list --cargo-profile $(CARGO_PROFILE) \
		--features=integer,internal-keycache,gpu,zk-pok -p tfhe \
		-E "test(/.*gpu.*/)"

.PHONY: build_one_hl_api_test_gpu
build_one_hl_api_test_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --no-run \
		--features=integer,gpu-debug,gpu-experimental-ops -vv -p tfhe -- "$${TEST}" --test-threads=1 --nocapture

.PHONY: build_one_hl_api_test_fake_multi_gpu
build_one_hl_api_test_fake_multi_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --no-run \
		--features=integer,gpu-debug-fake-multi-gpu,gpu-experimental-ops -vv -p tfhe -- "$${TEST}" --test-threads=1 --nocapture

test_high_level_api_hpu: install_cargo_nextest install_hpu_sim
ifeq ($(HPU_CONFIG), v80)
	source ./setup_hpu.sh --config $(HPU_CONFIG); \
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--build-jobs=$(CARGO_BUILD_JOBS) \
		--test-threads=1 \
		--features=integer,internal-keycache,hpu,hpu-v80 -p tfhe \
		-E "test(/high_level_api::.*hpu.*/)"
else
	set -m; \
	source ./setup_hpu.sh --config $(HPU_CONFIG); \
	coproc HPU_SIM { $(HPU_SIM_DFLT) --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--build-jobs=$(CARGO_BUILD_JOBS) \
		--test-threads=1 \
		--features=integer,internal-keycache,hpu -p tfhe \
		-E "test(/high_level_api::.*hpu.*/)" \
		-- --skip div_rem; \
	RET=$$?; \
	kill -- -$$HPU_SIM_PID 2>/dev/null; \
	exit $$RET
endif


.PHONY: test_strings # Run the tests for strings ci
test_strings:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,integer,strings -p tfhe \
		-- strings::


.PHONY: test_user_doc # Run tests from the .md documentation
test_user_doc:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) --doc \
		--features=shortint,integer,internal-keycache,pbs-stats,zk-pok,strings \
		-p tfhe \
		-- test_user_docs::

.PHONY: test_user_doc_gpu # Run tests for GPU from the .md documentation
test_user_doc_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) --doc \
		--features=internal-keycache,integer,zk-pok,gpu -p tfhe \
		-- test_user_docs::

.PHONY: test_user_doc_gpu_zk # Run the GPU ZK example of the .md documentation with the gpu-zk feature: GPU prover and GPU verifier
test_user_doc_gpu_zk:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) --doc \
		--features=internal-keycache,integer,zk-pok,gpu-zk -p tfhe \
		-- test_user_docs::test_gpu_doc::configuration_gpu_acceleration_zk_pok

.PHONY: test_user_doc_hpu # Run tests for HPU from the .md documentation
test_user_doc_hpu:
ifeq ($(HPU_CONFIG), v80)
	source ./setup_hpu.sh --config $(HPU_CONFIG); \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) --doc \
		--features=internal-keycache,integer,hpu,hpu-v80 -p tfhe \
		-- test_user_docs::
else
	set -m; \
	source ./setup_hpu.sh --config $(HPU_CONFIG); \
	coproc HPU_SIM { $(HPU_SIM_DFLT) --compute-params TUniform64bFast > hpu_sim_fast.log 2>&1; }; \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) --doc \
		--features=internal-keycache,integer,hpu -p tfhe \
		-- test_user_docs:: ; \
	RET=$$?; \
	kill -- -$$HPU_SIM_PID 2>/dev/null; \
	exit $$RET
endif



.PHONY: test_regex_engine # Run tests for regex_engine example
test_regex_engine:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--example regex_engine -p tfhe --features=integer

.PHONY: test_examples # Run tests for examples
test_examples: test_regex_engine

.PHONY: test_trivium # Run tests for trivium
test_trivium:
	cd apps/trivium; RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-trivium -- --test-threads=1 trivium::

.PHONY: test_kreyvium # Run tests for kreyvium
test_kreyvium:
	cd apps/trivium; RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-trivium -- --test-threads=1 kreyvium::

.PHONY: test_princev2 # Run tests for PRINCEv2
test_princev2:
	cd apps/princev2; RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-princev2 -- --test-threads=1

.PHONY: test_tfhe_csprng # Run tfhe-csprng tests
test_tfhe_csprng:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-csprng

.PHONY: test_tfhe_csprng_big_endian # Run tfhe-csprng tests on an emulated big endian system
test_tfhe_csprng_big_endian: install_cargo_cross
	RUSTFLAGS="" cross test --profile $(CARGO_PROFILE) \
		-p tfhe-csprng --target=powerpc64-unknown-linux-gnu

.PHONY: test_zk_pok # Run tfhe-zk-pok tests
test_zk_pok:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-zk-pok

.PHONY: test_zk_pok_gpu # Run tfhe-zk-pok GPU-accelerated tests
test_zk_pok_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-zk-pok --features gpu -- gpu proofs::pke_v2::tests:: curve_api::msm:: --skip long_run

.PHONY: test_zk_pok_long_run_gpu # Run the long-run ZK GPU/CPU equivalence tests (multiple seeds)
test_zk_pok_long_run_gpu:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-zk-pok --features gpu -- \
		test_pke_v2_long_run --test-threads=1 --nocapture

.PHONY: test_zk_pok_short_run_gpu # Run the ZK GPU/CPU equivalence test with the minimal number of seeds
test_zk_pok_short_run_gpu:
	TFHE_RS_TEST_LONG_TESTS_MINIMAL=TRUE \
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe-zk-pok --features gpu -- \
		test_pke_v2_gpu_cpu_equivalence --test-threads=1 --nocapture

.PHONY: test_integer_zk_gpu_expand # Run the integer ZK tests without the gpu-zk feature, with the classical and the multi-bit PBS: GPU expansion, CPU prover and CPU verifier
test_integer_zk_gpu_expand:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,zk-pok,gpu,gpu-experimental-pbs -p tfhe -- \
		integer::gpu::zk:: \
		integer::ciphertext::test::zk::test_proven_compact_ciphertext_list_re_rand_cpu_gpu_compatibility \
		integer::key_switching_key::test::test_cpk_encrypt_cast_

.PHONY: test_integer_zk_gpu_prove_verify_expand # Run the integer ZK tests with the gpu-zk feature: GPU prover, GPU verifier and GPU expansion
test_integer_zk_gpu_prove_verify_expand:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,zk-pok,gpu,gpu-zk -p tfhe -- \
		integer::gpu::zk::

.PHONY: test_zk_gpu_prove_verify # Run the CPU ZK tests of core_crypto, shortint and integer with the gpu-zk feature: GPU prover and GPU verifier
test_zk_gpu_prove_verify:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) --lib \
		--features=shortint,integer,zk-pok,gpu-zk -p tfhe -- \
		core_crypto::algorithms::test::lwe_encryption::test_lwe_compact_public_encrypt_prove_verify_decrypt_custom_mod_ \
		core_crypto::algorithms::test::lwe_encryption::test_par_compact_lwe_list_public_key_encryption_and_proof \
		shortint::ciphertext::zk:: \
		integer::ciphertext::compact_list::zk_pok_tests:: \
		integer::ciphertext::test::zk:: \
		--skip zkv1
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) --doc \
		--features=shortint,integer,zk-pok,gpu-zk -p tfhe -- \
		core_crypto::algorithms::lwe_encryption::encrypt_and_prove_lwe \
		core_crypto::algorithms::lwe_encryption::par_encrypt_and_prove_lwe

.PHONY: test_high_level_api_gpu_compact_list # Run the GPU compact list, re-randomization and tag tests of high_level_api with the gpu-zk feature, with the classical and the multi-bit PBS: GPU prover, GPU verifier and GPU expansion
test_high_level_api_gpu_compact_list: install_cargo_nextest
	RUSTFLAGS="$(RUSTFLAGS)" cargo nextest run --cargo-profile $(CARGO_PROFILE) \
		--test-threads=4 --features=integer,internal-keycache,gpu,gpu-zk,gpu-experimental-pbs,zk-pok -p tfhe \
		-E "test(/high_level_api::compact_list::.*gpu/) or test(/high_level_api::tests::cpk_re_randomization::.*gpu/) or test(/high_level_api::tests::tags_on_entities::test_tag_propagation_zk_pok_gpu/)"

.PHONY: test_zk_cuda # Run all ZK GPU tests: the CUDA ZK backend, tfhe-zk-pok, the integer ZK tests, the CPU ZK tests with the GPU prover and verifier, and the high_level_api compact list tests
test_zk_cuda: test_zk_cuda_backend test_zk_pok_gpu test_integer_zk_gpu_expand test_integer_zk_gpu_prove_verify_expand \
	test_zk_gpu_prove_verify test_high_level_api_gpu_compact_list test_user_doc_gpu_zk

.PHONY: test_zk_wasm_x86_compat_ci
test_zk_wasm_x86_compat_ci: check_nvm_installed
	$(activate_node) && \
	$(MAKE) test_zk_wasm_x86_compat

.PHONY: test_zk_wasm_x86_compat # Check compatibility between wasm and x86_64 proofs
test_zk_wasm_x86_compat: build_node_js_api_client
	cd tfhe/tests/zk_wasm_x86_test && npm ci
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe --test zk_wasm_x86_test --features=integer,zk-pok

.PHONY: test_transciphering_wasm_x86_compat_ci
test_transciphering_wasm_x86_compat_ci: check_nvm_installed
	$(activate_node) && \
	$(MAKE) test_transciphering_wasm_x86_compat

.PHONY: test_transciphering_wasm_x86_compat # Check compatibility between wasm and x86_64 one-time-pad transciphering
test_transciphering_wasm_x86_compat: build_node_js_api
	cd tfhe/tests/transciphering_wasm_x86_test && npm ci
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		-p tfhe --test transciphering_wasm_x86_test --features=integer

.PHONY: test_versionable # Run tests for tfhe-versionable subcrate
test_versionable:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--all-targets -p tfhe-versionable

.PHONY: test_safe_serialize # Run tests for tfhe-safe-serialize subcrate
test_safe_serialize:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--all-targets -p tfhe-safe-serialize

# The backward compat data folder holds historical binary data but also rust code to generate and load them.
.PHONY: gen_backward_compat_data # Re-generate backward compatibility data
gen_backward_compat_data:
	$(BACKWARD_COMPAT_DATA_DIR)/gen_data.sh $(BACKWARD_COMPAT_DATA_GEN_VERSION)

# Instantiate a new backward data crate for the current TFHE-rs version, if it does not already exists
.PHONY: new_backward_compat_crate
new_backward_compat_crate:
	cd $(BACKWARD_COMPAT_DATA_DIR) && cargo run -p add_new_version -- --tfhe-version $(CURRENT_TFHE_VERSION)

.PHONY: test_backward_compatibility_ci
test_backward_compatibility_ci:
	TFHE_BACKWARD_COMPAT_DATA_DIR="../$(BACKWARD_COMPAT_DATA_DIR)" RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=shortint,integer,zk-pok,strings -p tests test_backward_compatibility -- --nocapture

.PHONY: test_backward_compatibility # Same as test_backward_compatibility_ci but tries to clone the data repo first if needed
test_backward_compatibility: pull_backward_compat_data test_backward_compatibility_ci

.PHONY: test_corrupted_inputs_ci
test_corrupted_inputs_ci:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer,zk-pok,strings -p tests test_corrupted_inputs_deserialization -- --nocapture

.PHONY: test_corrupted_inputs # Same as test_corrupted_inputs_ci but pulls data first
test_corrupted_inputs: pull_corrupted_inputs_data test_corrupted_inputs_ci

# Generate the test vectors and update the hash file
.PHONY: gen_test_vectors
gen_test_vectors:
	./scripts/test_vectors.sh generate apps/test-vectors

# Generate the test vectors and check that the content matches the hash file
# `comm` is used to compare the checksums, and will also notify of any added file
.PHONY: check_test_vectors
check_test_vectors:
	@# Test vectors are not compatible between architectures
	@if uname -a | grep -q x86; then \
		./scripts/test_vectors.sh check apps/test-vectors; \
	else \
		echo "Cannot check test vectors on non x86 platform for now."; \
	fi


.PHONY: doc # Build rust doc
doc: install_rs_check_toolchain
	@# Even though we are not in docs.rs, this allows to "just" build the doc
	DOCS_RS=1 \
	RUSTDOCFLAGS="--html-in-header katex-header.html" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--features=shortint,integer,strings,gpu,internal-keycache,experimental,zk-pok --no-deps -p tfhe

.PHONY: docs # Build rust doc alias for doc
docs: doc

.PHONY: lint_doc # Build rust doc with linting enabled
lint_doc: install_rs_check_toolchain
	@# Even though we are not in docs.rs, this allows to "just" build the doc
	DOCS_RS=1 \
	RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--features=shortint,integer,strings,gpu,internal-keycache,experimental,zk-pok -p tfhe --no-deps

.PHONY: lint_docs # Build rust doc with linting enabled alias for lint_doc
lint_docs: lint_doc

.PHONY: lint_doc_experimental # Build rust doc for tfhe-experimental with linting enabled
lint_doc_experimental: install_rs_check_toolchain
	RUSTDOCFLAGS="-Dwarnings" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--features=boolean,crt,internal-keycache --no-deps -p tfhe-experimental

.PHONY: lint_doc_zk_pok # Build rust doc for tfhe-zk-pok with linting enabled
lint_doc_zk_pok: install_rs_check_toolchain
	@# Even though we are not in docs.rs, this allows to "just" build the doc
	DOCS_RS=1 \
	RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--all-features --no-deps -p tfhe-zk-pok

.PHONY: lint_docs_zk_pok # Build rust doc for tfhe-zk-pok with linting enabled, alias for lint_doc_zk_pok
lint_docs_zk_pok: lint_doc_zk_pok

.PHONY: format_doc_latex # Format the documentation latex equations to avoid broken rendering.
format_doc_latex:
	RUSTFLAGS="" cargo xtask format-latex-doc
	@"$(MAKE)" --no-print-directory fmt
	@printf "\n===============================\n\n"
	@printf "Please manually inspect changes made by format_latex_doc, rustfmt can break equations \
	if the line length is exceeded\n"
	@printf "\n===============================\n"

.PHONY: check_md_docs_are_tested # Checks that the rust codeblocks in our .md files are tested
check_md_docs_are_tested:
	RUSTFLAGS="" cargo xtask check-tfhe-docs-are-tested

.PHONY: check_local_workspace_version # Checks that local workspace dependency versions are consistent
check_local_workspace_version:
	RUSTFLAGS="" cargo xtask check-local-workspace-version

# Same toolchain, profile and flags as `cargo xtask`: what is tested is what the recipes run, and
# its build is shared with them.
.PHONY: test_tasks # Run tests for the helper tasks crate
test_tasks:
	RUSTFLAGS="" cargo test -p tasks

.PHONY: release_status # Show which released crates need a version bump, a tag or a publish
release_status:
	RUSTFLAGS="" cargo xtask release-status

.PHONY: check_release_ready # Check PACKAGE is ready to be released from tag TAG
check_release_ready:
	RUSTFLAGS="" cargo xtask release-status --release-gate "$(TAG)" --crates "$(PACKAGE)"

# In a pull_request workflow actions/checkout produces a merge commit whose first parent
# is the base branch, so HEAD^1 is the changes the pull request introduces. Locally
# there is no such commit, and --pr-gate falls back to this branch's fork point.
.PHONY: check_cuda_version_bump # Check that modified CUDA crates had their version bumped
check_cuda_version_bump:
	RUSTFLAGS="" cargo xtask release-status --files \
		--pr-gate $(if $(GITHUB_BASE_REF),HEAD^1) \
		--crates tfhe-cuda-common tfhe-cuda-backend zk-cuda-backend

.PHONY: check_publish_dry_run # Dry-run the publication of the crates that have something to release
check_publish_dry_run:
	./scripts/check_publish_dry_run.sh

.PHONY: check_intra_md_links # Checks broken internal links in Markdown docs
check_intra_md_links: install_mlc
	mlc --offline --match-file-extension tfhe/docs

.PHONY: check_md_links # Checks all broken links in Markdown docs
check_md_links: install_mlc
	mlc --match-file-extension tfhe/docs

.PHONY: check_main_readme_links # Check main README links
check_main_readme_links: install_mlc
	mlc README.md

.PHONY: check_doc_paths_use_dash # Check paths use "-" instead of "_" in docs for gitbook compatibility
check_doc_paths_use_dash: setup_python_venv
	$(PYTHON_VENV)/bin/python ./scripts/check_doc_paths_use_dash.py

.PHONY: check_parameter_export_ok # Checks exported "current" shortint parameter module is correct
check_parameter_export_ok: setup_python_venv
	$(PYTHON_VENV)/bin/python ./scripts/check_current_param_export.py

.PHONY: check_compile_tests # Build tests in debug without running them
check_compile_tests:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --no-run \
		--features=experimental,shortint,integer,internal-keycache \
		-p tfhe

.PHONY: check_compile_tests_c_api # Build C API tests without running them
check_compile_tests_c_api:
	@if [[ "$(OS)" == "Linux" || "$(OS)" == "Darwin" ]]; then \
		"$(MAKE)" build_c_api && \
		./scripts/c_api_tests.sh --build-only --cargo-profile "$(CARGO_PROFILE)"; \
	fi

.PHONY: check_compile_tests_benches_gpu # Build tests in debug without running them, once with production-only features and once with experimental features
check_compile_tests_benches_gpu:
	@printf '\n\nRunning check_compile_tests_benches_gpu with production-only features (gpu)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --no-run \
		--features=experimental,shortint,integer,internal-keycache,gpu,zk-pok \
		-p tfhe
	@printf '\n\nRunning check_compile_tests_benches_gpu with production and experimental features (gpu + gpu-experimental-pbs + gpu-experimental-transciphering)\n\n\n'
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --no-run \
		--features=experimental,shortint,integer,internal-keycache,gpu,zk-pok,gpu-experimental-pbs,gpu-experimental-transciphering \
		-p tfhe
	@printf '\n\nBuilding the CUDA backend tests and benchmarks with production-only features\n\n\n'
	mkdir -p "$(TFHECUDA_BUILD)" && \
		cd "$(TFHECUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Debug -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON -DTFHE_CUDA_BACKEND_BUILD_BENCHMARKS=ON \
			-DTFHE_CUDA_EXPERIMENTAL_PBS=OFF && \
		"$(MAKE)" -j "$(CPU_COUNT)"
	@printf '\n\nBuilding the CUDA backend tests and benchmarks with production and experimental features\n\n\n'
	mkdir -p "$(TFHECUDA_BUILD)" && \
		cd "$(TFHECUDA_BUILD)" && \
		cmake .. -DCMAKE_BUILD_TYPE=Debug -DTFHE_CUDA_BACKEND_BUILD_TESTS=ON -DTFHE_CUDA_BACKEND_BUILD_BENCHMARKS=ON \
			-DTFHE_CUDA_EXPERIMENTAL_PBS=ON && \
		"$(MAKE)" -j "$(CPU_COUNT)"

.PHONY: test_rust_wasm_api # Run the Rust unit tests of the js on wasm API
test_rust_wasm_api:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --profile $(CARGO_PROFILE) \
		--features=integer-js-wasm-api,zk-pok -p tfhe \
		--lib -- js_on_wasm_api::

.PHONY: test_nodejs_wasm_api # Run tests for the nodejs on wasm API
test_nodejs_wasm_api: build_node_js_api
	cd tfhe/js_on_wasm_tests && npm ci && npm run test

.PHONY: test_nodejs_wasm_api_ci # Run tests for the nodejs on wasm API
test_nodejs_wasm_api_ci: build_node_js_api
	$(activate_node) && \
	$(MAKE) test_nodejs_wasm_api

WASM_PAR_MQ_TEST_DIR=utils/wasm-par-mq/web_tests

.PHONY: build_wasm_par_mq_tests # Build the wasm-par-mq test WASM package
build_wasm_par_mq_tests: install_wasm_pack
	cd $(WASM_PAR_MQ_TEST_DIR) && \
	RUSTFLAGS="$(WASM_RUSTFLAGS)" wasm-pack build --target=web --out-dir pkg && \
	find pkg/snippets -type f -iname worker_helpers.js -exec sed -i 's|import("../../..")|import("../../../wasm_par_mq_web_tests.js")|g' {} \;

# This is an internal target, not meant to be called on its own.
run_wasm_par_mq_tests: build_wasm_par_mq_tests webdriver_setup_venv
	cd $(WASM_PAR_MQ_TEST_DIR) && npm ci && npm run build
	$(WEBDRIVER_VENV)/bin/python ci/webdriver.py \
	--browser-path $(browser_path) \
	--driver-path $(driver_path) \
	--browser-kind $(browser_kind) \
	--server-cmd "npm run server" \
	--server-workdir "$(WASM_PAR_MQ_TEST_DIR)" \
	--index-path "$(WASM_PAR_MQ_TEST_DIR)/index.html" \
	--id-pattern Test

test_wasm_par_mq_chrome: browser_path = "$(WEB_RUNNER_DIR)/chrome/chrome-linux64/chrome"
test_wasm_par_mq_chrome: driver_path = "$(WEB_RUNNER_DIR)/chrome/chromedriver-linux64/chromedriver"
test_wasm_par_mq_chrome: browser_kind = chrome

.PHONY: test_wasm_par_mq_chrome # Run wasm-par-mq tests on Chrome
test_wasm_par_mq_chrome: run_wasm_par_mq_tests

.PHONY: test_wasm_par_mq_chrome_ci # Run wasm-par-mq tests on Chrome in CI
test_wasm_par_mq_chrome_ci: webdriver_setup_venv
	$(activate_node) && \
	$(MAKE) test_wasm_par_mq_chrome

test_wasm_par_mq_firefox: browser_path = "$(WEB_RUNNER_DIR)/firefox/firefox/firefox"
test_wasm_par_mq_firefox: driver_path = "$(WEB_RUNNER_DIR)/firefox/geckodriver"
test_wasm_par_mq_firefox: browser_kind = firefox

.PHONY: test_wasm_par_mq_firefox # Run wasm-par-mq tests on Firefox
test_wasm_par_mq_firefox: run_wasm_par_mq_tests

.PHONY: test_wasm_par_mq_firefox_ci # Run wasm-par-mq tests on Firefox in CI
test_wasm_par_mq_firefox_ci: webdriver_setup_venv
	$(activate_node) && \
	$(MAKE) test_wasm_par_mq_firefox

.PHONY: no_tfhe_typo # Check we did not invert the h and f in tfhe
no_tfhe_typo:
	@./scripts/no_tfhe_typo.sh

.PHONY: no_dbg_log # Check we did not leave dbg macro calls in the rust code
no_dbg_log:
	@./scripts/no_dbg_calls.sh

.PHONY: dieharder_csprng # Run the dieharder test suite on our CSPRNG implementation
dieharder_csprng: install_dieharder build_tfhe_csprng
	./scripts/dieharder_test.sh

#
# Benchmarks
#

.PHONY: clippy_bench # Run clippy lints on tfhe-benchmark
clippy_bench: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=boolean,shortint,integer,internal-keycache,pbs-stats,zk-pok \
		-p tfhe-benchmark -- --no-deps -D warnings
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=shortint,internal-keycache \
		-p tfhe-benchmark -- --no-deps -D warnings
	@# For experimental core-crypto PBS
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=experimental \
		-p tfhe-benchmark -- --no-deps -D warnings


.PHONY: clippy_bench_gpu # Run clippy lints on tfhe-benchmark (the "gpu" feature of tfhe-benchmark always implies tfhe's "gpu-experimental-pbs")
clippy_bench_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=gpu,gpu-experimental-transciphering,gpu-experimental-ops,boolean,shortint,integer,internal-keycache,pbs-stats,zk-pok \
		-p tfhe-benchmark -- --no-deps -D warnings

.PHONY: clippy_bench_hpu # Run clippy lints on tfhe-benchmark
clippy_bench_hpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--features=hpu,shortint,integer,internal-keycache,pbs-stats\
		-p tfhe-benchmark -- --no-deps -D warnings

.PHONY: print_doc_bench_parameters # Print parameters used in doc benchmarks
print_doc_bench_parameters:
	RUSTFLAGS="" cargo run --example print_doc_bench_parameters \
	--features=shortint,internal-keycache -p tfhe

.PHONY: bench_integer # Run benchmarks for unsigned integer
bench_integer: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_signed_integer # Run benchmarks for signed integer
bench_signed_integer: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-signed \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_integer_gpu # Run benchmarks for integer on GPU backend
bench_integer_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer \
	--features=integer,gpu,gpu-experimental-ops,gpu-experimental-transciphering,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_signed_integer_gpu # Run benchmarks for signed integer on GPU backend
bench_signed_integer_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-signed \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_hpu # Run benchmarks for integer on HPU backend
bench_integer_hpu: install_rs_check_toolchain
	source ./setup_hpu.sh --config $(HPU_CONFIG); \
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer \
	--features=integer,internal-keycache,pbs-stats,hpu,hpu-v80 -p tfhe-benchmark -- --quick

.PHONY: bench_integer_compression # Run benchmarks for unsigned integer compression
bench_integer_compression: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-glwe_packing_compression \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_integer_compression_gpu
bench_integer_compression_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-glwe_packing_compression \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_compression_128b_gpu
bench_integer_compression_128b_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench	glwe_packing_compression_128b-integer-bench \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,pbs-stats -p tfhe-benchmark --

.PHONY: bench_integer_rerand # Run benchmarks for integer rerand
bench_integer_rerand: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-rerand \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_integer_rerand_gpu # Run benchmarks for integer rerand on GPU backend
bench_integer_rerand_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-rerand \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_msm_zk
bench_msm_zk: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench zk-msm \
	--features=zk-pok -p tfhe-benchmark --profile release --

# GPU benchmarks need --profile release for correct measurements
.PHONY: bench_msm_zk_gpu
bench_msm_zk_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench zk-msm \
	--features=gpu,gpu-experimental-ops,gpu-zk,zk-pok -p tfhe-benchmark --profile release -- zk::cuda::msm

# GPU benchmarks need --profile release for correct measurements
.PHONY: bench_integer_zk_expand_gpu # Run benchmarks for integer encryption with ZK proofs on GPU, without the gpu-zk feature: GPU expansion, CPU prover and CPU verifier
bench_integer_zk_expand_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-zk-pke \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,pbs-stats,zk-pok -p tfhe-benchmark --profile release --

# GPU benchmarks need --profile release for correct measurements
.PHONY: bench_integer_zk_prove_verify_expand_gpu # Run benchmarks for integer encryption with ZK proofs on GPU, with the gpu-zk feature: GPU prover, GPU verifier and GPU expansion
bench_integer_zk_prove_verify_expand_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-zk-pke \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,gpu-zk,pbs-stats,zk-pok -p tfhe-benchmark --profile release --

.PHONY: bench_integer_aes_gpu # Run benchmarks for AES on GPU backend
bench_integer_aes_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-aes \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,gpu-experimental-transciphering -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_aes256_gpu # Run benchmarks for AES256 on GPU backend
bench_integer_aes256_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-aes256 \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,gpu-experimental-transciphering -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_prince_gpu # Run benchmarks for PRINCEv2 on GPU backend
bench_integer_prince_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-prince \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,gpu-experimental-transciphering -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_trivium_gpu # Run benchmarks for trivium on GPU backend
bench_integer_trivium_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-trivium \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,gpu-experimental-transciphering -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_kreyvium_gpu # Run benchmarks for kreyvium on GPU backend
bench_integer_kreyvium_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-kreyvium \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,gpu-experimental-transciphering -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_multi_bit # Run benchmarks for unsigned integer using multi-bit parameters
bench_integer_multi_bit: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=MULTI_BIT __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	__TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_signed_integer_multi_bit # Run benchmarks for signed integer using multi-bit parameters
bench_signed_integer_multi_bit: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=MULTI_BIT __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	__TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-signed \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_integer_multi_bit_gpu # Run benchmarks for integer on GPU backend using multi-bit parameters
bench_integer_multi_bit_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=MULTI_BIT \
	__TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_signed_integer_multi_bit_gpu # Run benchmarks for signed integer on GPU backend using multi-bit parameters
bench_signed_integer_multi_bit_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=MULTI_BIT \
	__TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-signed \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_integer_zk # Run benchmarks for integer encryption with ZK proofs
bench_integer_zk: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-zk-pke \
	--features=integer,internal-keycache,zk-pok,pbs-stats \
	-p tfhe-benchmark --

.PHONY: bench_shortint # Run benchmarks for shortint
bench_shortint: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench shortint \
	--features=shortint,internal-keycache -p tfhe-benchmark

.PHONY: bench_shortint_oprf # Run benchmarks for shortint
bench_shortint_oprf: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench shortint-oprf \
	--features=shortint,internal-keycache -p tfhe-benchmark

.PHONY: bench_boolean # Run benchmarks for boolean
bench_boolean: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench boolean \
	--features=boolean,internal-keycache -p tfhe-benchmark

.PHONY: bench_common_mask # Run benchmarks for CM-PBS
bench_common_mask: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench cm-bench \
	--features=experimental -p tfhe-benchmark


.PHONY: bench_ks # Run benchmarks for keyswitch
bench_ks: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-ks \
	--features=boolean,shortint,internal-keycache -p tfhe-benchmark

.PHONY: bench_ks_gpu # Run benchmarks for keyswitch on GPU backend
bench_ks_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-ks \
	--features=boolean,shortint,gpu,gpu-experimental-ops,internal-keycache -p tfhe-benchmark --profile release_lto_off

.PHONY: bench_pbs # Run benchmarks for PBS
bench_pbs: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-pbs \
	--features=boolean,shortint,internal-keycache -p tfhe-benchmark

.PHONY: bench_pbs_gpu # Run benchmarks for PBS on GPU backend
bench_pbs_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-pbs \
	--features=boolean,shortint,gpu,gpu-experimental-ops,internal-keycache -p tfhe-benchmark --profile release_lto_off

.PHONY: bench_ks_pbs # Run benchmarks for KS-PBS
bench_ks_pbs: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-ks-pbs \
	--features=boolean,shortint,internal-keycache -p tfhe-benchmark

.PHONY: bench_ks_pbs_gpu # Run benchmarks for KS-PBS on GPU backend
bench_ks_pbs_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_PARAMS_SET=$(BENCH_PARAMS_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-ks-pbs \
	--features=boolean,shortint,gpu,gpu-experimental-ops,internal-keycache -p tfhe-benchmark --profile release_lto_off

.PHONY: bench_pbs128 # Run benchmarks for PBS using FFT 128 bits
bench_pbs128: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-pbs128 \
	--features=boolean,shortint,internal-keycache -p tfhe-benchmark

.PHONY: bench_pbs128_gpu # Run benchmarks for PBS using FFT 128 bits on GPU
bench_pbs128_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench core_crypto-pbs128 \
	--features=boolean,shortint,gpu,gpu-experimental-ops,internal-keycache -p tfhe-benchmark --profile release_lto_off

.PHONY: bench_hlapi_unsigned # Run benchmarks for integer operations
bench_hlapi_unsigned: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi_unsigned \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_signed # Run benchmarks for signed integer operations
bench_hlapi_signed: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi_signed \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_gpu # Run benchmarks for integer operations on GPU
bench_hlapi_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi_unsigned \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_hlapi_custom_gpu # Run benchmarks for integer operations on GPU
bench_hlapi_custom_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench $(BENCH_TARGET) \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_hlapi_unsigned_hpu # Run benchmarks for HLAPI operations on HPU
bench_hlapi_unsigned_hpu: install_rs_check_toolchain
	source ./setup_hpu.sh --config $(HPU_CONFIG); \
	RUSTFLAGS="$(RUSTFLAGS)" \
	__TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi_unsigned \
	--features=integer,internal-keycache,hpu,hpu-v80,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_erc7984 # Run benchmarks for ERC7984 operations
bench_hlapi_erc7984: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_erc7984_gpu # Run benchmarks for ERC7984 operations on GPU
bench_hlapi_erc7984_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_hlapi_erc7984_gpu_classical # Run benchmarks for ERC7984 operations on GPU with classical parameters
bench_hlapi_erc7984_gpu_classical: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=classical \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

# Runs a bench in one process per gpu, each pinned to its own GPU and cores.
# $(1): cargo bench target, $(2): criterion filter
# $(3): group count to run on gpu 0 instead of one per gpu, to debug without a multi-gpu machine
define run_multi_group_gpu_bench
	# This next line must be kept here: the code can not remove this file without a risk of concurrency issues
	# we don't know which process starts first and which one deletes the files - file deletion may also be not atomic)
	rm -f /dev/shm/sem.tfhe_bench_*
	# Single build: each group runs the same binary, criterion outputs split via CARGO_TARGET_DIR
	NUM_GROUPS=$(if $(3),$(3),$$(nvidia-smi --query-gpu=name --format=csv,noheader | wc -l)); \
	[ "$$NUM_GROUPS" -ge 2 ] || { echo "Error: this bench runs one process per gpu and needs at least 2 gpus, detected $$NUM_GROUPS (use the single-process gpu target instead)"; exit 1; }; \
	CARGO_TARGET_DIR=target_p0 RUSTFLAGS="$(RUSTFLAGS)" \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench $(1) \
	--features=integer,gpu,gpu-experimental-ops,gpu-experimental-transciphering,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --no-run || exit 1; \
	BENCH_BIN=$$(CARGO_TARGET_DIR=target_p0 RUSTFLAGS="$(RUSTFLAGS)" \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench $(1) \
	--features=integer,gpu,gpu-experimental-ops,gpu-experimental-transciphering,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --no-run --message-format=json 2>/dev/null \
	| grep -o '"executable":"[^"]*$(subst -,_,$(1))[^"]*"' | cut -d'"' -f4); \
	[ -x "$$BENCH_BIN" ] || { echo "Error: bench executable not found"; exit 1; }; \
	BENCH_FILTER="$(2)"; \
	CORES_PER_GROUP=$$(( $$(nproc) / NUM_GROUPS )); \
	trap "echo 'User interrupted the benchmark, stopping all workers!'; rm -f /dev/shm/sem.tfhe_bench_*; kill 0" INT TERM; \
	for i in $$(seq 0 $$((NUM_GROUPS - 1))); do \
		CORE_LIST="$$((i * CORES_PER_GROUP))-$$(((i + 1) * CORES_PER_GROUP - 1))"; \
		GPU_ID=$(if $(3),0,$$i); \
		echo "Starting benchmark group $$i with CUDA_VISIBLE_DEVICES=$$GPU_ID on cores $$CORE_LIST"; \
		(cd tfhe-benchmark && CUDA_VISIBLE_DEVICES=$$GPU_ID CUDA_DEVICE_MAX_CONNECTIONS=32 CARGO_TARGET_DIR=target_p$$i RAYON_NUM_THREADS=$$CORES_PER_GROUP __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=$(BENCH_OP_FLAVOR) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_BENCH_GPU_PROCESS_COUNT=$$NUM_GROUPS \
		taskset -c $$CORE_LIST "$$BENCH_BIN" --bench "$$BENCH_FILTER") & \
	done; \
	wait
endef

.PHONY: bench_hlapi_erc7984_multi_group_gpu # Runs ERC7984 bench in one process per gpu and aggregates results
bench_hlapi_erc7984_multi_group_gpu: install_rs_check_toolchain
	$(call run_multi_group_gpu_bench,hlapi-erc7984,$${__TFHE_RS_BENCH_ERC7984_FILTER:-$(if $(findstring multi_bit,$(BENCH_PARAM_TYPE)),::transfer::overflow,::transfer::(whitepaper|no_cmux))})

.PHONY: bench_integer_multi_group_gpu # Runs integer benchmarks in one process per gpu and aggregates results
bench_integer_multi_group_gpu: install_rs_check_toolchain
	$(call run_multi_group_gpu_bench,integer,)

.PHONY: bench_signed_integer_multi_group_gpu # Runs signed integer benchmarks in one process per gpu and aggregates results
bench_signed_integer_multi_group_gpu: install_rs_check_toolchain
	$(call run_multi_group_gpu_bench,integer-signed,)

.PHONY: bench_hlapi_erc7984_multi_group_fake_multi_gpu # Runs ERC7984 bench in two processes in parallel on a single GPU (use to debug bench_hlapi_erc7984_multi_group_gpu)
bench_hlapi_erc7984_multi_group_fake_multi_gpu: BENCH_TYPE=throughput
bench_hlapi_erc7984_multi_group_fake_multi_gpu: install_rs_check_toolchain
	$(call run_multi_group_gpu_bench,hlapi-erc7984,::transfer::overflow,2)

.PHONY: bench_hlapi_dex # Run benchmarks for DEX operations
bench_hlapi_dex: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-dex \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_dex_gpu # Run benchmarks for DEX operations on GPU
bench_hlapi_dex_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-dex \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_hlapi_dex_gpu_classical # Run benchmarks for DEX operations on GPU with classical parameters
bench_hlapi_dex_gpu_classical: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-dex \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_hlapi_erc7984_hpu # Run benchmarks for ECR20 operations on HPU
bench_hlapi_erc7984_hpu: install_rs_check_toolchain
	source ./setup_hpu.sh --config $(HPU_CONFIG); \
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,internal-keycache,hpu,hpu-v80,pbs-stats -p tfhe-benchmark -- --quick

.PHONY: bench_tfhe_zk_pok # Run benchmarks for the tfhe_zk_pok crate
bench_tfhe_zk_pok: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench zk-pke-v1 --bench zk-pke-v2 \
	--features=zk-pok -p tfhe-benchmark --

.PHONY: bench_tfhe_zk_pok_gpu # Run benchmarks for the tfhe_zk_pok crate using GPU acceleration
bench_tfhe_zk_pok_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench zk-pke-v1 --bench zk-pke-v2 \
	--features=gpu-zk -p tfhe-benchmark --profile release

.PHONY: bench_hlapi_noise_squash # Run benchmarks for noise squash operation
bench_hlapi_noise_squash: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-noise-squash \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_noise_squash_gpu # Run benchmarks for noise squash operation on GPU
bench_hlapi_noise_squash_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-noise-squash \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

PROTOCOL_BENCH_TRANSACTIONS?=800
PROTOCOL_BENCH_STREAMS?=16

.PHONY: bench_hlapi_protocol_gpu # Run the full protocol transaction benchmarks on a single GPU
bench_hlapi_protocol_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS=$(PROTOCOL_BENCH_TRANSACTIONS) \
	TFHE_RS_BENCH_PROTOCOL_STREAMS=$(PROTOCOL_BENCH_STREAMS) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-protocol \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_hlapi_protocol_multi_group_gpu # Runs the protocol bench in one process per gpu and aggregates results
bench_hlapi_protocol_multi_group_gpu: export TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS=$(PROTOCOL_BENCH_TRANSACTIONS)
bench_hlapi_protocol_multi_group_gpu: export TFHE_RS_BENCH_PROTOCOL_STREAMS=$(PROTOCOL_BENCH_STREAMS)
bench_hlapi_protocol_multi_group_gpu: install_rs_check_toolchain
	$(call run_multi_group_gpu_bench,hlapi-protocol,)

.PHONY: bench_hlapi_protocol_multi_group_fake_multi_gpu # Runs the protocol bench in two processes in parallel on a single GPU (use to debug bench_hlapi_protocol_multi_group_gpu)
bench_hlapi_protocol_multi_group_fake_multi_gpu: BENCH_TYPE=throughput
bench_hlapi_protocol_multi_group_fake_multi_gpu: export TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS=$(PROTOCOL_BENCH_TRANSACTIONS)
bench_hlapi_protocol_multi_group_fake_multi_gpu: export TFHE_RS_BENCH_PROTOCOL_STREAMS=$(PROTOCOL_BENCH_STREAMS)
bench_hlapi_protocol_multi_group_fake_multi_gpu: install_rs_check_toolchain
	$(call run_multi_group_gpu_bench,hlapi-protocol,,2)

.PHONY: bench_hlapi_protocol # Run the full protocol transaction benchmarks on CPU
bench_hlapi_protocol: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	TFHE_RS_BENCH_PROTOCOL_TRANSACTIONS=$(PROTOCOL_BENCH_TRANSACTIONS) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-protocol \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_kvstore # Run benchmarks for Key-Value Store operations
bench_hlapi_kvstore: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-kvstore \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_hlapi_kvstore_gpu # Run benchmarks for Key-Value Store operations on GPU
bench_hlapi_kvstore_gpu: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=$(BIT_SIZES_SET) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-kvstore \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_summary # Run summary benchmarks
bench_summary: install_rs_check_toolchain
	# Arithmetic operations: addition, multiplication, division, comparison
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi_unsigned \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark -- '::add|::mul|::gt|::div_rem'

	# Noise squash
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-noise-squash \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark -- '::noise_squash::'

	# Noise squash and compression
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-noise-squash \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark -- '::decomp_noise_squash_comp::'

	# ERC7984
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,internal-keycache -p tfhe-benchmark -- '::transfer::overflow'

	# ERC7984 (all transfer flavors)
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,internal-keycache -p tfhe-benchmark -- '::transfer::'

	# DEX
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-dex \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark -- '::no_cmux::'

	# ZK
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-zk-pke \
	--features=integer,internal-keycache,zk-pok,pbs-stats \
	-p tfhe-benchmark --

	# Compression
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-glwe_packing_compression \
	--features=integer,internal-keycache,pbs-stats -p tfhe-benchmark --

.PHONY: bench_summary_gpu # Run summary benchmarks on GPU
bench_summary_gpu: install_rs_check_toolchain
	# Arithmetic operations: addition, multiplication, division, comparison
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=FAST_DEFAULT __TFHE_RS_BENCH_BIT_SIZES_SET=FAST __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer \
	--features=integer,gpu,gpu-experimental-ops,gpu-experimental-transciphering,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::add|::mul|::gt|::div_rem'

	# Noise squash
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-noise-squash \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::noise_squash::'

	# Noise squash and compression
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-noise-squash \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::decomp_noise_squash_comp::'

	# The ERC7984 benchmarks below only run in latency mode. This is because
	# summary benchmarks must use the multi-process-multi-group throughput target
	# to measure throughput. That target must be followed by specific post-processing steps.
	# Thus that target is run in a separate step in benchmark_summary.yml.
ifneq ($(filter latency both,$(BENCH_TYPE)),)
	# ERC7984
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=latency __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache -p tfhe-benchmark --profile release_lto_off -- '::transfer::overflow'

	# ERC7984 (all transfer flavors)
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=latency __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-erc7984 \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache -p tfhe-benchmark --profile release_lto_off -- '::transfer::'
endif

	# DEX
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-dex \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- '::no_cmux::'

	# ZK
	# Proof and verify are done on GPUs (gpu-zk enables the GPU prover and verifier)
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_OP_FLAVOR=fast_default __TFHE_RS_BENCH_BIT_SIZES_SET=fast \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-zk-pke \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,gpu-zk,pbs-stats,zk-pok -p tfhe-benchmark --

	# Compression
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench integer-glwe_packing_compression \
	--features=integer,internal-keycache,gpu,gpu-experimental-ops,pbs-stats -p tfhe-benchmark --profile release_lto_off --

	# Bitonic shuffle (64b/16b, 64b/32b, 160b/16b value/key @ 16 elements)
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-bitonic-shuffle \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- 'tfhe::hlapi::bitonic_shuffle::cuda::'

	# Key-Value store (summary: N=64, u64 key, u64 value)
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-kvstore \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off -- 'kv_store::(get|update|map)::'

	# Vector find (contains + match_value, FheUint64 + FheUint8, @ 50 and 1000 elements)
	RUSTFLAGS="$(RUSTFLAGS)" __TFHE_RS_PARAM_TYPE=$(BENCH_PARAM_TYPE) __TFHE_RS_BENCH_TYPE=$(BENCH_TYPE) __TFHE_RS_BENCH_BIT_SIZES_SET=FAST \
	cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench \
	--bench hlapi-vector-find \
	--features=integer,gpu,gpu-experimental-ops,internal-keycache,pbs-stats -p tfhe-benchmark --profile release_lto_off --

.PHONY: bench_custom # Run benchmarks with a user-defined command
bench_custom: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) bench -p tfhe-benchmark $(BENCH_CUSTOM_COMMAND)

#
# Utility tools
#

.PHONY: gen_key_cache # Run the script to generate keys and cache them for shortint tests
gen_key_cache:
	RUSTFLAGS="$(RUSTFLAGS)" cargo run --profile $(CARGO_PROFILE) \
		--example generates_test_keys \
		--features=shortint,experimental,internal-keycache -p tfhe \
		-- $(MULTI_BIT_ONLY)

.PHONY: gen_key_cache_core_crypto # Run function to generate keys and cache them for core_crypto tests
gen_key_cache_core_crypto:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --tests --profile $(CARGO_PROFILE) \
		--features=experimental,internal-keycache -p tfhe -- --nocapture \
		core_crypto::keycache::generate_keys

.PHONY: measure_hlapi_compact_pk_ct_sizes # Measure sizes of public keys and ciphertext for high-level API
measure_hlapi_compact_pk_ct_sizes: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) run --profile $(CARGO_PROFILE) \
	--bin hlapi_compact_pk_ct_sizes \
	--features=integer,internal-keycache \
	-p tfhe-benchmark

.PHONY: measure_shortint_key_sizes # Measure sizes of bootstrapping and key switching keys for shortint
measure_shortint_key_sizes: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) run --profile $(CARGO_PROFILE) \
	--bin shortint_key_sizes \
	--features=shortint,internal-keycache \
	-p tfhe-benchmark

.PHONY: measure_boolean_key_sizes # Measure sizes of bootstrapping and key switching keys for boolean
measure_boolean_key_sizes: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) run --profile $(CARGO_PROFILE) \
	--bin boolean_key_sizes \
	--features=boolean,internal-keycache \
	-p tfhe-benchmark

.PHONY: parse_integer_benches # Run python parser to output a csv containing integer benches data
parse_integer_benches: setup_python_venv
	$(PYTHON_VENV)/bin/python ./ci/parse_integer_benches_to_csv.py \
		--criterion-dir target/criterion \
		--output-file "$(PARSE_INTEGER_BENCH_CSV_FILE)"

.PHONY: write_params_to_file # Gather all crypto parameters into a file with a Sage readable format.
write_params_to_file: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo $(CARGO_RS_CHECK_TOOLCHAIN) run \
	--example write_params_to_file --features=shortint,integer,hpu,internal-keycache,experimental -p tfhe

.PHONY: pull_backward_compat_data # Pull the data files needed for backward compatibility tests
pull_backward_compat_data:
	./scripts/pull_lfs_data.sh $(BACKWARD_COMPAT_DATA_DIR)

.PHONY: pull_corrupted_inputs_data # Pull the data files needed for corrupted inputs deserialization tests
pull_corrupted_inputs_data:
	./scripts/pull_lfs_data.sh $(CORRUPTED_INPUTS_TEST)

.PHONY: pull_hpu_files # Pull the hpu files
pull_hpu_files:
	./scripts/pull_lfs_data.sh backends/tfhe-hpu-backend/

.PHONY: pull_test_vectors # Pull the data files needed for backward compatibility tests
pull_test_vectors:
	./scripts/pull_lfs_data.sh $(TEST_VECTORS_DIR)

#
# Real use case examples
#

.PHONY: regex_engine # Run regex_engine example
regex_engine:
	RUSTFLAGS="$(RUSTFLAGS)" cargo run --profile $(CARGO_PROFILE) \
	--example regex_engine -p tfhe --features=integer \
	-- $(REGEX_STRING) $(REGEX_PATTERN)

.PHONY: dark_market # Run dark market example
dark_market:
	RUSTFLAGS="$(RUSTFLAGS)" cargo run --profile $(CARGO_PROFILE) \
	--example dark_market -p tfhe \
	--features=integer,internal-keycache \
	-- fhe-modified fhe-parallel plain fhe

.PHONY: pcc # pcc stands for pre commit checks for CPU compilation
pcc: pcc_batch_1 pcc_batch_2 pcc_batch_3 pcc_batch_4 pcc_batch_5 pcc_batch_6 pcc_batch_7

#
# PCC split into several batches to speed-up CI feedback.
# Each batch have roughly the same execution time.
# Durations are given from GitHub Ubuntu large runner with 16 CPU.
#

.PHONY: pcc_batch_1 # duration: 6'10''
pcc_batch_1:
	$(call run_recipe_with_details,no_tfhe_typo)
	$(call run_recipe_with_details,no_dbg_log)
	$(call run_recipe_with_details,check_parameter_export_ok)
	$(call run_recipe_with_details,check_fmt)
	$(call run_recipe_with_details,check_fmt_toml)
	$(call run_recipe_with_details,check_typos)
	$(call run_recipe_with_details,lint_doc)
	$(call run_recipe_with_details,check_md_docs_are_tested)
	$(call run_recipe_with_details,check_local_workspace_version)
	$(call run_recipe_with_details,test_tasks)
	$(call run_recipe_with_details,check_intra_md_links)
	$(call run_recipe_with_details,check_doc_paths_use_dash)
	$(call run_recipe_with_details,test_tfhe_lints)
	$(call run_recipe_with_details,tfhe_lints)
	$(call run_recipe_with_details,clippy_rustdoc)
	$(call run_recipe_with_details,check_default_toolchain_msrv)

.PHONY: pcc_batch_2 # duration: 6'10'' (shortest one, extend it with further checks)
pcc_batch_2:
	$(call run_recipe_with_details,clippy)
	$(call run_recipe_with_details,clippy_all_targets)
	$(call run_recipe_with_details,check_fmt_js) # This needs to stay there, CI pipeline rely on this recipe to conditionally install Node
	$(call run_recipe_with_details,clippy_test_vectors)
	$(call run_recipe_with_details,check_test_vectors)
	$(call run_recipe_with_details,clippy_wasm_par_mq)
	$(call run_recipe_with_details,clippy_fuzz)
	$(call run_recipe_with_details,check_licenses)

.PHONY: pcc_batch_3 # duration: 6'50''
pcc_batch_3:
	$(call run_recipe_with_details,clippy_shortint)
	$(call run_recipe_with_details,clippy_integer)

.PHONY: pcc_batch_4 # duration: 7'40''
pcc_batch_4:
	$(call run_recipe_with_details,clippy_core)
	$(call run_recipe_with_details,clippy_js_wasm_api)
	$(call run_recipe_with_details,clippy_ws_tests)
	$(call run_recipe_with_details,clippy_bench)

.PHONY: pcc_batch_5 # duration: 7'20''
pcc_batch_5:
	$(call run_recipe_with_details,check_cargo_lock)
	$(call run_recipe_with_details,clippy_tfhe_lints)
	$(call run_recipe_with_details,check_compile_tests)
	$(call run_recipe_with_details,clippy_backward_compat_data)

.PHONY: pcc_batch_6 # duration: 6'32''
pcc_batch_6:
	$(call run_recipe_with_details,clippy_experimental)
	$(call run_recipe_with_details,clippy_c_api)
	$(call run_recipe_with_details,clippy_tasks)
	$(call run_recipe_with_details,clippy_tfhe_csprng)
	$(call run_recipe_with_details,clippy_zk_pok)
	$(call run_recipe_with_details,clippy_zk_pok_wasm)
	$(call run_recipe_with_details,lint_doc_zk_pok)
	$(call run_recipe_with_details,lint_doc_experimental)
	$(call run_recipe_with_details,clippy_trivium)
	$(call run_recipe_with_details,clippy_forward_compat)
	$(call run_recipe_with_details,clippy_princev2)
	$(call run_recipe_with_details,clippy_versionable)
	$(call run_recipe_with_details,clippy_safe_serialize)
	$(call run_recipe_with_details,clippy_param_dedup)
	$(call run_recipe_with_details,clippy_benchmark_spec)
	$(call run_recipe_with_details,clippy_benchmark_spec_js)
	$(call run_recipe_with_details,clippy_benchmark_parser)
	$(call run_recipe_with_details,clippy_data_extractor)
	$(call run_recipe_with_details,test_benchmark_utils)
	$(call run_recipe_with_details,docs)

.PHONY: pcc_batch_7 # duration: 7'50'' (currently PCC execution bottleneck)
pcc_batch_7:
	$(call run_recipe_with_details,check_compile_tests_c_api)

.PHONY: pcc_gpu # pcc stands for pre commit checks for GPU compilation
pcc_gpu:
	$(call run_recipe_with_details,check_rust_bindings_did_not_change)
	$(call run_recipe_with_details,clippy_rustdoc_gpu)
	$(call run_recipe_with_details,clippy_gpu)
	$(call run_recipe_with_details,clippy_cuda_backend)
	$(call run_recipe_with_details,clippy_bench_gpu)
	$(call run_recipe_with_details,check_compile_tests_benches_gpu)
	$(call run_recipe_with_details,test_integer_hl_test_gpu_check_warnings)
	$(call run_recipe_with_details,check_publish_dry_run)

.PHONY: pcc_gpu_ci # fast version of pre commit checks for GPU compilation
pcc_gpu_ci:
	$(call run_recipe_with_details,check_rust_bindings_did_not_change)
	$(call run_recipe_with_details,clippy_rustdoc_gpu)
	$(call run_recipe_with_details,clippy_gpu)
	$(call run_recipe_with_details,clippy_cuda_backend)
	$(call run_recipe_with_details,clippy_bench_gpu)
	$(call run_recipe_with_details,test_integer_hl_test_gpu_check_warnings)
	$(call run_recipe_with_details,check_publish_dry_run)

.PHONY: pcc_hpu # pcc stands for pre commit checks for HPU compilation
pcc_hpu:
	$(call run_recipe_with_details,clippy_hpu)
	$(call run_recipe_with_details,clippy_hpu_backend)

.PHONY: fpcc # pcc stands for pre commit checks, the f stands for fast
fpcc:
	$(call run_recipe_with_details,no_tfhe_typo)
	$(call run_recipe_with_details,no_dbg_log)
	$(call run_recipe_with_details,check_parameter_export_ok)
	$(call run_recipe_with_details,check_fmt)
	$(call run_recipe_with_details,check_fmt_toml)
	$(call run_recipe_with_details,check_typos)
	$(call run_recipe_with_details,lint_doc)
	$(call run_recipe_with_details,check_md_docs_are_tested)
	$(call run_recipe_with_details,check_local_workspace_version)
	$(call run_recipe_with_details,check_intra_md_links)
	$(call run_recipe_with_details,check_doc_paths_use_dash)
	$(call run_recipe_with_details,check_main_readme_links)

.PHONY: conformance # Automatically fix problems that can be fixed
conformance: fix_newline fmt fmt_js

#=============================== FFT Section ==================================
.PHONY: doc_fft # Build rust doc for tfhe-fft
doc_fft: install_rs_check_toolchain
	@# Even though we are not in docs.rs, this allows to "just" build the doc
	DOCS_RS=1 \
	RUSTDOCFLAGS="--html-in-header katex-header.html" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--all-features --no-deps -p tfhe-fft

.PHONY: docs_fft # Build rust doc tfhe-fft, alias for doc
docs_fft: doc_fft

.PHONY: lint_doc_fft # Build rust doc for tfhe-fft with linting enabled
lint_doc_fft: install_rs_check_toolchain
	@# Even though we are not in docs.rs, this allows to "just" build the doc
	DOCS_RS=1 \
	RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--all-features --no-deps -p tfhe-fft

.PHONY: lint_docs_fft # Build rust doc for tfhe-fft with linting enabled, alias for lint_doc
lint_docs_fft: lint_doc_fft

.PHONY: clippy_fft # Run clippy lints on tfhe-fft
clippy_fft: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--all-features -p tfhe-fft -- --no-deps -D warnings

.PHONY: pcc_fft # pcc stands for pre commit checks
pcc_fft: check_fmt lint_doc_fft clippy_fft

.PHONY: build_fft
build_fft:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --release -p tfhe-fft
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --release -p tfhe-fft \
		--features=fft128

.PHONY: build_fft_no_std
build_fft_no_std:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --release -p tfhe-fft \
		--no-default-features
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --release -p tfhe-fft \
		--no-default-features \
		--features=fft128

##### Tests #####

.PHONY: test_fft
test_fft:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-fft \
		--no-default-features \
		--features=std,fft128

.PHONY: test_fft_serde
test_fft_serde:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-fft \
		--features=serde,fft128

.PHONY: test_fft_experimental_reference
test_fft_experimental_reference:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-fft \
		--features=serde,fft128,experimental-reference-fft64

.PHONY: test_fft_avx512
test_fft_avx512:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-fft \
		--features=avx512,fft128

.PHONY: test_fft_no_std
test_fft_no_std:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-fft \
		--no-default-features \
		--features=fft128

.PHONY: test_fft_no_std_avx512
test_fft_no_std_avx512:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-fft \
		--no-default-features \
		--features=avx512,fft128

.PHONY: test_fft_node_js
test_fft_node_js: install_build_wasm32_target install_wasm_bindgen_cli
	RUSTFLAGS="" cargo test --release \
		--features=serde --target wasm32-unknown-unknown -p tfhe-fft

.PHONY: test_fft_node_js_ci
test_fft_node_js_ci: check_nvm_installed
	$(activate_node) && \
	"$(MAKE)" test_fft_node_js

.PHONY: test_fft_all
test_fft_all: test_fft test_fft_serde test_fft_avx512 test_fft_no_std test_fft_no_std_avx512 \
test_fft_node_js_ci

##### Bench #####

.PHONY: bench_fft # Run FFT benchmarks
bench_fft: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" bench --bench fft -p tfhe-fft \
		--features=serde \
		--features=avx512 \
		--features=fft128
#============================End FFT Section ==================================

#=============================== NTT Section ==================================
.PHONY: doc_ntt # Build rust doc for tfhe-ntt
doc_ntt: install_rs_check_toolchain
	@# Even though we are not in docs.rs, this allows to "just" build the doc
	DOCS_RS=1 \
	RUSTDOCFLAGS="--html-in-header katex-header.html" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--all-features --no-deps -p tfhe-ntt

.PHONY: docs_ntt # Build rust doc tfhe-ntt, alias for doc
docs_ntt: doc_ntt

.PHONY: lint_doc_ntt # Build rust doc for tfhe-ntt with linting enabled
lint_doc_ntt: install_rs_check_toolchain
	@# Even though we are not in docs.rs, this allows to "just" build the doc
	DOCS_RS=1 \
	RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
	cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" doc \
		--all-features --no-deps -p tfhe-ntt

.PHONY: lint_docs_ntt # Build rust doc for tfhe-ntt with linting enabled, alias for lint_doc
lint_docs_ntt: lint_doc_ntt

.PHONY: clippy_ntt # Run clippy lints on tfhe-ntt
clippy_ntt: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" clippy --all-targets \
		--all-features -p tfhe-ntt -- --no-deps -D warnings

.PHONY: pcc_ntt # pcc stands for pre commit checks
pcc_ntt: check_fmt lint_doc_ntt clippy_ntt

.PHONY: build_ntt
build_ntt:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --release -p tfhe-ntt

.PHONY: build_ntt_no_std
build_ntt_no_std:
	RUSTFLAGS="$(RUSTFLAGS)" cargo build --release -p tfhe-ntt \
		--no-default-features

##### Tests #####

.PHONY: test_ntt
test_ntt:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-ntt \
		--no-default-features \
		--features=std

.PHONY: test_ntt_avx512
test_ntt_avx512:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-ntt \
		--features=avx512

.PHONY: test_ntt_no_std
test_ntt_no_std:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-ntt \
		--no-default-features

.PHONY: test_ntt_no_std_avx512
test_ntt_no_std_avx512:
	RUSTFLAGS="$(RUSTFLAGS)" cargo test --release -p tfhe-ntt \
		--no-default-features \
		--features=avx512

.PHONY: test_ntt_all
test_ntt_all: test_ntt test_ntt_no_std test_ntt_avx512 test_ntt_no_std_avx512

##### Bench #####

.PHONY: bench_ntt # Run NTT benchmarks
bench_ntt: install_rs_check_toolchain
	RUSTFLAGS="$(RUSTFLAGS)" cargo "$(CARGO_RS_CHECK_TOOLCHAIN)" bench --bench ntt -p tfhe-ntt

#============================End NTT Section ==================================

.PHONY: help # Generate list of targets with descriptions
help:
	@for f in Makefile $$(grep '^include ' Makefile | awk '{print $$2}'); do \
		matches=$$(grep '^\.PHONY: .* #' "$$f" || true); \
		if [ -n "$$matches" ]; then \
			echo ""; \
			echo "--- $$f ---"; \
			echo "$$matches" | sed 's/\.PHONY: \(.*\) # \(.*\)/\1\t\2/' | expand -t30 | sort; \
		fi \
	done
