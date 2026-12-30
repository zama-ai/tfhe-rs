# Toolchains and tools: rust toolchains, cargo tools, node, linters and their version checks.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'

TAPLO_VERSION := "0.10.0"
TYPOS_VERSION := "1.48.0"
ZIZMOR_VERSION := "1.22.0"
CARGO_AFL_VERSION := "0.18.2"
CARGO_AUDIT_VERSION := "0.22.2"
CARGO_CROSS_VERSION := "0.2.5"
CARGO_DENY_VERSION := "0.20.2"
CARGO_MLC_VERSION := "1.3.0"
CARGO_NEXTEST_VERSION := "0.9.151"

# Echo the rust toolchain used for checks
rs_check_toolchain:
    @echo {{ RS_CHECK_TOOLCHAIN }}

# Install the toolchain used for checks
install_rs_check_toolchain:
    @rustup toolchain list | grep -q "{{ RS_CHECK_TOOLCHAIN }}" || \
    rustup toolchain install --profile default "{{ RS_CHECK_TOOLCHAIN }}" || \
    ( echo "Unable to install {{ RS_CHECK_TOOLCHAIN }} toolchain, check your rustup installation. \
    Rustup can be downloaded at https://rustup.rs/" && exit 1 )

# We don't check that it exists, because we always want the latest
# and the command below will install/update
# Install the nightly toolchain used to build docs using same version as docs.rs
install_rs_latest_nightly_toolchain:
    rustup toolchain install --profile default nightly || \
    ( echo "Unable to install nightly toolchain, check your rustup installation. \
    Rustup can be downloaded at https://rustup.rs/" && exit 1 )

# Install the msrv toolchain
install_rs_msrv_toolchain:
    @rustup toolchain install --profile default "{{ MIN_RUST_VERSION }}" || \
    ( echo "Unable to install {{ MIN_RUST_VERSION }} toolchain, check your rustup installation. \
    Rustup can be downloaded at https://rustup.rs/" && exit 1 )

# Install cargo nextest used for shortint tests
install_cargo_nextest:
    cargo install --locked --version {{ CARGO_NEXTEST_VERSION }} cargo-nextest

# Check that the toolchain in `rust-toolchain.toml` matches the MSRV
check_default_toolchain_msrv:
    ./scripts/check_default_toolchain_msrv.sh

# Install last version of NodeJS via nvm, for bash
[linux]
install_node: install_node_bash

# Install last version of NodeJS via nvm, for zsh, the default shell of macOS
[macos]
install_node: install_node_zsh

# Install last version of NodeJS via nvm for bash
install_node_bash: (install_node_impl "bash")

# Install last version of NodeJS via nvm for zsh
install_node_zsh: (install_node_impl "zsh")

# Install last version of NodeJS via nvm for a given input shell
[private]
install_node_impl target_shell:
    curl -o nvm_install.sh https://raw.githubusercontent.com/nvm-sh/nvm/v0.39.3/install.sh
    @echo "2ed5e94ba12434370f0358800deb69f514e8bce90f13beb0e1b241d42c6abafd nvm_install.sh" > nvm_checksum
    @sha256sum -c nvm_checksum
    @rm nvm_checksum
    @if ! [ -d "{{ NVM_DIR }}" ]; then mkdir -p "{{ NVM_DIR }}"; fi
    bash nvm_install.sh
    @rm nvm_install.sh
    {{ target_shell }} -i -c 'source "{{ NVM_DIR }}"/nvm.sh && nvm install {{ NODE_VERSION }}' || \
    ( echo "Unable to install node, unknown error." && exit 1 )

# Return Node version that will be installed
node_version:
    @echo "{{ NODE_VERSION }}"

# Resolve NODE_VERSION to the most recent matching Node release (requires network access)
node_latest_version:
    @curl -fsSL "{{ NVM_NODEJS_ORG_MIRROR }}/index.tab" | \
    awk -F'\t' -v wanted="{{ NODE_VERSION }}" \
        'NR > 1 && ($1 == "v" wanted || index($1, "v" wanted ".") == 1) { print substr($1, 2) }' | \
    sort -t '.' -k 1,1n -k 2,2n -k 3,3n | tail -n 1 | grep . || \
    ( echo "Unable to resolve the latest Node {{ NODE_VERSION }} release from {{ NVM_NODEJS_ORG_MIRROR }}" >&2 && exit 1 )

# Install dieharder with apt
[linux]
install_dieharder:
    @dieharder -h > /dev/null 2>&1 || \
    { sudo apt update && sudo apt install -y dieharder; } || \
    ( echo "Unable to install dieharder, unknown error." && exit 1 )

# Install dieharder with Homebrew
[macos]
install_dieharder:
    @dieharder -h > /dev/null 2>&1 || \
    brew install dieharder || \
    ( echo "Unable to install dieharder, unknown error." && exit 1 )

# Check dependencies
install_cargo_audit:
    cargo install --locked --version {{ CARGO_AUDIT_VERSION }} cargo-audit

# Install cargo-deny for license checks
install_cargo_deny:
    cargo install --locked --version {{ CARGO_DENY_VERSION }} cargo-deny

# Install cargo-afl and build its AFL LLVM runtime for the active rustc
install_cargo_afl: install_rs_msrv_toolchain
    @# Skip the install if the pinned version is already on disk; cargo install otherwise.
    @cargo afl --version 2>/dev/null | grep -q "{{ CARGO_AFL_VERSION }}" \
        || cargo install --locked --version {{ CARGO_AFL_VERSION }} cargo-afl
    @# `cargo afl config --build` is fatal (not idempotent) when the runtime is already built
    @# for the active rustc; treat "already built" as success so this stays callable as a dep.
    @if output=$(cargo afl config --build 2>&1); then \
        echo "$output"; \
    elif echo "$output" | grep -q "already built"; then \
        :; \
    else \
        echo "$output" >&2; \
        exit 1; \
    fi

# Check Cargo.toml format
install_taplo:
    @taplo --version | grep -q -F "{{ TAPLO_VERSION }}" || \
    cargo install --locked taplo-cli@{{ TAPLO_VERSION }}

# Install typos checker
install_typos_checker:
    @typos --version | grep -q -F "{{ TYPOS_VERSION }}" || \
    cargo install --locked typos-cli@{{ TYPOS_VERSION }}

# Install zizmor workflow security checker
install_zizmor:
    @zizmor --version | grep -q -F "{{ ZIZMOR_VERSION }}" || \
    cargo install --locked zizmor@{{ ZIZMOR_VERSION }}

# Return zizmor version that will be installed
zizmor_version:
    @echo "{{ ZIZMOR_VERSION }}"

# Install the pinned version of the just command runner in ~/.local/bin
install_just:
    ./scripts/install_just.sh

# Return just version that will be installed
just_version:
    @./scripts/install_just.sh --version

# Install cross for big endian tests
install_cargo_cross:
    cargo install --locked --version {{ CARGO_CROSS_VERSION }} cross

# Install Linelint newline linter at repository root for CI pipeline
install_linelint_ci:
    wget -O linelint https://github.com/fernandrone/linelint/releases/download/0.0.6/linelint-linux-amd64
    @echo "16b70fb7b471d6f95cbdc0b4e5dc2b0ac9e84ba9ecdc488f7bdf13df823aca4b linelint" > linelint_checksum && \
    sha256sum -c linelint_checksum && \
    rm linelint_checksum && \
    chmod +x linelint

# Fetch Aikido Safe-Chain installation script for Linux
fetch_aikido_safe_chain:
    ./scripts/install_safe_chain.sh fetch

# Install Aikido Safe-Chain to protect against NPM supply-chain attacks, uses the CI setup mode when CI=true
install_aikido_safe_chain:
    ./scripts/install_safe_chain.sh install

# Check if linelint newline linter is installed
check_linelint_installed:
    @printf "\n" | linelint - > /dev/null 2>&1 || \
    ( echo "Unable to locate linelint. Try installing it: https://github.com/fernandrone/linelint/releases" && exit 1 )

# Check if linelint newline linter is installed for CI pipeline
check_linelint_installed_ci:
    @printf "\n" | ./linelint - > /dev/null 2>&1 || \
    ( echo "Unable to locate linelint. Run 'just tooling install_linelint_ci'" && exit 1 )

# Check if actionlint workflow linter is installed
check_actionlint_installed:
    @actionlint --version > /dev/null 2>&1 || \
    ( echo "Unable to locate actionlint. Try installing it: https://github.com/rhysd/actionlint/releases" && exit 1 )

# Check if Node Version Manager is installed
check_nvm_installed:
    @source "{{ NVM_DIR }}"/nvm.sh && nvm --version > /dev/null 2>&1 || \
    ( echo "Unable to locate Node. Run 'just tooling install_node'" && exit 1 )

# Install mlc (Markup Link Checker)
install_mlc:
    cargo install --locked --version {{ CARGO_MLC_VERSION }} mlc
