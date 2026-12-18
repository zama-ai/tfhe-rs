# Settings and variables shared by every module, imported by each of them: a module sees neither
# the settings nor the variables of the root justfile.
#
# Each module file sets its working directory to the repository root itself: the setting is relative
# to the module file, which is not at the same depth for every module.

# Variables are only evaluated when a recipe uses them, so that a backtick (`cargo tree`, a script)
# does not run on every call
set lazy
# Stop on the first error of a recipe line, as make does
set shell := ["bash", "-ec"]

RS_CHECK_TOOLCHAIN := `cat nightly-toolchain.txt | tr -d '\n'`
CARGO_RS_CHECK_TOOLCHAIN := "+" + RS_CHECK_TOOLCHAIN
MIN_RUST_VERSION := `grep '^rust-version[[:space:]]*=' Cargo.toml | cut -d '=' -f 2 | xargs`
CARGO_PROFILE := env("CARGO_PROFILE", "release")
# This is done to avoid forgetting it, we still precise the RUSTFLAGS in the commands to be able to
# copy paste the command in the terminal and change them if required without forgetting the flags
export RUSTFLAGS := env("RUSTFLAGS", "-C target-cpu=native")
AVX512_SUPPORT := env("AVX512_SUPPORT", "OFF")

# Tests
BIG_TESTS_INSTANCE := env("BIG_TESTS_INSTANCE", "FALSE")
FAST_TESTS := env("FAST_TESTS", "FALSE")
BIT_SIZES_SET := env("BIT_SIZES_SET", "ALL")
BACKWARD_COMPAT_DATA_DIR := "utils/tfhe-backward-compat-data"

# Benchmarks
BENCH_OP_FLAVOR := env("BENCH_OP_FLAVOR", "DEFAULT")
BENCH_TYPE := env("BENCH_TYPE", "latency")
BENCH_PARAM_TYPE := env("BENCH_PARAM_TYPE", "classical")
BENCH_PARAMS_SET := env("BENCH_PARAMS_SET", "default")
PROTOCOL_BENCH_TRANSACTIONS := env("PROTOCOL_BENCH_TRANSACTIONS", "800")

# tfhe-hpu-backend
HPU_CONFIG := "v80"

# Browsers and their drivers of the web wasm tests and benchmarks
WEB_RUNNER_DIR := "web-test-runner"

# Node major (or any more specific version prefix) to install. CI resolves it to the most recent
# matching release with `just tooling node_latest_version` and exports the result as NODE_VERSION so
# that the Node cache key and every recipe of a job pin that exact release.
NODE_VERSION := env("NODE_VERSION", "26")
# Mirror used by nvm and by `node_latest_version`, see https://github.com/nvm-sh/nvm#use-a-mirror-of-node-binaries
export NVM_NODEJS_ORG_MIRROR := env("NVM_NODEJS_ORG_MIRROR", "https://nodejs.org/dist")
# CI=true is standard across code hosting providers like github/gitlab
# it makes it easier to cache data for later retrieval, where home directories are unstable
# depending on runner configuration
export NVM_DIR := env("NVM_DIR", if env("CI", "") == "true" { justfile_directory() / ".nvm" } else { home_directory() / ".nvm" })
# Aikido Safe-Chain installation directory, see scripts/activate_safe_chain.sh
export SAFE_CHAIN_DIR := env("SAFE_CHAIN_DIR", home_directory() / ".safe-chain")

# Python, see just/python.just. Exported for scripts/python_venv.sh
export PYTHON_MIN_VERSION := "3.12"
export PYTHON_EXE := env("PYTHON_EXE", "python3")
# venv for the python scripts needing no package, created by setup_python_venv. Not taken from the
# environment on purpose, set it on the command line for the module of the recipe:
# just <module>::PYTHON_VENV=path <module> <recipe>, it is passed on to setup_python_venv
PYTHON_VENV := "venv"
# Seconds pip waits for the network to answer (connection or data) before giving up on a request,
# instead of its default of 15: packages are installed through Safe-Chain, which checks them before
# handing them over to pip and can take longer than that to answer. PIP_DEFAULT_TIMEOUT is the
# environment variable pip reads its --timeout option from: exporting it applies the value to every
# pip call of every recipe, and it takes precedence over the pip configuration files, including the
# one Safe-Chain generates.
export PIP_DEFAULT_TIMEOUT := env("PIP_DEFAULT_TIMEOUT", "60")

# Calls just on the root justfile from a recipe, with the module path of the recipe to run
# (`{{ JUST }} wasm::test_nodejs_wasm_api`), for the recipes that must run another recipe after some
# commands of their own and for the dependencies on another module (just/deps.just). Prefer recipe
# dependencies within a module: variables set on the command line are not passed to the nested call.
JUST := quote(just_executable()) + " --justfile " + quote(justfile())

# `just <module>` alone runs this recipe, not the first recipe of the module
# List the recipes of the module, or only those of a group: just <module> help <group>
[default]
help group="":
    @{{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} --list {{ module_path() }} \
        {{ if group != "" { "--group " + quote(group) } else { "" } }}
