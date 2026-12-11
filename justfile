# Commands of the repository: `just --list` lists the recipes.
#
# This file holds the settings, the variables shared by several domains and one import per domain
# file. Recipes live in just/; a variable used by a single domain is defined in its file.
#
# Variables read from the environment use env("VAR", default): unlike make, just does not read
# variables from the environment by itself. Any variable can also be set on the command line, before
# the recipe: `just CARGO_PROFILE=devo test_integer`.

# Variables are only evaluated when a recipe uses them, so that a backtick (`cargo tree`, a script)
# does not run on every call
set lazy
# Stop on the first error of a recipe line, as make does
set shell := ["bash", "-ec"]

OS := `uname`
RS_CHECK_TOOLCHAIN := `cat nightly-toolchain.txt | tr -d '\n'`
CARGO_RS_CHECK_TOOLCHAIN := "+" + RS_CHECK_TOOLCHAIN
MIN_RUST_VERSION := `grep '^rust-version[[:space:]]*=' Cargo.toml | cut -d '=' -f 2 | xargs`
CPU_COUNT := `./scripts/cpu_count.sh`
CARGO_PROFILE := env("CARGO_PROFILE", "release")
# This is done to avoid forgetting it, we still precise the RUSTFLAGS in the commands to be able to
# copy paste the command in the terminal and change them if required without forgetting the flags
export RUSTFLAGS := env("RUSTFLAGS", "-C target-cpu=native")
AVX512_SUPPORT := env("AVX512_SUPPORT", "OFF")

# Tests
BIG_TESTS_INSTANCE := env("BIG_TESTS_INSTANCE", "FALSE")
FAST_TESTS := env("FAST_TESTS", "FALSE")
BIT_SIZES_SET := env("BIT_SIZES_SET", "ALL")
GEN_KEY_CACHE_MULTI_BIT_ONLY := env("GEN_KEY_CACHE_MULTI_BIT_ONLY", "FALSE")
MULTI_BIT_ONLY := if GEN_KEY_CACHE_MULTI_BIT_ONLY == "TRUE" { "--multi-bit-only" } else { "" }
BACKWARD_COMPAT_DATA_DIR := "utils/tfhe-backward-compat-data"
GPU_CHECK_MEMORY_SCRIPT := "scripts/gpu/check_memory_errors.sh"

# Benchmarks
BENCH_OP_FLAVOR := env("BENCH_OP_FLAVOR", "DEFAULT")
BENCH_TYPE := env("BENCH_TYPE", "latency")
BENCH_PARAM_TYPE := env("BENCH_PARAM_TYPE", "classical")
BENCH_PARAMS_SET := env("BENCH_PARAMS_SET", "default")
PROTOCOL_BENCH_TRANSACTIONS := env("PROTOCOL_BENCH_TRANSACTIONS", "800")

# tfhe-hpu-backend
HPU_CONFIG := "v80"
HPU_SIM_DFLT := "TOKIO_WORKER_THREADS=1 hpu_sim --duration 500_s --timing-mode lt --timescale 1_ns"

# Tool versions used by several domains
CARGO_SEMVER_CHECKS_VERSION := "0.47.0"

# Node major (or any more specific version prefix) to install. CI resolves it to the most recent
# matching release with `just node_latest_version` and exports the result as NODE_VERSION so that
# the Node cache key and every recipe of a job pin that exact release.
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
# environment on purpose, set it on the command line: just PYTHON_VENV=path ...
PYTHON_VENV := "venv"

# Calls just on this justfile from a recipe, for the few recipes that must run another recipe after
# some commands of their own. Prefer recipe dependencies: variables set on the command line are not
# passed to the nested call.
JUST := quote(just_executable()) + " --justfile " + quote(justfile())

import 'just/tooling.just'
import 'just/python.just'
import 'just/checks.just'
import 'just/docs.just'
import 'just/release.just'
import 'just/bench.just'
import 'just/compatibility.just'
import 'just/noise_check.just'
import 'just/fuzz.just'
import 'just/transciphering.just'
import 'just/wasm.just'
import 'just/hpu.just'
import 'just/cpu/clippy.just'
import 'just/cpu/core_crypto.just'
import 'just/cpu/shortint.just'
import 'just/cpu/integer.just'
import 'just/cpu/hlapi.just'
import 'just/cpu/zk.just'
import 'just/cpu/fft_ntt.just'
import 'just/gpu/common.just'
import 'just/gpu/core_crypto.just'
import 'just/gpu/integer.just'
import 'just/gpu/hlapi.just'
import 'just/gpu/zk.just'
