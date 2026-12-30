# Benchmarks: one submodule per backend (`just bench gpu <recipe>`), and the lints and utilities of
# the benchmarks (parsers, data extractor, venvs).

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

# CPU benchmarks and key and ciphertext size measurements
[group('backends')]
mod cpu 'cpu/bench.just'

# CUDA backend benchmarks
[group('backends')]
mod gpu 'gpu/bench.just'

# HPU benchmarks
[group('backends')]
mod hpu 'hpu/bench.just'

# WASM and JS API benchmarks in nodejs and web browsers
[group('backends')]
mod wasm 'wasm/bench.just'

PARSE_INTEGER_BENCH_CSV_FILE := env("PARSE_INTEGER_BENCH_CSV_FILE", "tfhe_rs_integer_benches.csv")

BENCH_CUSTOM_COMMAND := ""

DATA_EXTRACTOR_VENV := "venv_data_extractor"

PERF_REGRESSION_VENV := "venv_perf_regression"

SLAB_SEND_DATA_VENV := "venv_slab_send_data"

# Run clippy lints on tfhe-benchmark
[group('check')]
clippy_bench: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=boolean,shortint,integer,internal-keycache,pbs-stats,zk-pok \
        -p tfhe-benchmark -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=shortint,internal-keycache \
        -p tfhe-benchmark -- --no-deps -D warnings
    @# For experimental core-crypto PBS
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --features=experimental \
        -p tfhe-benchmark -- --no-deps -D warnings

# Run benchmarks with a user-defined command
[group('run')]
bench_custom: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench -p tfhe-benchmark {{ BENCH_CUSTOM_COMMAND }}

#
# Utility tools
#

# Run python parser to output a csv containing integer benches data
[group('utils')]
parse_integer_benches: setup_python_venv
    {{ PYTHON_VENV }}/bin/python ./ci/parse_integer_benches_to_csv.py \
        --criterion-dir target/criterion \
        --output-file "{{ PARSE_INTEGER_BENCH_CSV_FILE }}"

# Gather all crypto parameters into a file with a Sage readable format.
[group('utils')]
write_params_to_file: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} run \
    --example write_params_to_file --features=shortint,integer,hpu,internal-keycache,experimental -p tfhe

# Run clippy lints on benchmark_spec
[group('check')]
clippy_benchmark_spec: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p benchmark_spec -- --no-deps -D warnings

# Run clippy lints on benchmark-spec-js
[group('check')]
clippy_benchmark_spec_js: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p benchmark-spec-js -- --no-deps -D warnings

# Run clippy lints on tfhe-benchmark-parser
[group('check')]
clippy_benchmark_parser: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-benchmark-parser -- --no-deps -D warnings

# Create venv with the python requirements of the data extractor
[group('utils')]
data_extractor_setup_venv:
    ./scripts/python_venv.sh create-with-requirements {{ DATA_EXTRACTOR_VENV }} ci/data_extractor_requirements.txt

# Create venv with the python requirements of the performance regression checks, data extractor included
[group('utils')]
perf_regression_setup_venv:
    ./scripts/python_venv.sh create-with-requirements {{ PERF_REGRESSION_VENV }} ci/perf_regression_requirements.txt ci/data_extractor_requirements.txt

# Create venv with the python requirements of the slab data sender script
[group('utils')]
slab_send_data_setup_venv:
    ./scripts/python_venv.sh create-with-requirements {{ SLAB_SEND_DATA_VENV }} ci/slab_send_data_requirements.txt

# Run clippy lints on tfhe-data-extractor
[group('check')]
clippy_data_extractor: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-data-extractor -- --no-deps -D warnings

# No database needed, the extractor's profile test reads ci/regression.toml.
# Run tests for benchmark_spec, the browser ids, the bench parser and the data extractor
[group('check')]
test_benchmark_utils:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" test --profile {{ CARGO_PROFILE }} \
        --all-targets -p benchmark_spec -p benchmark-spec-js -p tfhe-benchmark-parser \
        -p tfhe-data-extractor
