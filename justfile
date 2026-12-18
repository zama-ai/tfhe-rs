# Commands of the repository: `just --list` lists the modules and the recipes of this file,
# `just --list <module>` the recipes of a module.
#
# Recipes live in modules, one per domain: just/<module>.just, which imports the shared settings and
# variables of just/common.just and, for cpu and gpu, one file per layer from just/<module>/. Run
# a recipe with `just <module> <recipe>` (or `just <module>::<recipe>`). This file only holds the
# recipes combining the recipes of several modules: the pre-commit check bundles and the clippy
# bundles. A module cannot depend on the recipes of another one, see just/deps.just.
#
# The benchmarks of each backend are a submodule of the bench module, in just/<backend>/bench.just:
# `just bench gpu <recipe>` (or `just bench::gpu::<recipe>`), `just bench gpu` lists them.
#
# The large modules (cpu, gpu, wasm) group their recipes by kind: check, build, test, doc, setup...,
# `just --list cpu --group test` lists one of them.
#
# Variables read from the environment use env("VAR", default): unlike make, just does not read
# variables from the environment by itself. Set them in the environment, which reaches every module
# and the nested calls to just: `CARGO_PROFILE=devo just cpu test_integer`. A variable without
# env(), such as PYTHON_VENV, is set on the command line with its module path:
# `just checks::PYTHON_VENV=path checks <recipe>`, it then applies to that module only. This file
# defines no variable, so that `just CARGO_PROFILE=devo ...` fails instead of being ignored.

# CPU builds, lints and tests of the tfhe crate and the other workspace crates
[group('backends')]
mod cpu 'just/cpu.just'

# CUDA backend lints, builds, tests and sanitizers
[group('backends')]
mod gpu 'just/gpu.just'

# HPU (FPGA) backend lints and tests
[group('backends')]
mod hpu 'just/hpu.just'

# WASM and JS API builds, nodejs and browser tests
[group('backends')]
mod wasm 'just/wasm.just'

# Formatting, lint and repository checks
[group('quality')]
mod checks 'just/checks.just'

# Rust doc builds and lints, markdown checks
[group('quality')]
mod docs 'just/docs.just'

# Backward and forward compatibility, test vectors, tfhe-rs lints
[group('quality')]
mod compatibility 'just/compatibility.just'

# Noise and pfail check tests
[group('quality')]
mod noise_check 'just/noise_check.just'

# AFL fuzzing of the deserialization harnesses
[group('quality')]
mod fuzz 'just/fuzz.just'

# Benchmarks of every backend (`just bench gpu ...`), their lints and utilities
[group('benchmarks')]
mod bench 'just/bench.just'

# FHE transciphering ciphers and the Trivium and PRINCEv2 apps: lints, tests, benchmarks
[group('benchmarks')]
mod transciphering 'just/transciphering.just'

# Rust toolchains, cargo tools, node and linters
[group('tooling')]
mod tooling 'just/tooling.just'

# Python venvs and requirements lock files
[group('tooling')]
mod python 'just/python.just'

# Release helpers: tasks crate, release status, publish dry run
[group('tooling')]
mod release 'just/release.just'

# List the recipes with their descriptions
[default]
help:
    @{{ quote(just_executable()) }} --justfile {{ quote(justfile()) }} --list

# pcc stands for pre commit checks for CPU compilation
[group('pre-commit')]
pcc: pcc_batch_1 pcc_batch_2 pcc_batch_3 pcc_batch_4 pcc_batch_5 pcc_batch_6 pcc_batch_7

#
# PCC split into several batches to speed-up CI feedback.
# Each batch have roughly the same execution time.
# Durations are given from GitHub Ubuntu large runner with 16 CPU.
#

# duration: 6'10''
[group('pre-commit')]
pcc_batch_1: checks::no_tfhe_typo checks::no_dbg_log checks::check_parameter_export_ok checks::check_fmt checks::check_fmt_toml checks::check_typos docs::lint_doc docs::check_md_docs_are_tested release::check_local_workspace_version release::test_tasks docs::check_intra_md_links docs::check_doc_paths_use_dash compatibility::test_tfhe_lints compatibility::tfhe_lints docs::clippy_rustdoc tooling::check_default_toolchain_msrv

# check_fmt_js: This needs to stay there, CI pipeline rely on this recipe to conditionally install Node
# duration: 6'10'' (shortest one, extend it with further checks)
[group('pre-commit')]
pcc_batch_2: cpu::clippy cpu::clippy_all_targets wasm::check_fmt_js compatibility::clippy_test_vectors compatibility::check_test_vectors wasm::clippy_wasm_par_mq fuzz::clippy_fuzz checks::check_licenses

# duration: 6'50''
[group('pre-commit')]
pcc_batch_3: cpu::clippy_shortint cpu::clippy_integer

# duration: 7'40''
[group('pre-commit')]
pcc_batch_4: cpu::clippy_core wasm::clippy_js_wasm_api cpu::clippy_ws_tests bench::clippy_bench

# duration: 7'20''
[group('pre-commit')]
pcc_batch_5: checks::check_cargo_lock compatibility::clippy_tfhe_lints checks::check_compile_tests compatibility::clippy_backward_compat_data

# duration: 6'32''
[group('pre-commit')]
pcc_batch_6: cpu::clippy_experimental cpu::clippy_c_api release::clippy_tasks cpu::clippy_tfhe_csprng cpu::clippy_zk_pok wasm::clippy_zk_pok_wasm docs::lint_doc_zk_pok docs::lint_doc_experimental transciphering::clippy_trivium cpu::clippy_forward_compat transciphering::clippy_princev2 compatibility::clippy_versionable compatibility::clippy_safe_serialize cpu::clippy_param_dedup bench::clippy_benchmark_spec bench::clippy_benchmark_spec_js bench::clippy_benchmark_parser bench::clippy_data_extractor bench::test_benchmark_utils docs::docs

# duration: 7'50'' (currently PCC execution bottleneck)
[group('pre-commit')]
pcc_batch_7: checks::check_compile_tests_c_api

# pcc stands for pre commit checks, the f stands for fast
[group('pre-commit')]
fpcc: checks::no_tfhe_typo checks::no_dbg_log checks::check_parameter_export_ok checks::check_fmt checks::check_fmt_toml checks::check_typos docs::lint_doc docs::check_md_docs_are_tested release::check_local_workspace_version docs::check_intra_md_links docs::check_doc_paths_use_dash docs::check_main_readme_links

# pcc stands for pre commit checks
[group('pre-commit')]
pcc_fft: checks::check_fmt cpu::lint_doc_fft cpu::clippy_fft

# pcc stands for pre commit checks
[group('pre-commit')]
pcc_ntt: checks::check_fmt cpu::lint_doc_ntt cpu::clippy_ntt

# pcc stands for pre commit checks for GPU compilation
[group('pre-commit')]
pcc_gpu: gpu::check_rust_bindings_did_not_change gpu::clippy_rustdoc_gpu gpu::clippy_gpu gpu::clippy_cuda_backend gpu::clippy_bench_gpu gpu::check_compile_tests_benches_gpu gpu::test_integer_hl_test_gpu_check_warnings release::check_publish_dry_run

# fast version of pre commit checks for GPU compilation
[group('pre-commit')]
pcc_gpu_ci: gpu::check_rust_bindings_did_not_change gpu::clippy_rustdoc_gpu gpu::clippy_gpu gpu::clippy_cuda_backend gpu::clippy_bench_gpu gpu::test_integer_hl_test_gpu_check_warnings release::check_publish_dry_run

# pcc stands for pre commit checks for HPU compilation
[group('pre-commit')]
pcc_hpu: hpu::clippy_hpu hpu::clippy_hpu_backend

# WARNING: This target is not directly run in CI. When adding a subtarget here,
# MAKE SURE TO ALSO ADD IT TO A PCC BATCH ABOVE
# Run all clippy targets
[group('pre-commit')]
clippy_all: docs::clippy_rustdoc cpu::clippy cpu::clippy_shortint cpu::clippy_integer cpu::clippy_all_targets cpu::clippy_c_api wasm::clippy_js_wasm_api release::clippy_tasks cpu::clippy_core cpu::clippy_tfhe_csprng cpu::clippy_experimental cpu::clippy_zk_pok wasm::clippy_zk_pok_wasm transciphering::clippy_trivium transciphering::clippy_princev2 compatibility::clippy_versionable compatibility::clippy_safe_serialize compatibility::clippy_tfhe_lints cpu::clippy_ws_tests bench::clippy_bench cpu::clippy_param_dedup bench::clippy_benchmark_spec bench::clippy_benchmark_spec_js bench::clippy_benchmark_parser bench::clippy_data_extractor compatibility::clippy_test_vectors compatibility::clippy_backward_compat_data wasm::clippy_wasm_par_mq fuzz::clippy_fuzz

# Run main clippy targets
[group('pre-commit')]
clippy_fast: docs::clippy_rustdoc cpu::clippy cpu::clippy_all_targets cpu::clippy_c_api wasm::clippy_js_wasm_api release::clippy_tasks cpu::clippy_core cpu::clippy_tfhe_csprng

# Automatically fix problems that can be fixed
[group('pre-commit')]
conformance: checks::fix_newline checks::fmt wasm::fmt_js checks::fmt_just
