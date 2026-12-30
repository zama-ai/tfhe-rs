# WASM and JS API benchmarks in nodejs and web browsers. Submodule of the bench module:
# `just bench wasm <recipe>`.

# Recipes run from the repository root, two levels up from this submodule file
set working-directory := '../..'

import '../common.just'
import '../deps.just'

# Browser harness of the wasm module, which runs the benchmarks in the browsers
[private]
run_web_js_api_parallel browser_path driver_path browser_kind server_cmd filter:
    @{{ JUST }} wasm::run_web_js_api_parallel {{ quote(browser_path) }} {{ quote(driver_path) }} {{ quote(browser_kind) }} {{ quote(server_cmd) }} {{ quote(filter) }}

[private]
run_web_js_api_cross_origin browser_path driver_path browser_kind server_cmd filter:
    @{{ JUST }} wasm::run_web_js_api_cross_origin {{ quote(browser_path) }} {{ quote(driver_path) }} {{ quote(browser_kind) }} {{ quote(server_cmd) }} {{ quote(filter) }}

[private]
webdriver_setup_venv:
    @{{ JUST }} wasm::webdriver_setup_venv

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_chrome: (run_web_js_api_parallel (WEB_RUNNER_DIR + "/chrome/chrome-linux64/chrome") (WEB_RUNNER_DIR + "/chrome/chromedriver-linux64/chromedriver") "chrome" "npm run server:multithreaded" "Bench")

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_chrome_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench::wasm::bench_web_js_api_parallel_chrome

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_firefox: (run_web_js_api_parallel (WEB_RUNNER_DIR + "/firefox/firefox/firefox") (WEB_RUNNER_DIR + "/firefox/geckodriver") "firefox" "npm run server:multithreaded" "Bench")

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_firefox_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench::wasm::bench_web_js_api_parallel_firefox

# Cross-origin runs only cover the zk cases.
# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_chrome: (run_web_js_api_cross_origin (WEB_RUNNER_DIR + "/chrome/chrome-linux64/chrome") (WEB_RUNNER_DIR + "/chrome/chromedriver-linux64/chromedriver") "chrome" "npm run server:cross-origin" "ZeroKnowledgeBench")

# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_chrome_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench::wasm::bench_web_js_api_cross_origin_chrome

# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_firefox: (run_web_js_api_cross_origin (WEB_RUNNER_DIR + "/firefox/firefox/firefox") (WEB_RUNNER_DIR + "/firefox/geckodriver") "firefox" "npm run server:cross-origin" "ZeroKnowledgeBench")

# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_firefox_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench::wasm::bench_web_js_api_cross_origin_firefox

# Parse benchmarks performed with WASM web client into a CSV file
parse_wasm_benchmarks: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} run --profile {{ CARGO_PROFILE }} \
    --bin wasm_benchmarks_parser \
    --features=shortint,internal-keycache \
    -p tfhe-benchmark \
    -- wasm_benchmark_results.json
