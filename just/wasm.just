# WASM: wasm32 toolchain, JS/wasm API builds, nodejs and web browser tests and benchmarks, wasm-par-mq
# tests.

WASM_RUSTFLAGS := ""
WASM_PACK_VERSION := "0.15.0"
WASM_BINDGEN_VERSION := `cargo tree --target wasm32-unknown-unknown -e all --prefix none | grep "wasm-bindgen v" | head -n 1 | cut -d 'v' -f2`
WEB_RUNNER_DIR := "web-test-runner"
WEB_SERVER_DIR := "tfhe/web_wasm_parallel_tests"
WASM_PAR_MQ_TEST_DIR := "utils/wasm-par-mq/web_tests"
WEB_CLIENT_OUT_DIR := env("WEB_CLIENT_OUT_DIR", "pkg")

# Extra RUSTFLAGS required for the parallel (multi-threaded) wasm build.
# See https://github.com/rust-lang/rust/pull/147225 and https://github.com/rust-lang/rust/pull/156174
WASM_PARALLEL_RUSTFLAGS := ("-C target-feature=+atomics,+bulk-memory" + " -Clink-arg=--shared-memory" + " -Clink-arg=--max-memory=1073741824" + " -Clink-arg=--import-memory" + " -Clink-arg=--export=__heap_base" + " -Clink-arg=--export=__wasm_init_tls" + " -Clink-arg=--export=__tls_size" + " -Clink-arg=--export=__tls_align" + " -Clink-arg=--export=__tls_base")

WEBDRIVER_VENV := "venv_webdriver"

# Install the wasm32 toolchain used for builds
install_build_wasm32_target:
    rustup target add wasm32-unknown-unknown || \
    ( echo "Unable to install wasm32-unknown-unknown target toolchain, check your rustup installation. \
    Rustup can be downloaded at https://rustup.rs/" && exit 1 )

# Install the wasm32 toolchain used for checks
install_check_wasm32_target:
    rustup target add wasm32-unknown-unknown --toolchain "{{ RS_CHECK_TOOLCHAIN }}" || \
    ( echo "Unable to install wasm32-unknown-unknown target toolchain, check your rustup installation. \
    Rustup can be downloaded at https://rustup.rs/" && exit 1 )

# Install wasm-bindgen-cli to get access to the test runner
install_wasm_bindgen_cli:
    cargo install --locked wasm-bindgen-cli --version "{{ WASM_BINDGEN_VERSION }}"

# Install wasm-pack to build JS packages
install_wasm_pack:
    @wasm-pack --version | grep "{{ WASM_PACK_VERSION }}" > /dev/null 2>&1 || \
    cargo install --locked wasm-pack@{{ WASM_PACK_VERSION }} || \
    ( echo "Unable to install cargo wasm-pack, unknown error." && exit 1 )

# Format javascript code
fmt_js: check_nvm_installed
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    make -C tfhe/web_wasm_parallel_tests fmt && \
    make -C tfhe/js_on_wasm_tests fmt && \
    make -C utils/wasm-par-mq fmt

# Check javascript code format
check_fmt_js: check_nvm_installed
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    make -C tfhe/web_wasm_parallel_tests check_fmt && \
    make -C tfhe/js_on_wasm_tests check_fmt && \
    make -C utils/wasm-par-mq check_fmt

# Run clippy lints enabling the shortint, integer and the js wasm API
clippy_js_wasm_api: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=integer-js-wasm-api \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=integer-js-wasm-api,zk-pok \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=integer-js-wasm-api,zk-pok,parallel-wasm-api \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=integer-js-wasm-api,zk-pok,cross-origin-wasm-api \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=shortint-js-wasm-api \
        -p tfhe -- --no-deps -D warnings
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --features=integer-client-js-wasm-api,zk-pok \
        -p tfhe -- --no-deps -D warnings

# Run clippy lints on tfhe-zk-pok for wasm32 target
clippy_zk_pok_wasm: install_rs_check_toolchain install_check_wasm32_target
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --target wasm32-unknown-unknown \
        -p tfhe-zk-pok -- --no-deps -D warnings
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy \
        --target wasm32-unknown-unknown \
        -p tfhe-zk-pok --features cross-origin-wasm -- --no-deps -D warnings

# Run clippy lints on wasm-par-mq and its examples
clippy_wasm_par_mq: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets --all-features \
        -p wasm-par-mq -p wasm-par-mq-web-tests -p wasm-par-mq-example-msm -- --no-deps -D warnings

test_zk_wasm_x86_compat_ci: check_nvm_installed
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_zk_wasm_x86_compat

# Check compatibility between wasm and x86_64 proofs
test_zk_wasm_x86_compat: build_node_js_api_client
    cd tfhe/tests/zk_wasm_x86_test && npm ci
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe --test zk_wasm_x86_test --features=integer,zk-pok

test_transciphering_wasm_x86_compat_ci: check_nvm_installed
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_transciphering_wasm_x86_compat

# Check compatibility between wasm and x86_64 one-time-pad transciphering
test_transciphering_wasm_x86_compat: build_node_js_api
    cd tfhe/tests/transciphering_wasm_x86_test && npm ci
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe --test transciphering_wasm_x86_test --features=integer

# Run the Rust unit tests of the js on wasm API
test_rust_wasm_api:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=integer-js-wasm-api,zk-pok -p tfhe \
        --lib -- js_on_wasm_api::

# Run tests for the nodejs on wasm API
test_nodejs_wasm_api: build_node_js_api
    cd tfhe/js_on_wasm_tests && npm ci && npm run test

# Run tests for the nodejs on wasm API
test_nodejs_wasm_api_ci: build_node_js_api
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_nodejs_wasm_api

# Build the wasm-par-mq test WASM package
build_wasm_par_mq_tests: install_wasm_pack
    cd {{ WASM_PAR_MQ_TEST_DIR }} && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" wasm-pack build --target=web --out-dir pkg && \
    find pkg/snippets -type f -iname worker_helpers.js -exec sed -i 's|import("../../..")|import("../../../wasm_par_mq_web_tests.js")|g' {} \;

# This is an internal target, not meant to be called on its own.
run_wasm_par_mq_tests browser_path driver_path browser_kind: build_wasm_par_mq_tests webdriver_setup_venv
    cd {{ WASM_PAR_MQ_TEST_DIR }} && npm ci && npm run build
    {{ WEBDRIVER_VENV }}/bin/python ci/webdriver.py \
    --browser-path "{{ browser_path }}" \
    --driver-path "{{ driver_path }}" \
    --browser-kind {{ browser_kind }} \
    --server-cmd "npm run server" \
    --server-workdir "{{ WASM_PAR_MQ_TEST_DIR }}" \
    --index-path "{{ WASM_PAR_MQ_TEST_DIR }}/index.html" \
    --id-pattern Test

# Run wasm-par-mq tests on Chrome
test_wasm_par_mq_chrome: (run_wasm_par_mq_tests (WEB_RUNNER_DIR + "/chrome/chrome-linux64/chrome") (WEB_RUNNER_DIR + "/chrome/chromedriver-linux64/chromedriver") "chrome")

# Run wasm-par-mq tests on Chrome in CI
test_wasm_par_mq_chrome_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_wasm_par_mq_chrome

# Run wasm-par-mq tests on Firefox
test_wasm_par_mq_firefox: (run_wasm_par_mq_tests (WEB_RUNNER_DIR + "/firefox/firefox/firefox") (WEB_RUNNER_DIR + "/firefox/geckodriver") "firefox")

# Run wasm-par-mq tests on Firefox in CI
test_wasm_par_mq_firefox_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_wasm_par_mq_firefox

# Build the js API targeting the web browser, in sequential or cross origin parallelism modes.
build_web_js_api: install_wasm_pack
    cd tfhe && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" wasm-pack build --release --target=web \
        -- --features=integer-js-wasm-api,zk-pok,cross-origin-wasm-api && \
    find pkg/snippets -type f -iname worker_helpers.js -exec sed -i 's|import("../../..")|import("../../../tfhe.js")|g' {} \;
    cp utils/wasm-par-mq/js/coordinator.js tfhe/pkg/
    jq '.files += ["snippets"]' tfhe/pkg/package.json > tmp_pkg.json && mv -f tmp_pkg.json tfhe/pkg/package.json

# parallel wasm requires specific build options, see https://github.com/rust-lang/rust/pull/147225
# Build the js API targeting the web browser with parallelism support
build_web_js_api_parallel: install_rs_check_toolchain install_wasm_pack install_wasm_bindgen_cli
    cd tfhe && \
    rustup component add rust-src --toolchain {{ RS_CHECK_TOOLCHAIN }} && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }} {{ WASM_PARALLEL_RUSTFLAGS }}" \
        rustup run {{ RS_CHECK_TOOLCHAIN }} wasm-pack build --release --target=web \
        -- --features=integer-js-wasm-api,parallel-wasm-api,zk-pok \
        -Z build-std=panic_abort,std && \
    find pkg/snippets -type f -iname workerHelpers.js -exec sed -i "s|const pkg = await import('..\/..\/..');|const pkg = await import('..\/..\/..\/tfhe.js');|" {} \;
    jq '.files += ["snippets"]' tfhe/pkg/package.json > tmp_pkg.json && mv -f tmp_pkg.json tfhe/pkg/package.json

# Build the benchmark id builders used by the web bench harness
build_benchmark_spec_js: install_wasm_pack
    cd utils/benchmark-spec-js && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" wasm-pack build --release --target=web

# Build the js API targeting nodejs
build_node_js_api: install_wasm_pack
    cd tfhe && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" wasm-pack build --release --target=nodejs \
        -- --features=integer-js-wasm-api,zk-pok

# Build the client js API targeting nodejs (compact encryption + ZK proofs only)
build_node_js_api_client: install_wasm_pack
    cd tfhe && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" wasm-pack build --release --target=nodejs \
        -- --no-default-features \
        --features=integer-client-js-wasm-api,zk-pok

# Build the client js API (compact encryption + ZK proofs only), in sequential or cross origin parallelism modes.
build_web_js_api_client: install_wasm_pack
    cd tfhe && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }}" wasm-pack build --release --target=web \
        --out-dir {{ WEB_CLIENT_OUT_DIR }} \
        -- --no-default-features \
        --features=integer-client-js-wasm-api,zk-pok,cross-origin-wasm-api && \
    find {{ WEB_CLIENT_OUT_DIR }}/snippets -type f -iname worker_helpers.js -exec sed -i 's|import("../../..")|import("../../../tfhe.js")|g' {} \;
    cp utils/wasm-par-mq/js/coordinator.js tfhe/{{ WEB_CLIENT_OUT_DIR }}/
    jq '.files += ["snippets"]' tfhe/{{ WEB_CLIENT_OUT_DIR }}/package.json > tmp_pkg.json && mv -f tmp_pkg.json tfhe/{{ WEB_CLIENT_OUT_DIR }}/package.json

# parallel wasm requires specific build options, see https://github.com/rust-lang/rust/pull/147225
# Build the client js API with parallelism support
build_web_js_api_parallel_client: install_rs_check_toolchain install_wasm_pack install_wasm_bindgen_cli
    cd tfhe && \
    rustup component add rust-src --toolchain {{ RS_CHECK_TOOLCHAIN }} && \
    RUSTFLAGS="{{ WASM_RUSTFLAGS }} {{ WASM_PARALLEL_RUSTFLAGS }}" \
        rustup run {{ RS_CHECK_TOOLCHAIN }} wasm-pack build --release --target=web \
        --out-dir {{ WEB_CLIENT_OUT_DIR }} \
        -- --no-default-features \
        --features=integer-client-js-wasm-api,zk-pok,parallel-wasm-api \
        -Z build-std=panic_abort,std && \
    find {{ WEB_CLIENT_OUT_DIR }}/snippets -type f -iname workerHelpers.js -exec sed -i "s|const pkg = await import('..\/..\/..');|const pkg = await import('..\/..\/..\/tfhe.js');|" {} \;
    jq '.files += ["snippets"]' tfhe/{{ WEB_CLIENT_OUT_DIR }}/package.json > tmp_pkg.json && mv -f tmp_pkg.json tfhe/{{ WEB_CLIENT_OUT_DIR }}/package.json

# Create venv with the python requirements of the webdriver running the wasm tests
webdriver_setup_venv:
    ./scripts/python_venv.sh create-with-requirements {{ WEBDRIVER_VENV }} ci/webdriver_requirements.txt

# This is an internal target, not meant to be called on its own.
install_web_resource url checksum dest filename decompress_cmd:
    wget -P "{{ dest }}" "{{ url }}"
    @cd "{{ dest }}" && \
    echo "{{ checksum }} {{ filename }}" > checksum && \
    sha256sum -c checksum && \
    rm checksum && \
    {{ decompress_cmd }} "{{ filename }}"

# Install Chrome browser for Linux
install_chrome_browser: (install_web_resource "https://storage.googleapis.com/chrome-for-testing-public/130.0.6723.69/linux64/chrome-linux64.zip" "f789d53911a50cfa4a2bc1f09cde57567247f52515436d92b1aa9de93c2787d0" (WEB_RUNNER_DIR + "/chrome") "chrome-linux64.zip" "unzip")

# Install Chrome web driver for Linux
install_chrome_web_driver: (install_web_resource "https://storage.googleapis.com/chrome-for-testing-public/130.0.6723.69/linux64/chromedriver-linux64.zip" "90fe8dedf33eefe4b72704f626fa9f5834427c042235cfeb4251f18c9f0336ea" (WEB_RUNNER_DIR + "/chrome") "chromedriver-linux64.zip" "unzip")

# Install firefox browser for Linux
install_firefox_browser: (install_web_resource "https://download-installer.cdn.mozilla.net/pub/firefox/releases/147.0/linux-x86_64/en-US/firefox-147.0.tar.xz" "f055b9c0d7346a10d22edc7f10e08679af2ea495367381ab2be9cab3ec6add97" (WEB_RUNNER_DIR + "/firefox") "firefox-147.0.tar.xz" "tar -xvf")

# Install firefox web driver for Linux
install_firefox_web_driver: (install_web_resource "https://github.com/mozilla/geckodriver/releases/download/v0.36.0/geckodriver-v0.36.0-linux64.tar.gz" "0bde38707eb0a686a20c6bd50f4adcc7d60d4f73c60eb83ee9e0db8f65823e04" (WEB_RUNNER_DIR + "/firefox") "geckodriver-v0.36.0-linux64.tar.gz" "tar -xvf")

# This is an internal target, not meant to be called on its own.
run_web_js_api_parallel browser_path driver_path browser_kind server_cmd filter: build_web_js_api_parallel build_benchmark_spec_js webdriver_setup_venv
    cd {{ WEB_SERVER_DIR }} && npm ci && npm run build
    {{ WEBDRIVER_VENV }}/bin/python ci/webdriver.py \
    --browser-path "{{ browser_path }}" \
    --driver-path "{{ driver_path }}" \
    --browser-kind {{ browser_kind }} \
    --server-cmd "{{ server_cmd }}" \
    --server-workdir "{{ WEB_SERVER_DIR }}" \
    --id-pattern {{ filter }} \
    --id-exclude-pattern asyncMainThread

# This is an internal target, not meant to be called on its own.
run_web_js_api_cross_origin browser_path driver_path browser_kind server_cmd filter: build_web_js_api build_benchmark_spec_js webdriver_setup_venv
    cd {{ WEB_SERVER_DIR }} && npm ci && npm run build
    {{ WEBDRIVER_VENV }}/bin/python ci/webdriver.py \
    --browser-path "{{ browser_path }}" \
    --driver-path "{{ driver_path }}" \
    --browser-kind  {{ browser_kind }} \
    --server-cmd "{{ server_cmd }}" \
    --server-workdir "{{ WEB_SERVER_DIR }}" \
    --id-pattern {{ filter }}

# Run tests for the web wasm api on Chrome
test_web_js_api_parallel_chrome: (run_web_js_api_parallel (WEB_RUNNER_DIR + "/chrome/chrome-linux64/chrome") (WEB_RUNNER_DIR + "/chrome/chromedriver-linux64/chromedriver") "chrome" "npm run server:multithreaded" "Test")

# Run tests for the web wasm api on Chrome
test_web_js_api_parallel_chrome_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_web_js_api_parallel_chrome

# Run tests for the web wasm api on Firefox
test_web_js_api_parallel_firefox: (run_web_js_api_parallel (WEB_RUNNER_DIR + "/firefox/firefox/firefox") (WEB_RUNNER_DIR + "/firefox/geckodriver") "firefox" "npm run server:multithreaded" "Test")

# Run tests for the web wasm api on Firefox
test_web_js_api_parallel_firefox_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_web_js_api_parallel_firefox

# Cross-origin runs only cover the zk cases.
# Run tests for the web wasm api in cross-origin mode on Chrome
test_web_js_api_cross_origin_chrome: (run_web_js_api_cross_origin (WEB_RUNNER_DIR + "/chrome/chrome-linux64/chrome") (WEB_RUNNER_DIR + "/chrome/chromedriver-linux64/chromedriver") "chrome" "npm run server:cross-origin" "ZeroKnowledgeTest")

# Run tests for the web wasm api in cross-origin mode on Chrome
test_web_js_api_cross_origin_chrome_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_web_js_api_cross_origin_chrome

# Run tests for the web wasm api in cross-origin mode on Firefox
test_web_js_api_cross_origin_firefox: (run_web_js_api_cross_origin (WEB_RUNNER_DIR + "/firefox/firefox/firefox") (WEB_RUNNER_DIR + "/firefox/geckodriver") "firefox" "npm run server:cross-origin" "ZeroKnowledgeTest")

# Run tests for the web wasm api in cross-origin mode on Firefox
test_web_js_api_cross_origin_firefox_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_web_js_api_cross_origin_firefox

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_chrome: (run_web_js_api_parallel (WEB_RUNNER_DIR + "/chrome/chrome-linux64/chrome") (WEB_RUNNER_DIR + "/chrome/chromedriver-linux64/chromedriver") "chrome" "npm run server:multithreaded" "Bench")

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_chrome_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench_web_js_api_parallel_chrome

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_firefox: (run_web_js_api_parallel (WEB_RUNNER_DIR + "/firefox/firefox/firefox") (WEB_RUNNER_DIR + "/firefox/geckodriver") "firefox" "npm run server:multithreaded" "Bench")

# Run benchmarks for the web wasm api
bench_web_js_api_parallel_firefox_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench_web_js_api_parallel_firefox

# Cross-origin runs only cover the zk cases.
# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_chrome: (run_web_js_api_cross_origin (WEB_RUNNER_DIR + "/chrome/chrome-linux64/chrome") (WEB_RUNNER_DIR + "/chrome/chromedriver-linux64/chromedriver") "chrome" "npm run server:cross-origin" "ZeroKnowledgeBench")

# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_chrome_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench_web_js_api_cross_origin_chrome

# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_firefox: (run_web_js_api_cross_origin (WEB_RUNNER_DIR + "/firefox/firefox/firefox") (WEB_RUNNER_DIR + "/firefox/geckodriver") "firefox" "npm run server:cross-origin" "ZeroKnowledgeBench")

# Run benchmarks for the web wasm api without cross-origin isolation
bench_web_js_api_cross_origin_firefox_ci: webdriver_setup_venv
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} bench_web_js_api_cross_origin_firefox

# Parse benchmarks performed with WASM web client into a CSV file
parse_wasm_benchmarks: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} run --profile {{ CARGO_PROFILE }} \
    --bin wasm_benchmarks_parser \
    --features=shortint,internal-keycache \
    -p tfhe-benchmark \
    -- wasm_benchmark_results.json
