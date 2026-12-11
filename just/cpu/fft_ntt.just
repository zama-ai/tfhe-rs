# Recipes of the tfhe-fft and tfhe-ntt crates: docs, lints, builds, tests and benchmarks

#=============================== FFT Section ==================================
# Build rust doc for tfhe-fft
doc_fft: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-fft

# Build rust doc tfhe-fft, alias for doc
docs_fft: doc_fft

# Build rust doc for tfhe-fft with linting enabled
lint_doc_fft: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-fft

# Build rust doc for tfhe-fft with linting enabled, alias for lint_doc
lint_docs_fft: lint_doc_fft

# Run clippy lints on tfhe-fft
clippy_fft: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --all-features -p tfhe-fft -- --no-deps -D warnings

# pcc stands for pre commit checks
pcc_fft: check_fmt lint_doc_fft clippy_fft

build_fft:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft \
        --features=fft128

build_fft_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft \
        --no-default-features
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft \
        --no-default-features \
        --features=fft128

##### Tests #####

test_fft:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --no-default-features \
        --features=std,fft128

test_fft_serde:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --features=serde,fft128

test_fft_experimental_reference:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --features=serde,fft128,experimental-reference-fft64

test_fft_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --features=avx512,fft128

test_fft_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --no-default-features \
        --features=fft128

test_fft_no_std_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --no-default-features \
        --features=avx512,fft128

test_fft_node_js: install_build_wasm32_target install_wasm_bindgen_cli
    RUSTFLAGS="" cargo test --release \
        --features=serde --target wasm32-unknown-unknown -p tfhe-fft

test_fft_node_js_ci: check_nvm_installed
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} test_fft_node_js

test_fft_all: test_fft test_fft_serde test_fft_avx512 test_fft_no_std test_fft_no_std_avx512 test_fft_node_js_ci

##### Bench #####

# Run FFT benchmarks
bench_fft: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" bench --bench fft -p tfhe-fft \
        --features=serde \
        --features=avx512 \
        --features=fft128
#============================End FFT Section ==================================

#=============================== NTT Section ==================================
# Build rust doc for tfhe-ntt
doc_ntt: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-ntt

# Build rust doc tfhe-ntt, alias for doc
docs_ntt: doc_ntt

# Build rust doc for tfhe-ntt with linting enabled
lint_doc_ntt: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-ntt

# Build rust doc for tfhe-ntt with linting enabled, alias for lint_doc
lint_docs_ntt: lint_doc_ntt

# Run clippy lints on tfhe-ntt
clippy_ntt: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --all-features -p tfhe-ntt -- --no-deps -D warnings

# pcc stands for pre commit checks
pcc_ntt: check_fmt lint_doc_ntt clippy_ntt

build_ntt:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-ntt

build_ntt_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-ntt \
        --no-default-features

##### Tests #####

test_ntt:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --no-default-features \
        --features=std

test_ntt_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --features=avx512

test_ntt_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --no-default-features

test_ntt_no_std_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --no-default-features \
        --features=avx512

test_ntt_all: test_ntt test_ntt_no_std test_ntt_avx512 test_ntt_no_std_avx512

##### Bench #####

# Run NTT benchmarks
bench_ntt: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" bench --bench ntt -p tfhe-ntt

#============================End NTT Section ==================================
