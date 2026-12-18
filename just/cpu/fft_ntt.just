# Recipes of the tfhe-fft and tfhe-ntt crates: docs, lints, builds and tests

# wasm32 tools of the wasm module, for the nodejs tests
[private]
install_build_wasm32_target:
    @{{ JUST }} wasm::install_build_wasm32_target

[private]
install_wasm_bindgen_cli:
    @{{ JUST }} wasm::install_wasm_bindgen_cli

#=============================== FFT Section ==================================
# Build rust doc for tfhe-fft
[group('doc')]
doc_fft: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-fft

# Build rust doc tfhe-fft, alias for doc
[group('doc')]
docs_fft: doc_fft

# Build rust doc for tfhe-fft with linting enabled
[group('check')]
lint_doc_fft: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-fft

# Build rust doc for tfhe-fft with linting enabled, alias for lint_doc
[group('check')]
lint_docs_fft: lint_doc_fft

# Run clippy lints on tfhe-fft
[group('check')]
clippy_fft: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --all-features -p tfhe-fft -- --no-deps -D warnings

[group('build')]
build_fft:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft \
        --features=fft128

[group('build')]
build_fft_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft \
        --no-default-features
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-fft \
        --no-default-features \
        --features=fft128

##### Tests #####

[group('test')]
test_fft:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --no-default-features \
        --features=std,fft128

[group('test')]
test_fft_serde:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --features=serde,fft128

[group('test')]
test_fft_experimental_reference:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --features=serde,fft128,experimental-reference-fft64

[group('test')]
test_fft_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --features=avx512,fft128

[group('test')]
test_fft_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --no-default-features \
        --features=fft128

[group('test')]
test_fft_no_std_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-fft \
        --no-default-features \
        --features=avx512,fft128

[group('test')]
test_fft_node_js: install_build_wasm32_target install_wasm_bindgen_cli
    RUSTFLAGS="" cargo test --release \
        --features=serde --target wasm32-unknown-unknown -p tfhe-fft

[group('test')]
test_fft_node_js_ci: check_nvm_installed
    source scripts/activate_node.sh {{ NODE_VERSION }} && \
    {{ JUST }} cpu::test_fft_node_js

[group('test')]
test_fft_all: test_fft test_fft_serde test_fft_avx512 test_fft_no_std test_fft_no_std_avx512 test_fft_node_js_ci

#============================End FFT Section ==================================

#=============================== NTT Section ==================================
# Build rust doc for tfhe-ntt
[group('doc')]
doc_ntt: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-ntt

# Build rust doc tfhe-ntt, alias for doc
[group('doc')]
docs_ntt: doc_ntt

# Build rust doc for tfhe-ntt with linting enabled
[group('check')]
lint_doc_ntt: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-ntt

# Build rust doc for tfhe-ntt with linting enabled, alias for lint_doc
[group('check')]
lint_docs_ntt: lint_doc_ntt

# Run clippy lints on tfhe-ntt
[group('check')]
clippy_ntt: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        --all-features -p tfhe-ntt -- --no-deps -D warnings

[group('build')]
build_ntt:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-ntt

[group('build')]
build_ntt_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo build --release -p tfhe-ntt \
        --no-default-features

##### Tests #####

[group('test')]
test_ntt:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --no-default-features \
        --features=std

[group('test')]
test_ntt_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --features=avx512

[group('test')]
test_ntt_no_std:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --no-default-features

[group('test')]
test_ntt_no_std_avx512:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --release -p tfhe-ntt \
        --no-default-features \
        --features=avx512

[group('test')]
test_ntt_all: test_ntt test_ntt_no_std test_ntt_avx512 test_ntt_no_std_avx512

#============================End NTT Section ==================================
