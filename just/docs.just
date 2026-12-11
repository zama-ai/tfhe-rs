# Documentation: rust doc builds and lints, doctest clippy, markdown checks and links.

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

# Run clippy lints on doctests of tfhe (shortint, integer, zk-pok) and tfhe-experimental
[linux]
[macos]
clippy_rustdoc: install_rs_check_toolchain
    CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
        cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" test --doc \
        --features=shortint,integer,zk-pok,pbs-stats,strings,experimental,experimental-graph \
        -p tfhe -- --nocapture && \
    CARGO_TERM_QUIET=true CLIPPYFLAGS="-D warnings" RUSTDOCFLAGS="--no-run --test-builder ./scripts/clippy_driver.sh -Z unstable-options" \
        cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" test --doc \
        --features=boolean,crt,internal-keycache \
        -p tfhe-experimental -- --nocapture

# Skip the clippy lints on doctests, supported on Linux and macOS only
[windows]
clippy_rustdoc:
    @echo "WARNING: skipped clippy_rustdoc, unsupported OS {{ os() }}"

# Build rust doc
doc: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --features=shortint,integer,strings,gpu,internal-keycache,experimental,zk-pok --no-deps -p tfhe

# Build rust doc alias for doc
docs: doc

# Build rust doc with linting enabled
lint_doc: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --features=shortint,integer,strings,gpu,internal-keycache,experimental,zk-pok -p tfhe --no-deps

# Build rust doc with linting enabled alias for lint_doc
lint_docs: lint_doc

# Build rust doc for tfhe-experimental with linting enabled
lint_doc_experimental: install_rs_check_toolchain
    RUSTDOCFLAGS="-Dwarnings" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --features=boolean,crt,internal-keycache --no-deps -p tfhe-experimental

# Build rust doc for tfhe-zk-pok with linting enabled
lint_doc_zk_pok: install_rs_check_toolchain
    @# Even though we are not in docs.rs, this allows to "just" build the doc
    DOCS_RS=1 \
    RUSTDOCFLAGS="--html-in-header katex-header.html -Dwarnings" \
    cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" doc \
        --all-features --no-deps -p tfhe-zk-pok

# Build rust doc for tfhe-zk-pok with linting enabled, alias for lint_doc_zk_pok
lint_docs_zk_pok: lint_doc_zk_pok

# Format the documentation latex equations to avoid broken rendering.
format_doc_latex:
    RUSTFLAGS="" cargo xtask format-latex-doc
    @{{ JUST }} checks::fmt
    @printf "\n===============================\n\n"
    @printf "Please manually inspect changes made by format_latex_doc, rustfmt can break equations \
    if the line length is exceeded\n"
    @printf "\n===============================\n"

# Checks that the rust codeblocks in our .md files are tested
check_md_docs_are_tested:
    RUSTFLAGS="" cargo xtask check-tfhe-docs-are-tested

# Checks broken internal links in Markdown docs
check_intra_md_links: install_mlc
    mlc --offline --match-file-extension tfhe/docs

# Checks all broken links in Markdown docs
check_md_links: install_mlc
    mlc --match-file-extension tfhe/docs

# Check main README links
check_main_readme_links: install_mlc
    mlc README.md

# Check paths use "-" instead of "_" in docs for gitbook compatibility
check_doc_paths_use_dash: setup_python_venv
    {{ PYTHON_VENV }}/bin/python ./scripts/check_doc_paths_use_dash.py

# Print parameters used in doc benchmarks
print_doc_bench_parameters:
    RUSTFLAGS="" cargo run --example print_doc_bench_parameters \
    --features=shortint,internal-keycache -p tfhe
