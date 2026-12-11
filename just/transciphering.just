# Transciphering recipes: the FHE ciphers of tfhe/src/transciphering/ciphers/ and the trivium and
# PRINCEv2 apps (lints, tests and benchmarks).

# Recipes run from the repository root, as make does
set working-directory := '..'

import 'common.just'
import 'deps.just'

# Criterion regex selecting which sub-benchmarks to run (default: run all). Examples:
#   just transciphering bench_aes_transciphering key_expansion
#   BENCH_FILTER=keystream_16 just transciphering bench_aes_transciphering
#   just transciphering bench_aes_transciphering 'keystream_(1|16)'
BENCH_FILTER := env("BENCH_FILTER", "")

# Run clippy lints on Trivium app
clippy_trivium: install_rs_check_toolchain
    cd apps/trivium; RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-trivium -- --no-deps -D warnings

# Run clippy lints on PRINCEv2 app
clippy_princev2: install_rs_check_toolchain
    cd apps/princev2; RUSTFLAGS="{{ RUSTFLAGS }}" cargo "{{ CARGO_RS_CHECK_TOOLCHAIN }}" clippy --all-targets \
        -p tfhe-princev2 -- --no-deps -D warnings

# Run all the tests for the transciphering module
test_transciphering:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe -- transciphering::

# Run tests for trivium
test_trivium:
    cd apps/trivium; RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-trivium -- --test-threads=1 trivium::

# Run tests for kreyvium
test_kreyvium:
    cd apps/trivium; RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-trivium -- --test-threads=1 kreyvium::

# Run tests for PRINCEv2
test_princev2:
    cd apps/princev2; RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        -p tfhe-princev2 -- --test-threads=1

# Run benchmarks for trivium on GPU backend
bench_integer_trivium_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-trivium \
    --features=integer,internal-keycache,gpu, -p tfhe-benchmark --profile release_lto_off --

# Run benchmarks for kreyvium on GPU backend
bench_integer_kreyvium_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
    --bench integer-kreyvium \
    --features=integer,internal-keycache,gpu, -p tfhe-benchmark --profile release_lto_off --

# Run unit tests for the FHE AES-128 (CTR) implementation
test_aes_transciphering:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --lib \
        transciphering::ciphers::aes

# Same as above but only the non-FHE tests (plain helpers + skip)
test_aes_transciphering_fast:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --lib \
        "transciphering::ciphers::aes::test::plain_aes"
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --lib \
        "transciphering::ciphers::aes::test::aes_fhe_skip"

# Run unit tests for the FHE Kreyvium implementation
test_kreyvium_transciphering:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --lib \
        transciphering::ciphers::kreyvium

# Same as above but only the non-FHE tests (plain + seek_plain)
test_kreyvium_transciphering_fast:
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --lib \
        "transciphering::ciphers::kreyvium::test::kreyvium_test_plain"
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --lib \
        "transciphering::ciphers::kreyvium::test::kreyvium_plain_encrypt_decrypt_round_trip"
    RUSTFLAGS="{{ RUSTFLAGS }}" cargo test --profile {{ CARGO_PROFILE }} \
        --features=shortint -p tfhe --lib \
        "transciphering::ciphers::kreyvium::test::kreyvium_seek_plain"

#
# Benchmarks
#

# Run criterion benches for the CPU bit-sliced AES-128 transciphering pipeline
bench_aes_transciphering filter=BENCH_FILTER:
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo bench \
        --bench transciphering-aes \
        --features=shortint,internal-keycache \
        -p tfhe-benchmark -- {{ filter }}

# Convenience shortcuts: each sets the filter of the main recipe.

# AES: single CTR block (128 bits) keystream
bench_aes_keystream_1: (bench_aes_transciphering "keystream_1_block")

# AES: 16 CTR blocks keystream
bench_aes_keystream_16: (bench_aes_transciphering "keystream_16_blocks")

# AES: one-time key schedule cost
bench_aes_key_expansion: (bench_aes_transciphering "key_expansion::")

# AES: cold-start (key schedule + 1 CTR block)
bench_aes_key_expansion_plus_1_block: (bench_aes_transciphering "key_expansion_plus_1_block")

# AES: end-to-end transcipher over 16 blocks
bench_aes_transcipher: (bench_aes_transciphering "transcipher_16_blocks")

# Run criterion benches for the CPU Kreyvium transciphering pipeline
bench_kreyvium_transciphering filter=BENCH_FILTER:
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} \
    cargo bench \
        --bench transciphering-kreyvium \
        --features=shortint,internal-keycache \
        -p tfhe-benchmark -- {{ filter }}

# Kreyvium: 1152-step register warmup
bench_kreyvium_warmup: (bench_kreyvium_transciphering "warmup")

# Kreyvium: 64-bit keystream from a warmed state
bench_kreyvium_keystream: (bench_kreyvium_transciphering "keystream_64bits")

# Kreyvium: end-to-end transcipher over 64 bits
bench_kreyvium_transcipher: (bench_kreyvium_transciphering "transcipher_64bits")

# Run criterion benches for the CPU one-time-pad transciphering flow (pad worker, unmask and cold unmask)
bench_otp_transciphering: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
        --bench transciphering-otp \
        --features=integer,internal-keycache \
        -p tfhe-benchmark -- {{ BENCH_FILTER }}

# Run criterion benches for the GPU one-time-pad transciphering flow (pad worker, unmask and cold unmask)
bench_otp_transciphering_gpu: install_rs_check_toolchain
    RUSTFLAGS="{{ RUSTFLAGS }}" __TFHE_RS_BENCH_TYPE={{ BENCH_TYPE }} __TFHE_RS_BENCH_OP_FLAVOR={{ BENCH_OP_FLAVOR }} \
    __TFHE_RS_PARAM_TYPE={{ BENCH_PARAM_TYPE }} \
    cargo {{ CARGO_RS_CHECK_TOOLCHAIN }} bench \
        --bench transciphering-otp \
        --features=integer,gpu,internal-keycache \
        -p tfhe-benchmark --profile release_lto_off -- {{ BENCH_FILTER }}
