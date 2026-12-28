#!/usr/bin/env bash

set -e

function usage() {
    echo "$0: integer test runner"
    echo
    echo "--help                    Print this message"
    echo "--rust-toolchain          The toolchain to run the tests with default: stable"
    echo "--experimental            Run tests requiring the experimental GPU features (multi-bit PBS + transciphering), gpu backend only, default off"
    echo "--unsigned-only           Run only unsigned integer tests, by default both signed and unsigned tests are run"
    echo "--signed-only             Run only signed integer tests, by default both signed and unsigned tests are run"
    echo "--fast-tests              Run integer set but skip a subset of longer tests"
    echo "--long-tests              Run only long run integer tests"
    echo "--all-but-noise           Run every integer test except the noise tests (gpu backend only)"
    echo "--cargo-profile           The cargo profile used to build tests"
    echo "--backend                 Backend to use with tfhe-rs"
    echo "--avx512-support          Set to ON to enable avx512"
    echo "--tfhe-package            The package spec like tfhe@0.4.2, default=tfhe"
    echo
}

RUST_TOOLCHAIN=""
experimental_argument=
sign_argument=
fast_tests_argument=
long_tests_argument=
all_but_noise_argument=
no_big_params_argument_gpu=
tier_arguments=()
cargo_profile="release"
backend="cpu"
gpu_feature=""
avx512_feature=""
tfhe_package="tfhe"

while [ -n "$1" ]
do
    case "$1" in
        "--help" | "-h" )
            usage
            exit 0
            ;;

        "--rust-toolchain" )
            shift
            RUST_TOOLCHAIN="$1"
            ;;

        "--experimental" )
            experimental_argument=--experimental
            ;;

        "--unsigned-only" )
            sign_argument=--unsigned-only
            ;;

        "--signed-only" )
            sign_argument=--signed-only
            ;;

        "--all-but-noise" )
            all_but_noise_argument=--all-but-noise
            ;;

        "--cargo-profile" )
            shift
            cargo_profile="$1"
            ;;

        "--backend" )
            shift
            backend="$1"
            ;;

        "--gpufeature" )
            shift
            gpu_feature="$1"
            ;;

        "--avx512-support" )
            shift
            if [[ "$1" == "ON" ]]; then
                avx512_feature=avx512
            fi
            ;;

        "--tfhe-package" )
            shift
            tfhe_package="$1"
            ;;

        *)
            echo "Unknown param : $1"
            exit 1
            ;;
    esac
   shift
done

if [[ "${RUST_TOOLCHAIN::1}" != "+" ]]; then
    RUST_TOOLCHAIN=${RUST_TOOLCHAIN:+"+${RUST_TOOLCHAIN}"}
fi

if [[ "${FAST_TESTS}" == TRUE ]]; then
    fast_tests_argument=--fast-tests
fi

if [[ "${LONG_TESTS}" == TRUE ]]; then
    long_tests_argument=--long-tests
fi

if [[ "${NO_BIG_PARAMS_GPU}" == TRUE ]]; then
    no_big_params_argument_gpu=--no-big-params-gpu
fi

# Comma separated parameter tiers of the CPU tests, e.g. TIERS=0 or TIERS=1,2
TIERS="${TIERS// /}"
# The CPU tests are selected by tier, tier 0 (prod params) when none is given.
# The long run tests are not part of the tiers
if [[ "${backend}" == "cpu" && -z "${TIERS}" && "${LONG_TESTS}" != TRUE ]]; then
    TIERS=0
fi
for tier in ${TIERS//,/ }; do
    tier_arguments+=(--tier "${tier}")
done

if [[ "${backend}" == "gpu" && -z "${gpu_feature}" ]]; then
    if [[ -n "${experimental_argument}" ]]; then
        # Every experimental GPU feature implies gpu. gpu-experimental-pbs is required to
        # compile multi-bit PBS code; gpu-experimental-transciphering is required to
        # compile the AES, Prince, Trivium and Kreyvium primitives; gpu-experimental-ops
        # is required to compile Goldschmidt division, fixed-point mul-add, kv_store,
        # bitonic shuffle, encrypted/encrypted div_rem and the non-contains vector-find
        # kernels (and their tests).
        gpu_feature="gpu-experimental-pbs,gpu-experimental-transciphering,gpu-experimental-ops"
    else
        gpu_feature="gpu"
    fi
fi

CURR_DIR="$(dirname "$0")"

# TODO autodetect/have a finer CPU count depending on memory
num_cpu_threads="$("${CURR_DIR}"/cpu_count.sh)"

if uname -a | grep "arm64"; then
    if [[ $(uname) == "Darwin" ]]; then
        # Keys are 4.7 gigs at max, CI M1 macs only has 8 gigs of RAM
        small_instance_n_threads=1
    fi
else
    # Keys are 4.7 gigs at max, test machine has 32 gigs of RAM
    small_instance_n_threads=6
fi

if [[ "${BIG_TESTS_INSTANCE}" == TRUE ]]; then
    test_threads="$((num_cpu_threads * 1 / 4))"
    doctest_threads="${num_cpu_threads}"
else
    test_threads="${small_instance_n_threads}"
    doctest_threads="${num_cpu_threads}"
fi

# Override test-threads number to avoid Out-of-memory issues on GPU instances
if [[ "${backend}" == "gpu" ]]; then
    if [[ "${BIG_TESTS_INSTANCE}" == TRUE ]]; then
        test_threads=8
        doctest_threads=8
    else
        test_threads=4
        doctest_threads=4
    fi
fi

# Allow overriding test threads from environment
if [[ -n "${TEST_THREADS}" ]]; then
    test_threads="${TEST_THREADS}"
fi

if [[ -n "${DOCTEST_THREADS}" ]]; then
    doctest_threads="${DOCTEST_THREADS}"
fi

filter_expression=$(/usr/bin/python3 scripts/test_filtering.py --layer integer --backend "${backend}" ${fast_tests_argument:+$fast_tests_argument} ${long_tests_argument:+$long_tests_argument} ${all_but_noise_argument:+$all_but_noise_argument} ${no_big_params_argument_gpu:+$no_big_params_argument_gpu} ${experimental_argument:+--multi-bit} ${sign_argument:+$sign_argument} "${tier_arguments[@]}")

if [[ "${FAST_TESTS}" == "TRUE" ]]; then
    echo "Running 'fast' test set"
fi

if [[ "${LONG_TESTS}" == "TRUE" ]]; then
    echo "Running 'long run' test set"
fi

if [[ -n "${TIERS}" ]]; then
    echo "Running tier(s) ${TIERS} test set, with the ${TFHE_RS_TEST_PROFILE:-cpu_baseline} test profile"

    # Run the check that checks that no CPU integer test is left behind (not run)
    # due to bad filtering
    #
    # Use the same arguments as the real run to only build the binary once
    test_list=$(cargo ${RUST_TOOLCHAIN:+"$RUST_TOOLCHAIN"} nextest list \
        --tests \
        --cargo-profile "${cargo_profile}" \
        --package "${tfhe_package}" \
        --no-default-features \
        --features=integer,internal-keycache,zk-pok,experimental,"${avx512_feature}","${gpu_feature}" \
        --message-format json)
    /usr/bin/python3 scripts/test_filtering.py --layer integer --backend "${backend}" --check <<< "${test_list}"
fi

echo "${filter_expression}"

cargo ${RUST_TOOLCHAIN:+"$RUST_TOOLCHAIN"} nextest run \
    --tests \
    --cargo-profile "${cargo_profile}" \
    --package "${tfhe_package}" \
    --profile ci \
    --no-default-features \
    --features=integer,internal-keycache,zk-pok,experimental,"${avx512_feature}","${gpu_feature}" \
    --test-threads "${test_threads}" \
    -E "$filter_expression"

# Doctests do not depend on the parameter tiers nor on the sign, they run with tier 0
# in the job running the unsigned tests
if [[ -z ${experimental_argument} && -z ${long_tests_argument} && "${sign_argument}" != --signed-only ]] && [[ -z "${TIERS}" || ",${TIERS}," == *",0,"* ]]; then
    cargo ${RUST_TOOLCHAIN:+"$RUST_TOOLCHAIN"} test \
        --profile "${cargo_profile}" \
        --package "${tfhe_package}" \
        --no-default-features \
        --features=integer,internal-keycache,experimental,"${avx512_feature}","${gpu_feature}" \
        --doc \
        -- --test-threads="${doctest_threads}" integer::"${gpu_feature}"
fi

echo "Test ran in $SECONDS seconds"
