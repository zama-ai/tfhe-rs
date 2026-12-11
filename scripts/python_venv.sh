#!/usr/bin/env bash

# Create the Python venvs of the repository, python is only ever run from them, see
# check_python_venv_usage.sh.
#
# Usage:
#   python_venv.sh create VENV_PATH
#       Create a venv at VENV_PATH with PYTHON_EXE, without pip so that nothing can be installed in it
#   python_venv.sh create-with-requirements VENV_PATH REQUIREMENTS_TXT...
#       Create a venv (see create), add pip to it and install the given *requirements.txt lock files
#
# Environment:
#   PYTHON_EXE: Python interpreter creating the venvs, default: python3
#   PYTHON_MIN_VERSION: minimum Python version, required
#
# An existing directory is refused unless it is a venv. A venv created by this script is recreated if
# it was not created from PYTHON_EXE, e.g. because the checkout is shared between a host and a
# container whose binaries are not interchangeable; a venv created by something else is used as is
# when its interpreter is PYTHON_EXE and refused otherwise, it is never cleared.

set -euo pipefail

PYTHON_EXE="${PYTHON_EXE:-python3}"
: "${PYTHON_MIN_VERSION:?PYTHON_MIN_VERSION must be set}"
# Marker of the venvs created by this script, the only ones it may recreate
PYTHON_VENV_MARKER=".created_by_makefile"

create() {
    local venv="$1"

    if ! "${PYTHON_EXE}" -c "import sys; sys.exit(0 if sys.version_info[:2] >= tuple(int(x) for x in '${PYTHON_MIN_VERSION}'.split('.')) else 1)" 2> /dev/null; then
        echo "Python ${PYTHON_MIN_VERSION} or newer is required to run python but" \
            "'${PYTHON_EXE}' is $("${PYTHON_EXE}" --version 2> /dev/null || echo "not found")." \
            "Install a newer Python and point PYTHON_EXE to it, e.g. 'export PYTHON_EXE=python3.12'." >&2
        exit 1
    fi
    if [ -e "${venv}" ] && [ ! -f "${venv}/pyvenv.cfg" ]; then
        echo "Refusing to use '${venv}' as a venv, it exists and is not one" >&2
        exit 1
    fi
    if [ -f "${venv}/pyvenv.cfg" ] && ! "${PYTHON_EXE}" -c "import os, sys; sys.exit(0 if os.path.realpath('${venv}/bin/python') == os.path.realpath(sys._base_executable) else 1)"; then
        if [ -f "${venv}/${PYTHON_VENV_MARKER}" ]; then
            echo "${venv} was not created with ${PYTHON_EXE}, recreating it"
            "${PYTHON_EXE}" -m venv --clear --without-pip "${venv}" && touch "${venv}/${PYTHON_VENV_MARKER}"
        else
            echo "Refusing to recreate '${venv}', a venv created neither with ${PYTHON_EXE} nor by this script. Remove it or use another path." >&2
            exit 1
        fi
    fi
    if [ -e "${venv}" ]; then
        "${PYTHON_EXE}" -m venv --without-pip "${venv}"
    else
        "${PYTHON_EXE}" -m venv --without-pip "${venv}" && touch "${venv}/${PYTHON_VENV_MARKER}"
    fi
}

# Install the given lock files with pip, with the packages checked by Safe-Chain. The pinned pip is
# installed first, the pip bundled with Python may be too old to install the lock files, see
# ci/pip_requirements.in
install_requirements() {
    local venv="$1"
    shift

    "${venv}/bin/python" -c 'import sys; sys.exit(0 if sys.prefix != sys.base_prefix else 1)' || {
        echo "Refusing to install python packages in '${venv}', which is not a venv" >&2
        exit 1
    }
    (
        source "$(dirname "${BASH_SOURCE[0]}")/activate_python_venv.sh" "${venv}"
        python -m pip install --quiet --disable-pip-version-check -r ci/pip_requirements.txt
        python -m pip install $(printf -- '-r %s ' "$@")
    )
}

case "${1:-}" in
    create)
        create "$2"
        ;;
    create-with-requirements)
        venv="$2"
        shift 2
        create "${venv}"
        "${PYTHON_EXE}" -m venv "${venv}"
        install_requirements "${venv}" "$@"
        ;;
    *)
        echo "Usage: $0 create VENV_PATH | create-with-requirements VENV_PATH REQUIREMENTS_TXT..." >&2
        exit 1
        ;;
esac
