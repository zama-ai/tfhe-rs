# Python tooling: venvs and the lock files of the python requirements.

PYTHON_RELEASE_COOLDOWN := "3 days"

# One venv per set of python requirements, created by a <use>_setup_venv recipe defined next to its
# users (see semgrep_lint_setup_venv or webdriver_setup_venv) with python_venv.sh create-with-requirements,
# and PYTHON_VENV (default: venv) for python scripts needing no package, created by setup_python_venv:
# that one never gets pip nor packages, so that scripts cannot silently depend on leftovers
PY_TOOLING_VENV := "venv_python_tooling"

PYTHON_REQUIREMENTS_ENV := 'PY_UV_EXE="' + PY_TOOLING_VENV + '/bin/uv" PY_PIP_AUDIT_EXE="' + PY_TOOLING_VENV + '/bin/pip-audit" ' + 'PYTHON_MIN_VERSION="' + PYTHON_MIN_VERSION + '" PYTHON_RELEASE_COOLDOWN="' + PYTHON_RELEASE_COOLDOWN + '"'

# Seconds pip waits for the network to answer (connection or data) before giving up on a request,
# instead of its default of 15: packages are installed through Safe-Chain, which checks them before
# handing them over to pip and can take longer than that to answer. PIP_DEFAULT_TIMEOUT is the
# environment variable pip reads its --timeout option from: exporting it applies the value to every
# pip call of every recipe, and it takes precedence over the pip configuration files, including the
# one Safe-Chain generates. A value from the environment or the command line is used instead, e.g.
# 'just PIP_DEFAULT_TIMEOUT=120 ...'.
export PIP_DEFAULT_TIMEOUT := env("PIP_DEFAULT_TIMEOUT", "60")

# Return the minimum Python version supported by the python tooling, installed by CI
python_min_version:
    @echo "{{ PYTHON_MIN_VERSION }}"

# Create the venv PYTHON_VENV (default: venv) with PYTHON_EXE, without pip: nothing can be installed in it
setup_python_venv:
    @./scripts/python_venv.sh create {{ PYTHON_VENV }}

# Check that python is only run from a venv in the Makefiles and the workflows
check_python_venv_usage:
    @./scripts/check_python_venv_usage.sh

# Create venv with pinned uv and pip-audit used to manage python requirements lock files
python_tooling_setup_venv:
    ./scripts/python_venv.sh create-with-requirements {{ PY_TOOLING_VENV }} ci/python_tooling_requirements.txt

# Generate *requirements.txt lock files from *requirements.in, keeping existing pins
compile_python_requirements: python_tooling_setup_venv
    {{ PYTHON_REQUIREMENTS_ENV }} ./scripts/python_requirements.sh compile

# Generate *requirements.txt lock files from *requirements.in, upgrading all pins
upgrade_python_requirements: python_tooling_setup_venv
    {{ PYTHON_REQUIREMENTS_ENV }} ./scripts/python_requirements.sh upgrade

# Check *requirements.txt lock files are up to date with their *requirements.in
check_python_requirements: python_tooling_setup_venv
    {{ PYTHON_REQUIREMENTS_ENV }} ./scripts/python_requirements.sh check

# Check *requirements.txt lock files for known vulnerabilities with pip-audit
audit_python_requirements: python_tooling_setup_venv
    {{ PYTHON_REQUIREMENTS_ENV }} ./scripts/python_requirements.sh audit
