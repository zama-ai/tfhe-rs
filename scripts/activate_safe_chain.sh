# To be sourced, not executed: makes sure Aikido Safe-Chain is installed and that its shims wrap the
# package managers (npm, npx, pip, python...) for the rest of the calling shell.
#
# Usage: source scripts/activate_safe_chain.sh
#   SAFE_CHAIN_DIR: Safe-Chain installation directory, default: ~/.safe-chain
#
# It must be sourced after the setup of the tools to wrap (`nvm use`, venv activation) on purpose:
# those put the real npm/python first on the PATH, in front of Safe-Chain shims that may already be
# there. Sourced by activate_node.sh and activate_python_venv.sh.

SAFE_CHAIN_DIR="${SAFE_CHAIN_DIR:-${HOME}/.safe-chain}"

{ [ -x "${SAFE_CHAIN_DIR}/bin/safe-chain" ] \
    || "$(dirname "${BASH_SOURCE[0]}")/install_safe_chain.sh" install; } &&
{ [ -d "${SAFE_CHAIN_DIR}/shims" ] || "${SAFE_CHAIN_DIR}/bin/safe-chain" setup-ci; } &&
export PATH="${SAFE_CHAIN_DIR}/shims:${SAFE_CHAIN_DIR}/bin:${PATH}"
