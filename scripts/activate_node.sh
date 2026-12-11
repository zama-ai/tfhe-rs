# To be sourced, not executed: activates the given Node version through nvm, then Aikido Safe-Chain
# (see activate_safe_chain.sh), for the rest of the calling shell.
#
# Usage: source scripts/activate_node.sh NODE_VERSION
#   NVM_DIR: nvm installation directory, see install_node

source "${NVM_DIR}/nvm.sh" &&
nvm install "$1" &&
nvm use "$1" &&
source "$(dirname "${BASH_SOURCE[0]}")/activate_safe_chain.sh"
