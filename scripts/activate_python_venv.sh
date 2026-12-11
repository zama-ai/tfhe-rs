# To be sourced, not executed: activates the venv at the given path, then Aikido Safe-Chain (see
# activate_safe_chain.sh), in this order so that the Safe-Chain shims come first in the PATH and wrap
# python and pip, called by name, for the rest of the calling shell.
#
# Usage: source scripts/activate_python_venv.sh VENV_PATH

. "$1/bin/activate" &&
source "$(dirname "${BASH_SOURCE[0]}")/activate_safe_chain.sh"
