#!/usr/bin/env bash

# Fetch and install Aikido Safe-Chain, which wraps the package managers (npm, npx, pip...) to block
# malicious packages.
#
# Usage: install_safe_chain.sh fetch|install
#   fetch:   download the installation script to ./safe_chain_install.sh and check its SHA256
#   install: fetch, then run the installation script, in the CI setup mode when CI=true
#
# The pinned version, its installation script and the script checksum are constants: they can only be
# changed by editing them here (update the checksum along with the version).

set -euo pipefail

SAFE_CHAIN_VERSION="1.5.6"
SAFE_CHAIN_INSTALL_SCRIPT_URL="https://github.com/AikidoSec/safe-chain/releases/download/${SAFE_CHAIN_VERSION}/install-safe-chain.sh"
SAFE_CHAIN_INSTALL_SCRIPT_SHA256="cba28f8ae8bccc8f1e8bab18982cff8dbe2e812a9f04be756618a6c252482673"

fetch() {
    curl -fsSL -o safe_chain_install.sh "${SAFE_CHAIN_INSTALL_SCRIPT_URL}"
    echo "${SAFE_CHAIN_INSTALL_SCRIPT_SHA256}  safe_chain_install.sh" | sha256sum -c -
}

case "${1:-}" in
    fetch)
        fetch
        ;;
    install)
        fetch
        # Safe-Chain has a dedicated setup mode for CI pipelines (executable shims on the PATH instead
        # of aliases in the shell startup files)
        if [[ "${CI:-}" == "true" ]]; then
            sh safe_chain_install.sh --ci
        else
            sh safe_chain_install.sh
        fi
        ;;
    *)
        echo "Usage: $0 fetch|install" >&2
        exit 1
        ;;
esac
