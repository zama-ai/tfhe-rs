#!/usr/bin/env bash

# Install the pinned version of just (https://github.com/casey/just) from its prebuilt release
# binaries, after checking their SHA256.
#
# Usage: install_just.sh [INSTALL_DIR]
#   INSTALL_DIR defaults to ~/.local/bin. Nothing is done if the pinned version is already there.
#   Print the pinned version with: install_just.sh --version
#
# This script is the single source of truth for the just version used in the CI and by developers.
# It depends on neither make nor just so that it can install just on any machine.
# To update just: change JUST_VERSION and every checksum below, the checksums are listed on the
# release page and returned by the GitHub API (`digest` field of each asset).

set -euo pipefail

JUST_VERSION="1.59.0"

if [[ "${1:-}" == "--version" ]]; then
    echo "${JUST_VERSION}"
    exit 0
fi

INSTALL_DIR="${1:-${HOME}/.local/bin}"

case "$(uname -s)-$(uname -m)" in
    Linux-x86_64)
        TARGET="x86_64-unknown-linux-musl"
        CHECKSUM="409044617b6f06517c1035e55ca38c8c856ff8b650e41bc2aa1ef82d5903a23e"
        ;;
    Linux-aarch64 | Linux-arm64)
        TARGET="aarch64-unknown-linux-musl"
        CHECKSUM="23871b1702bfd550fb5f901778fd4290ecf2ee034a45a889fbe96d89b188086d"
        ;;
    Darwin-x86_64)
        TARGET="x86_64-apple-darwin"
        CHECKSUM="036ead9df9bc31dbae9934ae3b4236ed124d0bafcffd33439460ae084d5c9cb7"
        ;;
    Darwin-arm64)
        TARGET="aarch64-apple-darwin"
        CHECKSUM="6574cea774ed4cae12e24b6aa11857de33e80dab4667cf628fd5840df96a2a9d"
        ;;
    MINGW*-x86_64 | MSYS*-x86_64 | CYGWIN*-x86_64)
        TARGET="x86_64-pc-windows-msvc"
        CHECKSUM="9c5463e2d0974e31bee71346aa5cbf19167de1585a4abc1bae7b3b04604ea9c0"
        ;;
    *)
        echo "Unsupported platform for just: $(uname -s)-$(uname -m)" >&2
        exit 1
        ;;
esac

if [[ "${TARGET}" == *windows* ]]; then
    ARCHIVE="just-${JUST_VERSION}-${TARGET}.zip"
    JUST_BIN="just.exe"
else
    ARCHIVE="just-${JUST_VERSION}-${TARGET}.tar.gz"
    JUST_BIN="just"
fi

if "${INSTALL_DIR}/${JUST_BIN}" --version 2>/dev/null | grep -q -x -F "just ${JUST_VERSION}"; then
    echo "just ${JUST_VERSION} is already installed in ${INSTALL_DIR}"
    exit 0
fi

WORK_DIR="$(mktemp -d)"
trap 'rm -rf "${WORK_DIR}"' EXIT

curl -fsSL --retry 3 --retry-all-errors -o "${WORK_DIR}/${ARCHIVE}" \
    "https://github.com/casey/just/releases/download/${JUST_VERSION}/${ARCHIVE}"

# macOS does not ship sha256sum
if command -v sha256sum > /dev/null; then
    SHA256_CMD=(sha256sum)
else
    SHA256_CMD=(shasum -a 256)
fi
(cd "${WORK_DIR}" && echo "${CHECKSUM}  ${ARCHIVE}" | "${SHA256_CMD[@]}" -c -)

if [[ "${ARCHIVE}" == *.zip ]]; then
    # The bash of Git for Windows has no unzip, PowerShell is always there. It needs Windows paths.
    powershell.exe -NoProfile -NonInteractive -Command \
        "Expand-Archive -LiteralPath '$(cygpath -w "${WORK_DIR}/${ARCHIVE}")' \
        -DestinationPath '$(cygpath -w "${WORK_DIR}")'"
else
    tar -xzf "${WORK_DIR}/${ARCHIVE}" -C "${WORK_DIR}" "${JUST_BIN}"
fi

mkdir -p "${INSTALL_DIR}"
cp "${WORK_DIR}/${JUST_BIN}" "${INSTALL_DIR}/${JUST_BIN}"
chmod 755 "${INSTALL_DIR}/${JUST_BIN}"

echo "just ${JUST_VERSION} installed in ${INSTALL_DIR}"
