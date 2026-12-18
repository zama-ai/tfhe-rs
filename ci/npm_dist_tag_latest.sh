#!/usr/bin/env bash
# Point the "latest" dist-tag of npm packages to the version being released,
# when that version is the newest stable one published for the package.
#
# Usage: ci/npm_dist_tag_latest.sh [--dry-run] <version> [<package>...]
#
# - Pre-releases (e.g. 1.4.0-alpha.1) never become "latest".
# - A version older than the newest stable one published (a backport) is left alone.
# - Packages are handled independently: a package missing a previous release
#   still gets the tag if the version is its newest stable one, and a failure on
#   a package does not stop the next ones (the script still exits with an error).
#
# Tags are set with npm trusted publishing (OIDC). It requires npm >= 11.21.0
# (or >= 12.2.0) and the "Allow npm dist-tag" permission on the trusted
# publisher configuration of each package on npmjs.com, see
# https://github.blog/changelog/2026-09-30-opt-in-dist-tag-permissions-for-npm-trusted-publishing/

set -euo pipefail

REGISTRY="https://registry.npmjs.org"
# Stable version: three numbers, no pre-release suffix.
STABLE_VERSION_REGEX='^[0-9]+\.[0-9]+\.[0-9]+$'
# Pre-release version: a stable version, a hyphen and dot-separated identifiers.
PRERELEASE_VERSION_REGEX='^[0-9]+\.[0-9]+\.[0-9]+-[0-9A-Za-z.-]+$'
DIST_TAG_ATTEMPTS=5
DIST_TAG_RETRY_DELAY_SECONDS=10

usage() {
    echo "Usage: $0 [--dry-run] <version> [<package>...]" >&2
    exit 2
}

DRY_RUN=false
if [[ "${1:-}" == "--dry-run" ]]; then
    DRY_RUN=true
    shift
fi

[[ $# -ge 1 ]] || usage
VERSION="$1"
shift

if [[ "${VERSION}" =~ ${PRERELEASE_VERSION_REGEX} ]]; then
    echo "${VERSION} is a pre-release: 'latest' is left untouched"
    exit 0
fi
if [[ ! "${VERSION}" =~ ${STABLE_VERSION_REGEX} ]]; then
    echo "Invalid version '${VERSION}': expected X.Y.Z or X.Y.Z-<pre-release>" >&2
    exit 2
fi

METADATA_FILE="$(mktemp)"
trap 'rm -f "${METADATA_FILE}"' EXIT

# Print the newest stable version published for a package, nothing if the
# package has no stable version or does not exist yet.
#
# The registry is queried directly rather than through `npm view`: in CI, npm is
# wrapped by Safe-Chain, which hides recently published versions and prints
# notices on stdout.
newest_published_stable() {
    local package="$1" http_code curl_exit_code=0
    # curl leaves the file as it is when a transfer fails before any output.
    : > "${METADATA_FILE}"
    # The response body goes to a file because curl resets a file before retrying,
    # but cannot take back what a failed attempt already wrote to stdout.
    http_code="$(curl --silent --show-error --location \
        --retry 5 --retry-all-errors --max-time 30 \
        --header "Accept: application/vnd.npm.install-v1+json" \
        --output "${METADATA_FILE}" \
        --write-out "%{http_code}" \
        "${REGISTRY}/${package}")" || curl_exit_code=$?
    # A failed transfer is an error whatever the status code: the body may be cut.
    if [[ "${curl_exit_code}" != "0" || ("${http_code}" != "200" && "${http_code}" != "404") ]]; then
        echo "Failed to fetch the versions of ${package} from ${REGISTRY}" \
            "(HTTP ${http_code}, curl exit code ${curl_exit_code}):" >&2
        cat "${METADATA_FILE}" >&2
        echo >&2
        return 1
    fi
    if [[ "${http_code}" == "404" ]]; then
        return 0
    fi
    jq -r '.versions | keys[]' "${METADATA_FILE}" |
        { grep -E "${STABLE_VERSION_REGEX}" || true; } |
        sort -V |
        tail -n 1
}

# A version published moments ago may not be visible to the dist-tag endpoint yet.
dist_tag_add_latest() {
    local package_at_version="$1" attempt
    for ((attempt = 1; attempt <= DIST_TAG_ATTEMPTS; attempt++)); do
        if npm dist-tag add "${package_at_version}" latest; then
            return 0
        fi
        if ((attempt < DIST_TAG_ATTEMPTS)); then
            echo "Tagging ${package_at_version} as latest failed, retrying in ${DIST_TAG_RETRY_DELAY_SECONDS}s" >&2
            sleep "${DIST_TAG_RETRY_DELAY_SECONDS}"
        fi
    done
    echo "Tagging ${package_at_version} as latest failed after ${DIST_TAG_ATTEMPTS} attempts" >&2
    return 1
}

failed_packages=()
for package in "$@"; do
    if ! published="$(newest_published_stable "${package}")"; then
        failed_packages+=("${package}")
        continue
    fi
    # Stable versions are plain numbers: version sort orders them like semver.
    newest="$(printf '%s\n' "${VERSION}" "${published}" | sort -V | tail -n 1)"
    if [[ "${newest}" != "${VERSION}" ]]; then
        echo "${package}@${VERSION} is older than ${published}: 'latest' is left untouched"
        continue
    fi

    if [[ "${DRY_RUN}" == "true" ]]; then
        echo "[dry-run] would tag ${package}@${VERSION} as latest (newest published stable: ${published:-none})"
    elif ! dist_tag_add_latest "${package}@${VERSION}"; then
        failed_packages+=("${package}")
    fi
done

if [[ "${#failed_packages[@]}" -gt 0 ]]; then
    echo "Failed to handle the 'latest' tag of: ${failed_packages[*]}" >&2
    exit 1
fi
