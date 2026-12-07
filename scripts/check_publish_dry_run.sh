#!/usr/bin/env bash

# Dry-run the publication of crates: cargo packages them and builds each one from its package
# alone, against crates.io and the packages of the others. Nothing is uploaded.
#
# The crates are the ones given as arguments, or without any: the ones to release, as listed by
# `cargo xtask release-status --to-release`: those that changed since their release or whose
# version is not on crates.io. Listing them needs the release tags, a shallow clone has none.
# A crate that changed without a bump is tried as it is, in place of its next version: cargo warns
# that the one it declares is published.
#
# As for a release, the changes of the crates have to be committed, and RUSTFLAGS are left out.
# The CUDA crates need CUDA, or DOCS_RS=1 to leave their CUDA code out.
#
# The sha256 of the packages that passed are written to target/publish-dry-run/SHA256SUMS, in the
# format of sha256sum: a release checks that it uploads these very packages.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

if [[ $# -gt 0 ]]; then
    crates=("$@")
else
    # On its own line: failing to list the crates has to stop the script, not pass for an empty
    # list.
    listed="$(RUSTFLAGS="" cargo xtask release-status --to-release)"
    read -r -a crates <<< "${listed}"
fi

if [[ ${#crates[@]} -eq 0 ]]; then
    echo "Nothing to release, no publication to dry-run."
    exit 0
fi

packages=()
for crate in "${crates[@]}"; do
    packages+=(--package "${crate}")
done

# Cargo publishes the crates of a dry run to a registry it keeps in the target directory, or in
# the build directory when one is configured. It trusts a registry never to change a version: what
# it unpacked from it and what it built from that are taken as they are from then on, so a crate
# would be built against what its dependencies were back then (seen with cargo 1.91 and 1.99).
# Hence a directory at a path that no build used before. Emptying one that served would not do:
# what cargo unpacks is kept in $CARGO_HOME/registry/src, under a name made from the path of the
# registry.
#
# Clear the temp target dir for the check to not accumulate artfifacs.
rm -rf target/publish-dry-run
mkdir -p target/publish-dry-run
fresh_dir="$(mktemp -d target/publish-dry-run/XXXXXX)"

echo "Dry run of the publication of: ${crates[*]}"
RUSTFLAGS="" CARGO_BUILD_BUILD_DIR="${fresh_dir}" cargo publish --dry-run --locked \
    --target-dir "${fresh_dir}" "${packages[@]}"

(cd "${fresh_dir}/package" && sha256sum -- *.crate) > target/publish-dry-run/SHA256SUMS
cat target/publish-dry-run/SHA256SUMS
