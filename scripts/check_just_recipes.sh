#!/usr/bin/env bash

# Check the just recipes against their users:
#   - every make target of the Makefiles has a just recipe of the same name, so that
#     moving from `make target` to `just target` never breaks a command
#   - every `just <recipe>` call in the GitHub workflows names an existing recipe
#
# Options and variable overrides given to just in the workflows (`just -n`, `just VAR=value recipe`)
# are skipped: the first other word is the recipe.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

recipes="$(just --summary | tr ' ' '\n')"
status=0

has_recipe() {
    grep -q -x -F "$1" <<< "${recipes}"
}

# Rules, with or without a .PHONY declaration; `name:=` is an assignment, not a rule
for target in $(grep -h -o -E '^[A-Za-z0-9_-][A-Za-z0-9_.-]*:([^=]|$)' Makefile make/*.mk utils/tfhe-lints/Makefile \
    | sed 's/:.*//' | sort -u); do
    if ! has_recipe "${target}"; then
        echo "make target '${target}' has no just recipe"
        status=1
    fi
done

for workflow in .github/workflows/*.yml; do
    # Comments and step names left out, they can contain the word just
    while read -r recipe; do
        if ! has_recipe "${recipe}"; then
            echo "${workflow}: 'just ${recipe}' is not a just recipe"
            status=1
        fi
    done < <(grep -v -E '^[[:space:]]*(#|-?[[:space:]]*name:)' "${workflow}" \
        | grep -o -E '(^|[^[:alnum:]_./-])just([[:space:]]+[^[:space:];&|)]+)+' \
        | awk '{ for (i = 2; i <= NF; i++) if ($i !~ /^-/ && $i !~ /=/) { gsub(/["\047]/, "", $i); print $i; break } }')
done

exit "${status}"
