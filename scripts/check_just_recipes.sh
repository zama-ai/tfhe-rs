#!/usr/bin/env bash

# Check the just recipes against their users:
#   - every make target of the Makefiles has a just recipe of the same name, in the root justfile, a
#     module or a submodule, so that `make target` always has a `just [module [sub]] target`
#     equivalent
#   - every `just [module [sub]] <recipe>` call in the GitHub workflows names an existing recipe
#
# Options and variable overrides given to just in the workflows (`just -n`, `just VAR=value recipe`)
# are skipped. Of the other words, the leading ones naming modules give the path of the recipe:
# `just bench gpu bench_integer_gpu` is the same as `just bench::gpu::bench_integer_gpu`.

set -euo pipefail

cd "$(git rev-parse --show-toplevel)"

# Recipe paths: `recipe` for the root justfile, `module::recipe` for a module, `module::sub::recipe`
# for a submodule. Private recipes included, which `just --summary` leaves out: they can still be
# called
recipes="$(just --dump --dump-format json | jq -r '
    def paths($prefix): (.recipes | keys[] | $prefix + .),
        (.modules | to_entries[] | .key as $module | .value | paths($prefix + $module + "::"));
    paths("")')"
status=0

has_recipe() {
    grep -q -x -F "$1" <<< "${recipes}"
}

recipe_names="$(sed 's/.*:://' <<< "${recipes}")"
# Module paths, `module` and `module::sub`: `just <module>` alone lists the recipes of the module
modules="$(just --dump --dump-format json | jq -r '
    def paths($prefix): .modules | to_entries[] | .key as $module
        | ($prefix + $module), (.value | paths($prefix + $module + "::"));
    paths("")')"

has_module() {
    grep -q -x -F "$1" <<< "${modules}"
}

# Rules, with or without a .PHONY declaration; `name:=` is an assignment, not a rule
for target in $(grep -h -o -E '^[A-Za-z0-9_-][A-Za-z0-9_.-]*:([^=]|$)' Makefile make/*.mk utils/tfhe-lints/Makefile \
    | sed 's/:.*//' | sort -u); do
    if ! grep -q -x -F "${target}" <<< "${recipe_names}"; then
        echo "make target '${target}' has no just recipe"
        status=1
    fi
done

for workflow in .github/workflows/*.yml; do
    # Comments and step names left out, they can contain the word just
    while read -r -a words; do
        # `just module sub recipe args...`: the leading words naming modules form the path of the
        # recipe, the word after them is the recipe and the rest are its arguments
        path=""
        for word in "${words[@]}"; do
            if has_module "${path}${word}"; then
                path="${path}${word}::"
                continue
            fi
            path="${path}${word}"
            break
        done
        # A path ending with `::` lists a module
        if [[ "${path}" == *:: ]] || has_recipe "${path}"; then
            continue
        fi
        echo "${workflow}: 'just ${words[*]}' does not call a just recipe"
        status=1
    done < <(grep -v -E '^[[:space:]]*(#|-?[[:space:]]*name:)' "${workflow}" \
        | grep -o -E '(^|[^[:alnum:]_./-])just([[:space:]]+[^[:space:];&|)]+)+' \
        | awk '{
            n = 0; line = ""
            for (i = 2; i <= NF && n < 3; i++) {
                if ($i ~ /^-/ || $i ~ /=/) continue
                gsub(/["\047]/, "", $i)
                line = line (n++ ? " " : "") $i
            }
            if (n) print line
        }')
done

exit "${status}"
