#!/usr/bin/env bash

# Check that the GitHub workflows calling make or just install just with the setup_just action.
# The check is per workflow file, not per job: a job added without the action to a workflow that
# already has it is not detected.

set -euo pipefail

status=0
for workflow in .github/workflows/*.yml; do
    # Comments and step names left out, they can contain the words make or just
    if grep -v -E '^[[:space:]]*(#|-?[[:space:]]*name:)' "${workflow}" \
            | grep -q -E '(^|[^[:alnum:]_./-])(make|just)([[:space:]]|$)' \
        && ! grep -q 'uses: ./.github/actions/setup_just' "${workflow}"; then
        echo "${workflow} calls make or just without the setup_just action"
        status=1
    fi
done
exit "${status}"
