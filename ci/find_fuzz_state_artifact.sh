#!/usr/bin/env bash
#
# Write to $GITHUB_OUTPUT the `run-id` of the latest run on main that uploaded the ARTIFACT_NAME
# fuzzing state, or an empty `run-id` if there is none.
#
# Required env vars:
#   GH_TOKEN       Token with `actions: read` on the repository
#   ARTIFACT_NAME  Name of the state artifact (e.g. fuzz-state-cpu)

set -euo pipefail

# A failed lookup must not block the campaign: it starts from a fresh state instead.
run_id=$(
    curl -fsSL \
        -H "Authorization: Bearer ${GH_TOKEN}" \
        -H "Accept: application/vnd.github+json" \
        "${GITHUB_API_URL}/repos/${GITHUB_REPOSITORY}/actions/artifacts?name=${ARTIFACT_NAME}&per_page=100" |
        jq -r '[.artifacts[] | select((.expired | not) and .workflow_run.head_branch == "main")]
               | sort_by(.created_at) | last | .workflow_run.id // empty'
) || {
    echo "warning: could not list the ${ARTIFACT_NAME} artifacts" >&2
    run_id=""
}

echo "${ARTIFACT_NAME} run: ${run_id:-none, starting from a fresh state}"
echo "run-id=${run_id}" >> "$GITHUB_OUTPUT"
