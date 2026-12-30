#!/usr/bin/env bash
#
# Save or restore the fuzzing state: the stored corpus and the aux data (keys, CRS) it was
# generated with. The corpus is useless without these exact keys.
#
# Usage:
#   ./state.sh save DIR     # copy stored_corpus/ and aux_data/ into DIR
#   ./state.sh restore DIR  # use DIR as seed corpus and aux data; exits with 1 if DIR holds no state
#
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CORPUS_DIR="$SCRIPT_DIR/corpus"
AUX_DIR="$SCRIPT_DIR/aux_data"
STORED_CORPUS_DIR="$SCRIPT_DIR/stored_corpus"
# Read by postcampaign.sh for the summary.
STATE_ORIGIN_FILE="$SCRIPT_DIR/state_origin"

is_non_empty_dir() {
    [[ -n "$(ls -A "$1" 2>/dev/null)" ]]
}

count_files() {
    find "$1" -type f | wc -l | tr -d ' '
}

[[ $# -eq 2 ]] || { echo "Usage: $0 save|restore DIR" >&2; exit 1; }
state_dir="$2"

case "$1" in
    save)
        for dir in "$STORED_CORPUS_DIR" "$AUX_DIR"; do
            if ! is_non_empty_dir "$dir"; then
                echo "ERROR: '$dir' is missing or empty. Run postcampaign.sh first." >&2
                exit 1
            fi
        done
        mkdir -p "$state_dir"
        rm -rf "$state_dir/stored_corpus" "$state_dir/aux_data"
        cp -r "$STORED_CORPUS_DIR" "$state_dir/stored_corpus"
        cp -r "$AUX_DIR" "$state_dir/aux_data"
        echo "==> State saved to $state_dir ($(count_files "$state_dir/stored_corpus") inputs)"
        ;;
    restore)
        if ! is_non_empty_dir "$state_dir/stored_corpus" || ! is_non_empty_dir "$state_dir/aux_data"; then
            echo "warning: no valid fuzzing state in '$state_dir'" >&2
            exit 1
        fi
        rm -rf "$CORPUS_DIR" "$AUX_DIR"
        cp -r "$state_dir/stored_corpus" "$CORPUS_DIR"
        cp -r "$state_dir/aux_data" "$AUX_DIR"
        inputs="$(count_files "$CORPUS_DIR")"
        echo "resumed from a previous state ($inputs inputs)" > "$STATE_ORIGIN_FILE"
        echo "==> State restored from $state_dir ($inputs inputs)"
        ;;
    *)
        echo "Usage: $0 save|restore DIR" >&2
        exit 1
        ;;
esac
