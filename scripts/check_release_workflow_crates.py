#!/usr/bin/env python3
"""Check that the release workflow offers each published crate to release.

The crate to release is picked among the options of the 'crate' input of the
make_release workflow. GitHub cannot fill that list from the workspace, it is written by
hand: a published crate missing from it can only be released along with all the others,
and an option that is not a published crate starts a release that fails. This script
fails unless the options are the one standing for all the crates and the crates cargo
may publish on crates.io, as 'cargo metadata' lists them.

Usage: make check_release_workflow_crates
"""

import json
import subprocess
import sys
from pathlib import Path

import yaml

WORKFLOW = Path(".github/workflows/make_release.yml")
# The input of the workflow whose options are the crates, and its option standing for
# all of them
CRATE_INPUT = "crate"
ALL_CRATES = "ALL CRATES"


def published_crates(toplevel):
    """Packages of the workspace that cargo may publish on crates.io.

    They are the crates 'cargo xtask release-status' reports on, which the workflow
    releases: the rule is the one of is_released in
    tasks/src/release_status/workspace.rs.
    """
    # --locked: a Cargo.lock that is out of date is an error, cargo does not rewrite it
    metadata = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=toplevel,
        stdout=subprocess.PIPE,
    )
    if metadata.returncode != 0:
        sys.exit("ERROR: cargo could not describe the workspace, see above")
    # 'publish' is null when the manifest has no such key, the registries the package
    # may be published to otherwise: none for 'publish = false'
    return {
        package["name"]
        for package in json.loads(metadata.stdout)["packages"]
        if package["publish"] is None or "crates-io" in package["publish"]
    }


def offered_options(toplevel):
    """Options of the crate input of the release workflow."""
    try:
        document = yaml.safe_load((toplevel / WORKFLOW).read_bytes())
    except (OSError, yaml.YAMLError) as error:
        sys.exit(f"ERROR: cannot read {WORKFLOW}: {error}")
    if not isinstance(document, dict):
        document = {}
    # PyYAML follows YAML 1.1, where 'on', the key of the triggers, is the boolean true
    node = document.get("on", document.get(True))
    for key in ("workflow_dispatch", "inputs", CRATE_INPUT, "options"):
        node = node.get(key) if isinstance(node, dict) else None
    if not isinstance(node, list):
        sys.exit(
            f"ERROR: {WORKFLOW} has no '{CRATE_INPUT}' input with a list of options"
        )
    return [str(option) for option in node]


def main():
    # Ask git where the repository is, to work from any of its directories
    toplevel = Path(
        subprocess.run(
            ["git", "rev-parse", "--show-toplevel"],
            check=True,
            stdout=subprocess.PIPE,
            text=True,
        ).stdout.rstrip("\n")
    )

    expected = published_crates(toplevel) | {ALL_CRATES}
    offered = set(offered_options(toplevel))
    errors = [
        f"{option}: missing from the options" for option in sorted(expected - offered)
    ]
    errors += [
        f"{option}: not a crate published from this repository"
        for option in sorted(offered - expected)
    ]
    if errors:
        print(
            f"ERROR: the options of the '{CRATE_INPUT}' input of {WORKFLOW} have to be"
            f" '{ALL_CRATES}' and the crates published from this repository:",
            file=sys.stderr,
        )
        print("\n".join(f"  {error}" for error in errors), file=sys.stderr)
        sys.exit(1)
    print(
        f"{WORKFLOW}: the '{CRATE_INPUT}' input offers the {len(offered) - 1} published"
        " crates"
    )


if __name__ == "__main__":
    main()
