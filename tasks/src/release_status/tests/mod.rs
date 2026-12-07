//! The tests of the release status: the tests of a file are in the submodule named after it, the
//! ones of `mod.rs` are in this file. [`testing`] has the stand-ins for git and crates.io that
//! they share.

mod commands;
mod crate_registry;
mod git;
mod render;
mod status;
mod testing;
mod workspace;

use super::workspace::Workspace;
use super::{Args, Error, Verdict, execute, tag_prefix};
use std::path::Path;
use testing::{FakeRegistry, FakeRepo, krate, manifest};

/// tfhe 1.1.0 depends on tfhe-csprng 0.10.0, both were released at 1.0.0 and 0.10.0.
fn workspace() -> Workspace {
    Workspace::new(
        "/repo",
        [
            krate("tfhe", "1.1.0", &["tfhe-csprng"]),
            krate("tfhe-csprng", "0.10.0", &[]),
            krate("tfhe-versionable", "0.8.2", &["tfhe-versionable-derive"]),
            krate("tfhe-versionable-derive", "0.8.2", &[]),
        ],
    )
}

fn registry() -> FakeRegistry {
    FakeRegistry::default()
        .publish("tfhe", &["1.0.0"])
        .publish("tfhe-csprng", &["0.10.0"])
        .publish("tfhe-versionable", &["0.8.2"])
        .publish("tfhe-versionable-derive", &["0.8.2"])
}

/// A repository matching [`workspace`]: the bump of tfhe is committed and not tagged.
fn repo() -> FakeRepo {
    FakeRepo::default()
        .tags(&[
            "tfhe-rs-1.0.0",
            "tfhe-csprng-0.10.0",
            "tfhe-versionable-0.8.2",
            "tfhe-versionable-derive-0.8.2",
        ])
        .change("tfhe-rs-1.0.0", "tfhe", &["tfhe/src/lib.rs"])
        .file("HEAD", "tfhe/Cargo.toml", &manifest("1.1.0", ""))
}

/// [`repo`] once the bump of tfhe is tagged, on HEAD.
fn tagged_repo() -> FakeRepo {
    repo()
        .tags(&[
            "tfhe-rs-1.0.0",
            "tfhe-rs-1.1.0",
            "tfhe-csprng-0.10.0",
            "tfhe-versionable-0.8.2",
            "tfhe-versionable-derive-0.8.2",
        ])
        .on_head(&["tfhe-rs-1.1.0"])
        .file("tfhe-rs-1.1.0", "tfhe/Cargo.toml", &manifest("1.1.0", ""))
}

fn parse(args: &[&str]) -> Result<Args, clap::Error> {
    use clap::Parser;

    #[derive(Parser)]
    struct Cli {
        #[command(flatten)]
        args: Args,
    }
    Cli::try_parse_from(std::iter::once(&"release-status").chain(args)).map(|cli| cli.args)
}

fn args(args: &[&str]) -> Args {
    parse(args).unwrap()
}

fn run_on(
    args: &Args,
    repo: &FakeRepo,
    registry: &FakeRegistry,
) -> (Result<Verdict, Error>, String) {
    let mut out = Vec::new();
    let verdict = execute(args, &workspace(), repo, registry, &mut out);
    (verdict, String::from_utf8(out).unwrap())
}

#[test]
fn command_line_is_the_one_of_the_makefile() {
    // check_cuda_version_bump outside of a pull request: the flag comes without a value.
    let parsed = args(&["--files", "--pr-gate", "--crates", "tfhe", "tfhe-csprng"]);
    assert_eq!(parsed.pr_gate.as_deref(), Some(""));
    assert_eq!(parsed.crates, ["tfhe", "tfhe-csprng"]);
    assert!(parsed.files);

    // And in one.
    let parsed = args(&["--pr-gate", "HEAD^1", "--crates", "tfhe"]);
    assert_eq!(parsed.pr_gate.as_deref(), Some("HEAD^1"));

    // check_release_ready.
    let parsed = args(&["--release-gate", "tfhe-rs-1.1.0", "--crates", "tfhe"]);
    assert_eq!(parsed.release_gate, Some(Some("tfhe-rs-1.1.0".to_owned())));
    assert_eq!(parsed.pr_gate, None);

    // And without a ref to give: an empty one is not no ref.
    let parsed = args(&["--release-gate", "", "--crates", "tfhe"]);
    assert_eq!(parsed.release_gate, Some(Some(String::new())));

    // HEAD is a ref like any other.
    let parsed = args(&["--release-gate", "HEAD"]);
    assert_eq!(parsed.release_gate, Some(Some("HEAD".to_owned())));

    // check_release_all_ready: neither a ref nor crates, every crate is checked against HEAD.
    let parsed = args(&["--files", "--release-gate"]);
    assert_eq!(parsed.release_gate, Some(None));
    assert!(parsed.files);
    assert!(parsed.crates.is_empty());

    // And as make_release asks for it, with the file to write the crates to publish to.
    let parsed = args(&["--files", "--release-gate", "--publish-list", "crates"]);
    assert_eq!(parsed.release_gate, Some(None));
    assert_eq!(parsed.publish_list.as_deref(), Some(Path::new("crates")));

    // The crates are not taken for the ref.
    let parsed = args(&["--release-gate", "--crates", "tfhe"]);
    assert_eq!(parsed.release_gate, Some(None));
    assert_eq!(parsed.crates, ["tfhe"]);

    // check_publish_dry_run.
    let parsed = args(&["--to-release"]);
    assert!(parsed.to_release);
    assert!(parsed.crates.is_empty());

    let parsed = args(&["--crates", "tfhe", "--json", "--crates", "tfhe-csprng"]);
    assert_eq!(parsed.crates, ["tfhe", "tfhe-csprng"]);
    assert!(parsed.json);
}

#[test]
fn commands_exclude_each_other() {
    let commands: [&[&str]; 5] = [
        &["--mermaid"],
        &["--release-gate", "tfhe-rs-1.1.0"],
        &["--release-gate"],
        &["--pr-gate"],
        &["--to-release"],
    ];
    for first in commands {
        for second in commands {
            if first[0] == second[0] {
                continue;
            }
            let error = parse(&[first, second].concat()).unwrap_err();
            assert_eq!(
                error.kind(),
                clap::error::ErrorKind::ArgumentConflict,
                "{first:?} {second:?}"
            );
        }
    }
}

#[test]
fn publish_list_is_written_by_the_release_gate_only() {
    let error = parse(&["--publish-list", "crates"]).unwrap_err();
    assert_eq!(
        error.kind(),
        clap::error::ErrorKind::MissingRequiredArgument
    );
}

#[test]
fn to_release_is_printed_alone() {
    let others: [&[&str]; 6] = [
        &["--files"],
        &["--json"],
        &["--mermaid"],
        &["--release-gate", "tfhe-rs-1.1.0"],
        &["--release-gate"],
        &["--pr-gate"],
    ];
    for other in others {
        let error = parse(&[&["--to-release"], other].concat()).unwrap_err();
        assert_eq!(
            error.kind(),
            clap::error::ErrorKind::ArgumentConflict,
            "{other:?}"
        );
    }
}

#[test]
fn unknown_crate_is_a_usage_error() {
    let (verdict, out) = run_on(
        &args(&["--crates", "tfhe", "tasks", "not-a-crate"]),
        &repo(),
        &registry(),
    );

    let error = verdict.unwrap_err();
    assert_eq!(
        error,
        Error::Usage("not released from this repo: not-a-crate, tasks".to_owned())
    );
    assert_eq!(error.exit_code(), 2);
    assert!(out.is_empty());
}

#[test]
fn main_crate_is_the_only_one_with_its_own_tag_prefix() {
    assert_eq!(tag_prefix("tfhe"), "tfhe-rs");
    assert_eq!(tag_prefix("tfhe-csprng"), "tfhe-csprng");
    assert_eq!(tag_prefix("wasm-par-mq"), "wasm-par-mq");
}
