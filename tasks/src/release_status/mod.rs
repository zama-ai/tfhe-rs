//! Report the release status of every crate published from this repository.
//!
//! Answers the two questions asked before each release:
//!   - which crates changed since their last release and need a version bump?
//!   - which crates are bumped in Cargo.toml but not published on crates.io yet?
//!
//! And lists the crates to release, which is what a release starts from, or a dry run of one.
//!
//! Everything is derived, nothing is hand-maintained: the crate list, versions and the dependency
//! graph come from `cargo metadata`, releases from the git tags, published versions from the
//! crates.io index.
//!
//! A run executes one command, the one its command line asks for: [`execute`] picks it and hands
//! over to its function in [`commands`].

mod commands;
mod crate_registry;
mod git;
mod render;
mod status;
#[cfg(test)]
mod tests;
mod workspace;

use crate::utils::project_root;
use crate_registry::{CrateRegistry, CratesIo};
use git::{Git, Vcs};
use std::collections::BTreeSet;
use std::fmt;
use std::io::Write;
use workspace::Workspace;

/// Release tags are named `<package name>-<version>`, except for the main crate.
const TAG_PREFIXES: [(&str, &str); 1] = [("tfhe", "tfhe-rs")];

/// Crates released by a single workflow dispatch, hence from one of their tags.
const SHARED_TAGS: [&[&str]; 1] = [&["tfhe-versionable", "tfhe-versionable-derive"]];

/// Group of the flags that each ask for a command other than the report: clap refuses a command
/// line with two flags of a group.
const COMMAND: &str = "command";

/// What `--release-gate` checks a release against when it is given no tag.
const HEAD: &str = "HEAD";

#[derive(clap::Args, Debug, Default)]
pub struct Args {
    /// Only report these crates
    #[arg(long, value_name = "CRATE", num_args = 1..)]
    crates: Vec<String>,

    /// List the changed files
    #[arg(long)]
    files: bool,

    /// Print a JSON report
    #[arg(long)]
    json: bool,

    /// Print the release dependency graph
    #[arg(long, group = COMMAND)]
    mermaid: bool,

    /// Gate a release made from HEAD: exit with 1 unless each selected crate is either released,
    /// or tagged on HEAD at a version crates.io does not have, with its dependencies on crates.io
    /// or selected too. With TAG, the tag the release is made from, each selected crate has to be
    /// named by it and not released yet
    #[arg(
        long,
        value_name = "TAG",
        num_args = 0..=1,
        default_missing_value = HEAD,
        group = COMMAND
    )]
    release_gate: Option<String>,

    /// Gate a pull request: judge only what changed since REF, defaulting to the branch's fork
    /// point, and exit with 1 on a missing bump
    #[arg(
        long,
        value_name = "REF",
        num_args = 0..=1,
        default_missing_value = "",
        group = COMMAND
    )]
    pr_gate: Option<String>,

    /// Print the crates to release on one line, in the order to publish them: the ones that
    /// changed since their release or whose version is not on crates.io. Exit with 1 and no list
    /// when a crate is in no state to be released
    #[arg(long, group = COMMAND, conflicts_with_all = ["files", "json"])]
    to_release: bool,
}

impl Args {
    /// The tag the release to gate is made from, `None` when it is given none.
    fn release_tag(&self) -> Option<&str> {
        self.release_gate.as_deref().filter(|from| *from != HEAD)
    }
}

/// How a command prints the statuses.
#[derive(Clone, Copy)]
enum Format {
    /// A table, then what is left to do.
    Table {
        /// Whether to list the changed files.
        files: bool,
    },
    /// The reports as they are, which have the changed files.
    Json,
}

/// What the commands derive the statuses from: the released crates, their history and what
/// crates.io has of them.
struct Sources<'a> {
    workspace: &'a Workspace,
    vcs: &'a dyn Vcs,
    registry: &'a dyn CrateRegistry,
}

/// Why no verdict could be given.
#[derive(Debug, PartialEq, Eq)]
pub enum Error {
    /// The command line asks for something that cannot be done.
    Usage(String),
    /// crates.io could not be asked for the published versions.
    Registry(String),
    /// Git or cargo failed, or the repository is not in a state that can be judged.
    Fatal(String),
}

impl Error {
    fn exit_code(&self) -> i32 {
        match self {
            // As a gate that says no: either way the answer is not a yes.
            Error::Fatal(_) => 1,
            Error::Usage(_) | Error::Registry(_) => 2,
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Usage(message) | Error::Registry(message) | Error::Fatal(message) => {
                f.write_str(message)
            }
        }
    }
}

impl From<std::io::Error> for Error {
    fn from(error: std::io::Error) -> Self {
        Error::Fatal(format!("could not print the report: {error}"))
    }
}

/// Whether every selected crate passed the gate.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Accepted,
    Rejected,
}

/// Run the command on this repository, return the exit code of the process: 0 unless a gate
/// rejects a crate (1) or no verdict can be given (1 or 2, see [`Error`]).
pub fn run(args: &Args) -> i32 {
    let verdict = Workspace::load(&project_root()).and_then(|workspace| {
        let git = Git::new(&workspace.root);
        execute(
            args,
            &workspace,
            &git,
            &CratesIo,
            &mut std::io::stdout().lock(),
        )
    });
    match verdict {
        Ok(Verdict::Accepted) => 0,
        Ok(Verdict::Rejected) => 1,
        Err(error) => {
            eprintln!("{error}");
            error.exit_code()
        }
    }
}

/// Run the command `args` asks for, on the crates it selects.
fn execute(
    args: &Args,
    workspace: &Workspace,
    vcs: &dyn Vcs,
    registry: &dyn CrateRegistry,
    out: &mut dyn Write,
) -> Result<Verdict, Error> {
    let unknown: BTreeSet<&str> = args
        .crates
        .iter()
        .map(String::as_str)
        .filter(|name| workspace.get(name).is_none())
        .collect();
    if !unknown.is_empty() {
        return Err(Error::Usage(format!(
            "not released from this repo: {}",
            Vec::from_iter(unknown).join(", ")
        )));
    }
    let names: Vec<&str> = workspace
        .names()
        .filter(|name| {
            args.crates.is_empty() || args.crates.iter().any(|selected| selected == name)
        })
        .collect();

    let sources = Sources {
        workspace,
        vcs,
        registry,
    };
    let format = if args.json {
        Format::Json
    } else {
        Format::Table { files: args.files }
    };

    // At most one of these flags is set, see `COMMAND`.
    if args.mermaid {
        commands::mermaid(workspace, out)
    } else if args.release_gate.is_some() {
        commands::release_gate(&sources, &names, args.release_tag(), format, out)
    } else if let Some(base) = &args.pr_gate {
        commands::pr_gate(&sources, &names, base, format, out)
    } else if args.to_release {
        commands::to_release(&sources, &names, out)
    } else {
        commands::report(&sources, &names, format, out)
    }
}

/// Prefix of the release tags of the crate `name`.
fn tag_prefix(name: &str) -> &str {
    TAG_PREFIXES
        .iter()
        .find(|(krate, _)| *krate == name)
        .map_or(name, |(_, prefix)| prefix)
}
