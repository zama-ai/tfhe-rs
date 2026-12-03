//! The commands of the release status, one function each: a run executes exactly one of them.
//!
//! A command owns its code path from what it reads to what it prints and to its verdict, so that
//! one can change without the others. What the commands share is in the helpers at the end of
//! this file.

use super::crate_registry::CrateRegistry;
use super::status::{Report, Status, crate_status};
use super::workspace::{ReleaseCrate, Workspace};
use super::{Error, Format, SHARED_TAGS, Sources, Verdict, render, tag_prefix};
use cargo_metadata::semver::Version;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;

/// Print the status of the crates of `names` and what is left to do to release them.
///
/// Only reports: no status is a rejection.
pub(super) fn report(
    sources: &Sources,
    names: &[&str],
    format: Format,
    out: &mut dyn Write,
) -> Result<Verdict, Error> {
    let tags = sources.vcs.tags()?;
    let reports = crate_statuses(sources, names, &tags, None)?;

    match format {
        Format::Json => print_json(out, &reports)?,
        Format::Table { files } => {
            print_lines(out, render::table(&reports))?;
            print_lines(out, render::actions(&reports, files, false))?;
        }
    }
    Ok(Verdict::Accepted)
}

/// Print the dependencies between the released crates as a Mermaid flowchart.
///
/// The graph has every released crate, whichever ones the command line selects.
pub(super) fn mermaid(workspace: &Workspace, out: &mut dyn Write) -> Result<Verdict, Error> {
    print_lines(out, render::mermaid(workspace))?;
    Ok(Verdict::Accepted)
}

/// Gate a release: reject unless every crate of `names` is ready to be released from `tag`.
pub(super) fn release_gate(
    sources: &Sources,
    names: &[&str],
    tag: &str,
    format: Format,
    out: &mut dyn Write,
) -> Result<Verdict, Error> {
    if tag.is_empty() {
        // Not a silent pass: a gate that is not told its tag has nothing to check.
        return Err(Error::Usage(
            "--release-gate needs the tag the release is made from, got an empty one".to_owned(),
        ));
    }
    // Offline, so a tag naming the wrong crate fails before any crates.io call.
    for name in names {
        let krate = released(sources.workspace, name)?;
        writeln!(out, "{}", check_release_tag(tag, krate)?)?;
    }

    let tags = sources.vcs.tags()?;
    let reports = crate_statuses(sources, names, &tags, None)?;
    // A crate ready to release is tagged at a version crates.io does not have yet.
    let rejected: Vec<&Report> = reports
        .iter()
        .filter(|report| report.status != Status::Publish)
        .collect();

    match format {
        Format::Json => print_json(out, &reports)?,
        Format::Table { files } => {
            print_lines(out, render::table(&reports))?;
            // A gate only answers its own question: the steps of a release are left out.
            print_lines(out, render::actions(&reports, files, true))?;
            for report in &rejected {
                writeln!(out, "\n{}", render::not_ready(report, tag))?;
            }
        }
    }
    Ok(if rejected.is_empty() {
        Verdict::Accepted
    } else {
        Verdict::Rejected
    })
}

/// Check the release tag names the crate and the version declared at this commit.
pub(super) fn check_release_tag(tag: &str, krate: &ReleaseCrate) -> Result<String, Error> {
    let mut released_together = BTreeSet::from([krate.name.as_str()]);
    for group in SHARED_TAGS {
        if group.contains(&krate.name.as_str()) {
            released_together.extend(group);
        }
    }
    let expected: BTreeSet<String> = released_together
        .into_iter()
        .map(|name| format!("{}-{}", tag_prefix(name), krate.version))
        .collect();

    if !expected.contains(tag) {
        return Err(Error::Fatal(format!(
            "{tag} does not release {}, expected {}",
            krate.name,
            Vec::from_iter(expected).join(" or ")
        )));
    }
    Ok(format!("{tag} releases {} {}", krate.name, krate.version))
}

/// Gate a pull request: judge the crates of `names` only on what changed since `base`, and
/// reject on a change that comes without a version bump.
///
/// An empty `base` stands for the fork point of the branch.
pub(super) fn pr_gate(
    sources: &Sources,
    names: &[&str],
    base: &str,
    format: Format,
    out: &mut dyn Write,
) -> Result<Verdict, Error> {
    let tags = sources.vcs.tags()?;
    let base = match base {
        "" => sources.vcs.fork_point()?,
        base if base.starts_with('-') => {
            // Git would take it for one of its options.
            return Err(Error::Usage(format!(
                "--pr-gate: `{base}` is not a git revision"
            )));
        }
        base => base.to_owned(),
    };
    let reports = crate_statuses(sources, names, &tags, Some(&base))?;
    // TAG means the bump was made, which is what the gate asked for.
    let accepted = reports
        .iter()
        .all(|report| matches!(report.status, Status::Ok | Status::Tag | Status::Publish));

    match format {
        Format::Json => print_json(out, &reports)?,
        Format::Table { files } => {
            print_lines(out, render::table(&reports))?;
            // A gate only answers its own question: the steps of a release are left out.
            print_lines(out, render::actions(&reports, files, true))?;
        }
    }
    Ok(if accepted {
        Verdict::Accepted
    } else {
        Verdict::Rejected
    })
}

/// Print the names of the crates of `names` that are to release, on one line and in the order to
/// publish them: the ones that changed since their release, bumped or not, and the ones whose
/// version is not on crates.io.
///
/// The crates left out are released, crates.io has them as they are in this repository.
pub(super) fn to_release(
    sources: &Sources,
    names: &[&str],
    out: &mut dyn Write,
) -> Result<Verdict, Error> {
    let tags = sources.vcs.tags()?;
    if tags.is_empty() {
        // Rather than a shorter list: without a release to compare it to, a crate whose version
        // is on crates.io passes for unchanged and is left out.
        return Err(Error::Fatal(
            "this clone has no tags, and the release tags are what tells which crates changed \
            since their release: fetch them (`fetch-depth: 0` with actions/checkout)"
                .to_owned(),
        ));
    }
    let reports = crate_statuses(sources, names, &tags, None)?;

    let unsettled: Vec<String> = reports
        .iter()
        .filter(|report| report.status == Status::Mismatch)
        .map(|report| format!("  {}: {}", report.name, report.detail))
        .collect();
    if !unsettled.is_empty() {
        // Rather than a shorter list: what is released from it would miss these crates.
        return Err(Error::Fatal(format!(
            "cannot tell what is to release, to sort out first:\n{}",
            unsettled.join("\n")
        )));
    }
    let awaiting_release: Vec<&str> = reports
        .iter()
        .filter(|report| report.status.awaits_release())
        .map(|report| report.name.as_str())
        .collect();
    writeln!(out, "{}", awaiting_release.join(" "))?;
    Ok(Verdict::Accepted)
}

// -------------------------------------------------------------------------------------------------
// HELPERS SHARED BY THE COMMANDS
// -------------------------------------------------------------------------------------------------

fn released<'a>(workspace: &'a Workspace, name: &str) -> Result<&'a ReleaseCrate, Error> {
    workspace
        .get(name)
        .ok_or_else(|| Error::Fatal(format!("{name} is not released from this repo")))
}

/// Status of each crate of `names`, in the order to publish them.
///
/// Without a `base` a crate is compared to its last release, with one to that commit: see
/// [`crate_status`].
fn crate_statuses(
    sources: &Sources,
    names: &[&str],
    tags: &[String],
    base: Option<&str>,
) -> Result<Vec<Report>, Error> {
    let published = published_versions(sources.registry, names)?;

    let mut reports = Vec::with_capacity(names.len());
    for name in sources.workspace.publish_order(names) {
        let versions = published.get(name).map(Vec::as_slice).unwrap_or_default();
        reports.push(crate_status(
            released(sources.workspace, name)?,
            tags,
            versions,
            base,
            sources.vcs,
        )?);
    }
    Ok(reports)
}

/// Versions crates.io has of each crate of `names`.
fn published_versions<'a>(
    registry: &dyn CrateRegistry,
    names: &[&'a str],
) -> Result<BTreeMap<&'a str, Vec<Version>>, Error> {
    // One request per crate, so the fetches are worth overlapping.
    std::thread::scope(|scope| {
        let fetches: Vec<_> = names
            .iter()
            .map(|name| (*name, scope.spawn(|| registry.published_versions(name))))
            .collect();
        fetches
            .into_iter()
            .map(|(name, fetch)| {
                let versions = fetch.join().map_err(|_| {
                    Error::Registry(format!("asking crates.io for {name} did not end well"))
                })??;
                Ok((name, versions))
            })
            .collect()
    })
}

fn print_lines(out: &mut dyn Write, lines: Vec<String>) -> Result<(), Error> {
    for line in lines {
        writeln!(out, "{line}")?;
    }
    Ok(())
}

fn print_json(out: &mut dyn Write, reports: &[Report]) -> Result<(), Error> {
    let json = serde_json::to_string_pretty(reports)
        .map_err(|error| Error::Fatal(format!("could not print the report: {error}")))?;
    writeln!(out, "{json}")?;
    Ok(())
}
