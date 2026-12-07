//! The commands of the release status, one function each: a run executes exactly one of them.
//!
//! A command owns its code path from what it reads to what it prints and to its verdict, so that
//! one can change without the others. What the commands share is in the helpers at the end of
//! this file.

use super::crate_registry::CrateRegistry;
use super::git::Vcs;
use super::status::{Report, Status, crate_status};
use super::workspace::{ReleaseCrate, Workspace};
use super::{Error, Format, Sources, Verdict, render};
use cargo_metadata::semver::Version;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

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

/// Gate a release made from HEAD: reject unless each crate of `names` is released, or tagged on
/// HEAD at a version crates.io does not have, with its dependencies on crates.io or in `names`
/// too.
///
/// With `from`, the ref the release is made from. It is checked to be the commit checked out for
/// consistency (i.e. if the requested commit does not match, we error out with indicating the
/// inconsistent state). Each crate of `names` also has to not released yet when a reference is
/// given.
///
/// In practice this is called for single crates to check they are releasable individually.
///
/// When the gate accepts, the crates to publish are written to `publish_list` if given, so that
/// the release publishes what the gate judged.
pub(super) fn release_gate(
    sources: &Sources,
    names: &[&str],
    from: Option<&str>,
    publish_list: Option<&Path>,
    format: Format,
    out: &mut dyn Write,
) -> Result<Verdict, Error> {
    if let Some(from) = from {
        if from.is_empty() {
            // An empty ref is an error, it is not the same as giving no ref
            return Err(Error::Usage(
                "--release-gate got an empty ref: give the ref the release is made from, or none \
                to check against HEAD"
                    .to_owned(),
            ));
        }
        if from.starts_with('-') {
            // Git would take it for one of its options.
            return Err(Error::Usage(format!(
                "--release-gate: `{from}` is not a git revision"
            )));
        }
        // The statuses are computed on the commit checked out: when `from` points at it, a tag
        // on HEAD is a tag on `from`.
        if !sources.vcs.is_head(from)? {
            return Err(Error::Fatal(format!(
                "the release is made from {from}, which is not the commit checked out: check it \
                out first"
            )));
        }
    }

    let tags = release_tags(sources.vcs)?;
    let reports = crate_statuses(sources, names, &tags, None)?;
    // cargo publish needs the dependencies of a crate on crates.io, which the release only takes
    // care of for the ones it publishes.
    let mut unselected = BTreeSet::new();
    for name in names {
        let dependencies = &released(sources.workspace, name)?.dependencies;
        unselected.extend(
            dependencies
                .iter()
                .map(String::as_str)
                .filter(|dependency| !names.contains(dependency)),
        );
    }
    let unselected_published = published_versions(sources.registry, &Vec::from_iter(unselected))?;

    let mut rejected = Vec::new();
    for report in &reports {
        let accepted = match report.status {
            // Tagged on HEAD at a version crates.io does not have yet.
            Status::NeedsPublish => true,
            // Already on crates.io: nothing to publish, acceptable when no ref is given (grouped
            // "unguided" release).
            // When a specific ref is given we are asked to verify that it's not already published.
            Status::AlreadyPublished => from.is_none(),
            // Not ready to publish
            Status::NeedsBump | Status::NeedsTag | Status::Mismatch => false,
            Status::PrUntouched => return Err(inconsistent_release_status(report)),
        };
        if !accepted {
            rejected.push((report, report.why_not_ready()));
        } else if report.status == Status::NeedsPublish {
            let krate = released(sources.workspace, &report.name)?;
            let unavailable =
                unavailable_dependencies(krate, names, sources.workspace, &unselected_published)?;
            if !unavailable.is_empty() {
                rejected.push((report, render::needs(&unavailable)));
            }
        }
    }

    match format {
        Format::Json => print_json(out, &reports)?,
        Format::Table { files } => {
            print_lines(out, render::table(&reports))?;
            // A gate only answers its own question: the steps of a release are left out.
            print_lines(out, render::actions(&reports, files, true))?;
            print_lines(out, render::not_ready_to_release(&rejected, from))?;
        }
    }
    if !rejected.is_empty() {
        return Ok(Verdict::Rejected);
    }
    if let Some(path) = publish_list {
        // In the order of the reports, which is the order to publish them.
        let to_publish: Vec<&str> = reports
            .iter()
            .filter(|report| report.status == Status::NeedsPublish)
            .map(|report| report.name.as_str())
            .collect();
        std::fs::write(path, format!("{}\n", to_publish.join(" "))).map_err(|error| {
            Error::Fatal(format!("could not write {}: {error}", path.display()))
        })?;
    }
    Ok(Verdict::Accepted)
}

/// Dependencies of `krate` that cargo would not find when publishing it: the ones that are neither
/// in `names`, which the release publishes before it, nor on crates.io as `published` tells.
fn unavailable_dependencies<'a>(
    krate: &ReleaseCrate,
    names: &[&str],
    workspace: &'a Workspace,
    published: &BTreeMap<&str, Vec<Version>>,
) -> Result<Vec<&'a ReleaseCrate>, Error> {
    let mut unavailable = Vec::new();
    for name in &krate.dependencies {
        let dependency = released(workspace, name)?;
        let on_crates_io = published
            .get(name.as_str())
            .is_some_and(|versions| versions.contains(&dependency.version));
        if !names.contains(&name.as_str()) && !on_crates_io {
            unavailable.push(dependency);
        }
    }
    Ok(unavailable)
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
    // NeedsTag means the bump was made, which is what the gate asked for, and an untouched crate is
    // not the pull request's doing.
    let accepted = reports.iter().all(|report| {
        matches!(
            report.status,
            Status::PrUntouched | Status::NeedsTag | Status::NeedsPublish
        )
    });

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
    let tags = release_tags(sources.vcs)?;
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
    let mut awaiting_release = Vec::new();
    for report in &reports {
        if awaits_release(report)? {
            awaiting_release.push(report.name.as_str());
        }
    }
    writeln!(out, "{}", awaiting_release.join(" "))?;
    Ok(Verdict::Accepted)
}

/// Whether the crate of `report` is to release: it changed since its release, or the version it
/// declares is not on crates.io.
fn awaits_release(report: &Report) -> Result<bool, Error> {
    match report.status {
        Status::NeedsBump | Status::NeedsTag | Status::NeedsPublish => Ok(true),
        Status::AlreadyPublished => Ok(false),
        // Neither tells whether the crate is to release.
        Status::Mismatch | Status::PrUntouched => Err(inconsistent_release_status(report)),
    }
}

// -------------------------------------------------------------------------------------------------
// HELPERS SHARED BY THE COMMANDS
// -------------------------------------------------------------------------------------------------

fn inconsistent_release_status(report: &Report) -> Error {
    Error::Fatal(format!(
        "{} status is inconsistent with release checks, aborting.",
        report.name
    ))
}

fn released<'a>(workspace: &'a Workspace, name: &str) -> Result<&'a ReleaseCrate, Error> {
    workspace
        .get(name)
        .ok_or_else(|| Error::Fatal(format!("{name} is not released from this repo")))
}

/// The tags of the repository, which have to include the release tags.
fn release_tags(vcs: &dyn Vcs) -> Result<Vec<String>, Error> {
    let tags = vcs.tags()?;
    if tags.is_empty() {
        // Rather than a verdict: without a release to compare it to, a crate whose version is on
        // crates.io passes for unchanged.
        return Err(Error::Fatal(
            "this clone has no tags, and the release tags are what tells which crates changed \
            since their release: fetch them (`fetch-depth: 0` with actions/checkout)"
                .to_owned(),
        ));
    }
    Ok(tags)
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
