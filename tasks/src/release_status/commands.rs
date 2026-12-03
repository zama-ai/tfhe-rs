//! The commands of the release status, one function each: a run executes exactly one of them.
//!
//! A command owns its code path from what it reads to what it prints and to its verdict, so that
//! one can change without the others. What the commands share is in the helpers at the end of
//! this file.

use super::crate_registry::CrateRegistry;
use super::git::Vcs;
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

/// Gate a release made from HEAD: reject unless each crate of `names` is released, or tagged on
/// HEAD at a version crates.io does not have, with its dependencies on crates.io or in `names`
/// too.
///
/// With `tag`, the tag the release is made from, each crate of `names` also has to be named by it
/// and not released yet. In practice this is called for single crates 
pub(super) fn release_gate(
    sources: &Sources,
    names: &[&str],
    tag: Option<&str>,
    format: Format,
    out: &mut dyn Write,
) -> Result<Verdict, Error> {
    if let Some(tag) = tag {
        if tag.is_empty() {
            // An empty tag is an error, it is not the same as giving no tag
            return Err(Error::Usage(
                "--release-gate got an empty tag: give the tag the release is made from, or none \
                to check against HEAD"
                    .to_owned(),
            ));
        }
        // Offline, so a tag naming the wrong crate fails before any crates.io call.
        for name in names {
            let krate = released(sources.workspace, name)?;
            writeln!(out, "{}", check_release_tag(tag, krate)?)?;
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
            // Already on crates.io: nothing to publish, acceptable when no tag is given.
            // When a specific tag is given we are asked to verify that it's not already published.
            Status::AlreadyPublished => tag.is_none(),
            // Not ready to publish
            Status::NeedsBump | Status::NeedsTag | Status::Mismatch => false,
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
            print_lines(out, render::not_ready(&rejected, tag))?;
        }
    }
    Ok(if rejected.is_empty() {
        Verdict::Accepted
    } else {
        Verdict::Rejected
    })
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
    let accepted = reports.iter().all(|report| {
        matches!(
            report.status,
            Status::AlreadyPublished | Status::NeedsTag | Status::NeedsPublish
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
