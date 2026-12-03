//! The report as a terminal shows it. Everything is returned as lines, an empty one separates
//! two blocks.

use super::status::{Report, Status};
use super::workspace::{ReleaseCrate, Workspace};
use std::collections::BTreeSet;

pub(super) const MERMAID_HEADER: &str = "---
config:
  layout: elk
  elk:
    mergeEdges: true
    nodePlacementStrategy: NETWORK_SIMPLEX
---
flowchart TD";

/// One row per crate, columns aligned.
pub fn table(reports: &[Report]) -> Vec<String> {
    let header = [
        "crate",
        "manifest",
        "crates.io",
        "baseline",
        "changes",
        "status",
    ];
    let mut rows = vec![header.map(str::to_owned)];
    for report in reports {
        let or_dash = |value: &Option<String>| value.clone().unwrap_or_else(|| "-".to_owned());
        let changes = match report.baseline_tag {
            Some(_) => report.changed_files.len().to_string(),
            // Nothing to compare the crate to.
            None => "-".to_owned(),
        };
        rows.push([
            report.name.clone(),
            report.version.clone(),
            or_dash(&report.published),
            or_dash(&report.baseline_tag),
            changes,
            report.status.to_string(),
        ]);
    }

    let widths: [usize; 6] = std::array::from_fn(|column| {
        rows.iter()
            .map(|row| row[column].chars().count())
            .max()
            .unwrap_or(0)
    });
    rows.iter()
        .map(|row| {
            let cells: Vec<String> = row
                .iter()
                .zip(widths)
                .map(|(cell, width)| format!("{cell:<width$}"))
                .collect();
            cells.join("  ").trim_end().to_owned()
        })
        .collect()
}

/// What is left to do for the crates of `reports`.
///
/// A gate only answers its own question: `brief` leaves out the steps of a release.
pub fn actions(reports: &[Report], show_files: bool, brief: bool) -> Vec<String> {
    let having = |status: Status| reports.iter().filter(move |report| report.status == status);
    let mut lines = Vec::new();

    for report in having(Status::Mismatch) {
        lines.push(String::new());
        lines.push(format!("!! {}: {}", report.name, report.detail));
    }

    if having(Status::NeedsBump).next().is_some() {
        lines.push(String::new());
        lines.push("Changed without a version bump:".to_owned());
        for report in having(Status::NeedsBump) {
            lines.push(format!(
                "  {}: {} changed file(s) since {}, bump {}",
                report.name,
                report.changed_files.len(),
                report.baseline_tag.as_deref().unwrap_or("-"),
                report.manifest
            ));
            if show_files {
                for path in &report.changed_files {
                    lines.push(format!("      {path}"));
                }
            }
        }
    }

    if brief {
        return lines;
    }

    let not_tagged = || having(Status::NeedsTag).filter(|report| !report.is_tagged_elsewhere());
    if not_tagged().next().is_some() {
        lines.push(String::new());
        lines.push("Bumped but not tagged, create the tags in this order:".to_owned());
        for report in not_tagged() {
            let tag = &report.tag;
            lines.push(format!(
                "  git tag -s -a -m \"{} {} release\" {tag} && git push origin tag {tag}",
                report.name, report.version
            ));
        }
    }

    let tagged_elsewhere =
        || having(Status::NeedsTag).filter(|report| report.is_tagged_elsewhere());
    if tagged_elsewhere().next().is_some() {
        lines.push(String::new());
        lines.push(
            "Tagged on another commit than HEAD, release these from their tag in this order:"
                .to_owned(),
        );
        for report in tagged_elsewhere() {
            lines.push(format!("  {} from tag {}", report.name, report.tag));
        }
    }

    if having(Status::NeedsPublish).next().is_some() {
        lines.push(String::new());
        lines.push("Tagged but not on crates.io, release these in this order:".to_owned());
        for report in having(Status::NeedsPublish) {
            lines.push(format!("  {} from tag {}", report.name, report.tag));
        }
    }

    let pending: BTreeSet<&str> = having(Status::NeedsTag)
        .chain(having(Status::NeedsPublish))
        .map(|report| report.name.as_str())
        .collect();
    for report in having(Status::NeedsTag).chain(having(Status::NeedsPublish)) {
        let blockers: Vec<&str> = report
            .dependencies
            .iter()
            .map(String::as_str)
            .filter(|dependency| pending.contains(dependency))
            .collect();
        if !blockers.is_empty() {
            lines.push(String::new());
            lines.push(format!(
                "Note: publish {} before {}; cargo publish fails on a dependency that is not on \
                crates.io yet.",
                blockers.join(", "),
                report.name
            ));
        }
    }

    if reports
        .iter()
        .all(|report| report.status == Status::AlreadyPublished)
    {
        lines.push(String::new());
        lines.push("Nothing to do: every released crate is up to date on crates.io.".to_owned());
    }
    lines
}

/// Each crate of `rejected` with why it stops the release, which is made from the ref `from` when
/// there is one.
pub fn not_ready_to_release(rejected: &[(&Report, String)], from: Option<&str>) -> Vec<String> {
    let from = from.map(|from| format!(" from {from}")).unwrap_or_default();
    let mut lines = Vec::new();
    if !rejected.is_empty() {
        lines.push(String::new());
    }
    for (report, why) in rejected {
        lines.push(format!(
            "{} is not ready to release{from}: {why}",
            report.name
        ));
    }
    lines
}

/// Why a crate depending on the crates of `unavailable` is not ready to release.
pub fn needs(unavailable: &[&ReleaseCrate]) -> String {
    let dependencies: Vec<String> = unavailable
        .iter()
        .map(|dependency| format!("{} {}", dependency.name, dependency.version))
        .collect();
    format!(
        "needs {} on crates.io or released along with it",
        dependencies.join(", ")
    )
}

/// The dependencies between the released crates as a Mermaid flowchart, a crate below the crates
/// it depends on.
pub fn mermaid(workspace: &Workspace) -> Vec<String> {
    let names: Vec<&str> = workspace.names().collect();
    let node = |name: &str| name.replace('-', "_");

    let mut lines = vec![MERMAID_HEADER.to_owned()];
    for name in workspace.publish_order(&names) {
        lines.push(format!("    {}[\"{name}\"]", node(name)));
    }
    let dependencies = workspace.pruned_dependencies(&names);
    for name in &names {
        for dependency in dependencies.get(name).into_iter().flatten() {
            lines.push(format!("    {} --> {}", node(dependency), node(name)));
        }
    }
    lines
}
