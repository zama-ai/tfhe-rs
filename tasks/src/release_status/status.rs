//! The verdict on one crate: is it released, and if not, what is missing.

use super::git::Vcs;
use super::workspace::ReleaseCrate;
use super::{Error, tag_prefix};
use cargo_metadata::semver::Version;
use serde::{Serialize, Serializer};
use std::cmp::Ordering;
use std::fmt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Status {
    /// The manifest version is on crates.io and the crate did not change since.
    AlreadyPublished,
    /// The manifest version is on crates.io and the crate changed since.
    NeedsBump,
    /// The manifest version is not on crates.io and its tag is not on HEAD: there is none, or it
    /// is on another commit.
    NeedsTag,
    /// The manifest version is not on crates.io and its tag is on HEAD.
    NeedsPublish,
    /// The manifest, the tags and crates.io contradict each other, the report has the detail.
    Mismatch,
}

impl Status {
    pub fn as_str(self) -> &'static str {
        match self {
            Status::AlreadyPublished => "OK",
            Status::NeedsBump => "BUMP",
            Status::NeedsTag => "TAG",
            Status::NeedsPublish => "PUBLISH",
            Status::Mismatch => "MISMATCH",
        }
    }

    /// Whether the crate is to release: it changed since its release, or the version it declares
    /// is not on crates.io.
    pub fn awaits_release(self) -> bool {
        match self {
            Status::NeedsBump | Status::NeedsTag | Status::NeedsPublish => true,
            Status::AlreadyPublished | Status::Mismatch => false,
        }
    }
}

impl fmt::Display for Status {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.pad(self.as_str())
    }
}

impl Serialize for Status {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// The release status of one crate. Printed as is by `--json`, so the names and the order of the
/// fields are part of the interface of the tool.
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Report {
    #[serde(rename = "crate")]
    pub name: String,
    /// Version declared by the manifest of the working tree.
    pub version: String,
    /// Newest version on crates.io.
    pub published: Option<String>,
    /// What the crate is compared to: its last release, or the base of the pull request.
    pub baseline_tag: Option<String>,
    /// Tag a release of `version` is made from.
    pub tag: String,
    /// Whether the repository has `tag`, on HEAD or on another commit.
    pub tag_exists: bool,
    pub manifest: String,
    /// Files of the crate that differ from `baseline_tag`.
    pub changed_files: Vec<String>,
    pub status: Status,
    /// What is wrong when the status is MISMATCH, empty otherwise.
    pub detail: String,
    /// Released crates this one depends on.
    pub dependencies: Vec<String>,
}

impl Report {
    /// Whether the version is tagged on another commit than HEAD, which is then not the commit
    /// to release it from.
    pub fn is_tagged_elsewhere(&self) -> bool {
        self.status == Status::NeedsTag && self.tag_exists
    }

    /// Why the crate is not ready for a release whose gate rejects it.
    pub fn why_not_ready(&self) -> String {
        match self.status {
            Status::AlreadyPublished => "this version is already on crates.io".to_owned(),
            Status::NeedsBump => {
                "this version is already on crates.io and the crate changed since".to_owned()
            }
            Status::NeedsTag if self.tag_exists => {
                format!("its tag {} is on another commit than HEAD", self.tag)
            }
            Status::NeedsTag => "no tag names this version".to_owned(),
            // Ready: no release rejects it.
            Status::NeedsPublish => String::new(),
            Status::Mismatch => self.detail.clone(),
        }
    }
}

/// Judge `krate` from the `tags` of the repository and the versions `published` on crates.io.
///
/// Without a `base` the crate is compared to its last release. With one, the base of a pull
/// request, it is compared to that commit and only judged when it changed since.
pub fn crate_status(
    krate: &ReleaseCrate,
    tags: &[String],
    published: &[Version],
    base: Option<&str>,
    vcs: &dyn Vcs,
) -> Result<Report, Error> {
    let version = &krate.version;
    let prefix = tag_prefix(&krate.name);

    let mut releases: Vec<Version> = tags
        .iter()
        .filter_map(|tag| release_version(prefix, tag))
        .collect();
    releases.sort_by(Version::cmp_precedence);
    // The baseline is the newest release that is not newer than the manifest, so that a release
    // branch compares against its own last dot release rather than against a later release made
    // on main. Tags are not filtered by reachability because squash-merging leaves release tags
    // off the branch they landed on. `base` overrides all of this for the pull request gate.
    let last_release = releases
        .iter()
        .rfind(|release| release.cmp_precedence(version) != Ordering::Greater);
    let baseline = match base {
        Some(base) => Some(base.to_owned()),
        None => last_release.map(|release| format!("{prefix}-{release}")),
    };
    let tag = format!("{prefix}-{version}");
    let tag_exists = releases.contains(version);

    let mut changed = match &baseline {
        Some(baseline) => vcs.changed_files(baseline, &krate.directory)?,
        None => Vec::new(),
    };
    if let Some(baseline) = &baseline
        && changed.contains(&krate.manifest)
        && !consumers_see_a_difference(vcs, baseline, &krate.manifest)?
    {
        changed.retain(|path| path != &krate.manifest);
    }

    let latest = newest(published);
    // A release branch legitimately sits below the latest version published from main, so only a
    // release on the manifest's own line means it is stale.
    let line_latest = newest(
        published
            .iter()
            .filter(|release| release_line(release) == release_line(version)),
    );

    let (status, detail) = if base.is_some() && changed.is_empty() {
        // A crate the pull request does not touch is never its problem.
        (Status::AlreadyPublished, String::new())
    } else if published.contains(version) {
        let status = if changed.is_empty() {
            Status::AlreadyPublished
        } else {
            Status::NeedsBump
        };
        (status, String::new())
    } else if let Some(line_latest) =
        line_latest.filter(|latest| version.cmp_precedence(latest) == Ordering::Less)
    {
        (
            Status::Mismatch,
            format!("manifest version is behind crates.io ({line_latest})"),
        )
    } else if tag_exists {
        match declared_version(vcs, &tag, &krate.manifest)? {
            Some(at_tag) if at_tag != version.to_string() => (
                Status::Mismatch,
                format!("tag {tag} points at a commit declaring version {at_tag}"),
            ),
            None => (
                Status::Mismatch,
                format!("tag {tag} points at a commit without {}", krate.manifest),
            ),
            // A release publishes HEAD: the tag names what is published only when it is on it.
            Some(_) if vcs.is_on_head(&tag)? => (Status::NeedsPublish, String::new()),
            Some(_) => awaiting_its_tag(vcs, krate)?,
        }
    } else {
        awaiting_its_tag(vcs, krate)?
    };

    Ok(Report {
        name: krate.name.clone(),
        version: version.to_string(),
        published: latest.map(Version::to_string),
        baseline_tag: baseline,
        tag,
        tag_exists,
        manifest: krate.manifest.clone(),
        changed_files: changed,
        status,
        detail,
        dependencies: krate.dependencies.clone(),
    })
}

/// The verdict on a crate whose version is not on crates.io and whose tag is not on HEAD.
fn awaiting_its_tag(vcs: &dyn Vcs, krate: &ReleaseCrate) -> Result<(Status, String), Error> {
    // The version is read from the working tree but the tag would land on HEAD, so an
    // uncommitted bump would tag the version it replaces.
    Ok(match declared_version(vcs, "HEAD", &krate.manifest)? {
        Some(at_head) if at_head == krate.version.to_string() => (Status::NeedsTag, String::new()),
        Some(at_head) => (
            Status::Mismatch,
            format!("HEAD declares version {at_head}, commit the bump before tagging"),
        ),
        None => (
            Status::Mismatch,
            format!(
                "HEAD has no {}, commit the crate before tagging",
                krate.manifest
            ),
        ),
    })
}

/// Version released by `tag` if it is a release tag of the crate tagged with `prefix`.
fn release_version(prefix: &str, tag: &str) -> Option<Version> {
    // `tfhe-versionable-derive-0.8.0` starts like a tag of tfhe-versionable, what follows the
    // prefix is not a version though.
    let version = tag.strip_prefix(prefix)?.strip_prefix('-')?;
    Version::parse(version).ok()
}

/// Newest of `versions` as semver orders them: 1.0.0-alpha.9 < 1.0.0-alpha.10 < 1.0.0.
fn newest<'a>(versions: impl IntoIterator<Item = &'a Version>) -> Option<&'a Version> {
    versions
        .into_iter()
        .max_by(|left, right| left.cmp_precedence(right))
}

/// Major and minor of `version`, identifying the line it is released from: 1.6.5 and
/// 1.6.0-alpha.0 belong to the 1.6 line, 1.8.0 does not.
fn release_line(version: &Version) -> (u64, u64) {
    (version.major, version.minor)
}

/// Whether `manifest` differs between `baseline` and HEAD in a way that a consumer of the
/// published crate can observe.
fn consumers_see_a_difference(
    vcs: &dyn Vcs,
    baseline: &str,
    manifest: &str,
) -> Result<bool, Error> {
    let (Some(before), Some(after)) = (
        vcs.file_at(baseline, manifest)?,
        vcs.file_at("HEAD", manifest)?,
    ) else {
        // The crate was added or removed in between.
        return Ok(true);
    };
    Ok(consumer_facing(&before, baseline, manifest)? != consumer_facing(&after, "HEAD", manifest)?)
}

/// Content of a manifest that a consumer of the published crate can observe.
///
/// dev-dependencies only build this repo's own tests and benches, so changing them is not a
/// reason to release a new version.
fn consumer_facing(text: &str, rev: &str, manifest: &str) -> Result<toml::Table, Error> {
    let mut parsed = parse_manifest(text, rev, manifest)?;
    parsed.remove("dev-dependencies");
    if let Some(toml::Value::Table(targets)) = parsed.get_mut("target") {
        for (_, target) in targets.iter_mut() {
            if let toml::Value::Table(target) = target {
                target.remove("dev-dependencies");
            }
        }
    }
    Ok(parsed)
}

/// Version declared by `manifest` at `rev`, `None` when there is no such file at `rev`.
fn declared_version(vcs: &dyn Vcs, rev: &str, manifest: &str) -> Result<Option<String>, Error> {
    let Some(text) = vcs.file_at(rev, manifest)? else {
        return Ok(None);
    };
    let parsed = parse_manifest(&text, rev, manifest)?;
    match parsed
        .get("package")
        .and_then(|package| package.get("version"))
    {
        Some(toml::Value::String(version)) => Ok(Some(version.clone())),
        _ => Err(Error::Fatal(format!(
            "{manifest} at {rev} does not declare the version of its package"
        ))),
    }
}

fn parse_manifest(text: &str, rev: &str, manifest: &str) -> Result<toml::Table, Error> {
    text.parse()
        .map_err(|error| Error::Fatal(format!("cannot read {manifest} at {rev}:\n{error}")))
}
