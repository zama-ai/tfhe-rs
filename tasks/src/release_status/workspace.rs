//! The crates this repository releases, as `cargo metadata` describes them.

use super::Error;
use cargo_metadata::camino::Utf8Path;
use cargo_metadata::semver::Version;
use cargo_metadata::{DependencyKind, MetadataCommand};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

/// A crate published on crates.io from this repository.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReleaseCrate {
    pub name: String,
    /// Version declared by the manifest of the working tree.
    pub version: Version,
    /// Path of the manifest from the root of the repository.
    pub manifest: String,
    /// Directory of the crate from the root of the repository.
    pub directory: String,
    /// Released crates this one depends on, dev-dependencies excluded, sorted.
    pub dependencies: Vec<String>,
}

/// The released crates of the workspace, which is every package cargo may publish on crates.io.
pub struct Workspace {
    pub root: PathBuf,
    crates: BTreeMap<String, ReleaseCrate>,
}

impl Workspace {
    pub fn new(root: impl Into<PathBuf>, crates: impl IntoIterator<Item = ReleaseCrate>) -> Self {
        Self {
            root: root.into(),
            crates: crates
                .into_iter()
                .map(|krate| (krate.name.clone(), krate))
                .collect(),
        }
    }

    /// Read the workspace `root` belongs to.
    pub fn load(root: &Path) -> Result<Self, Error> {
        // --locked keeps this read-only: without it a stale Cargo.lock would be rewritten just by
        // asking for the crate versions.
        let metadata = MetadataCommand::new()
            .current_dir(root)
            .no_deps()
            .other_options(vec!["--locked".to_owned()])
            .exec()
            .map_err(|error| {
                Error::Fatal(format!(
                    "{error}\nIf Cargo.lock is out of date, run `make update_cargo_lock`."
                ))
            })?;

        let released: Vec<_> = metadata
            .packages
            .iter()
            .filter(|package| is_released(package.publish.as_deref()))
            .collect();
        let names: BTreeSet<&str> = released
            .iter()
            .map(|package| package.name.as_str())
            .collect();

        let mut crates = Vec::with_capacity(released.len());
        for package in &released {
            let manifest = relative_path(&metadata.workspace_root, &package.manifest_path)?;
            let directory = match manifest.rsplit_once('/') {
                Some((directory, _)) => directory.to_owned(),
                None => ".".to_owned(),
            };
            let dependencies: BTreeSet<&str> = package
                .dependencies
                .iter()
                .filter(|dependency| dependency.kind != DependencyKind::Development)
                .map(|dependency| dependency.name.as_str())
                .filter(|name| names.contains(name))
                .collect();
            crates.push(ReleaseCrate {
                name: package.name.to_string(),
                version: package.version.clone(),
                manifest,
                directory,
                dependencies: dependencies.into_iter().map(str::to_owned).collect(),
            });
        }
        Ok(Self::new(metadata.workspace_root.as_std_path(), crates))
    }

    /// Names of the released crates, sorted.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.crates.keys().map(String::as_str)
    }

    pub fn get(&self, name: &str) -> Option<&ReleaseCrate> {
        self.crates.get(name)
    }

    /// `names` sorted so that a crate comes after the crates it depends on.
    ///
    /// Only the dependencies between the crates of `names` are considered.
    pub fn publish_order<'a>(&'a self, names: &[&'a str]) -> Vec<&'a str> {
        let selected: BTreeSet<&str> = names.iter().copied().collect();
        let mut ordered = Vec::with_capacity(selected.len());
        let mut done = BTreeSet::new();
        while ordered.len() < selected.len() {
            let mut ready: Vec<&str> = selected
                .iter()
                .copied()
                .filter(|name| !done.contains(name))
                .filter(|name| {
                    self.selected_dependencies(name, &selected)
                        .all(|dependency| done.contains(dependency))
                })
                .collect();
            if ready.is_empty() {
                // A dependency cycle has no order: list what is left rather than never end.
                ready = selected.difference(&done).copied().collect();
            }
            done.extend(ready.iter().copied());
            ordered.extend(ready);
        }
        ordered
    }

    /// Dependencies between the crates of `names` with the transitive ones removed, which keeps
    /// the graph readable.
    ///
    /// A dependency is kept only when it cannot already be reached through another one, so
    /// `tfhe -> tfhe-versionable` is dropped in favour of
    /// `tfhe -> tfhe-zk-pok -> tfhe-safe-serialize -> tfhe-versionable`.
    pub fn pruned_dependencies<'a>(&'a self, names: &[&'a str]) -> BTreeMap<&'a str, Vec<&'a str>> {
        let selected: BTreeSet<&str> = names.iter().copied().collect();
        let mut reachable: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut kept = BTreeMap::new();
        // The publish order guarantees that a crate is visited after its dependencies.
        for name in self.publish_order(names) {
            let direct: Vec<&str> = self.selected_dependencies(name, &selected).collect();
            let indirect: BTreeSet<&str> = direct
                .iter()
                .filter_map(|dependency| reachable.get(dependency))
                .flatten()
                .copied()
                .collect();
            kept.insert(
                name,
                direct
                    .iter()
                    .copied()
                    .filter(|dependency| !indirect.contains(dependency))
                    .collect(),
            );
            let mut all = indirect;
            all.extend(direct);
            reachable.insert(name, all);
        }
        kept
    }

    /// Dependencies of `name` that belong to `selected`, sorted.
    fn selected_dependencies<'a, 's>(
        &'a self,
        name: &str,
        selected: &'s BTreeSet<&str>,
    ) -> impl Iterator<Item = &'a str> + use<'a, 's> {
        self.crates
            .get(name)
            .into_iter()
            .flat_map(|krate| &krate.dependencies)
            .map(String::as_str)
            .filter(|dependency| selected.contains(dependency))
    }
}

/// Whether cargo may publish a package with this `publish` key on crates.io.
///
/// `cargo metadata` reports no value when the key is absent, an empty list for `publish = false`
/// and the registries otherwise.
pub(super) fn is_released(publish: Option<&[String]>) -> bool {
    match publish {
        None => true,
        Some(registries) => registries.iter().any(|registry| registry == "crates-io"),
    }
}

/// `path` from `root`, written the way git writes paths.
pub(super) fn relative_path(root: &Utf8Path, path: &Utf8Path) -> Result<String, Error> {
    let relative = path
        .strip_prefix(root)
        .map_err(|_| Error::Fatal(format!("{path} is not in the workspace {root}")))?;
    Ok(relative
        .components()
        .map(|component| component.as_str())
        .collect::<Vec<_>>()
        .join("/"))
}
