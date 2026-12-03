use super::super::Error;
use super::super::workspace::{Workspace, is_released, relative_path};
use super::testing::{TempDir, krate};
use crate::utils::project_root;
use cargo_metadata::camino::Utf8Path;
use cargo_metadata::semver::Version;

fn workspace(crates: &[(&str, &[&str])]) -> Workspace {
    Workspace::new(
        "/repo",
        crates
            .iter()
            .map(|(name, dependencies)| krate(name, "1.0.0", dependencies)),
    )
}

#[test]
fn only_what_cargo_may_publish_on_crates_io_is_released() {
    let registries = |names: &[&str]| names.iter().map(|n| n.to_string()).collect::<Vec<_>>();

    assert!(is_released(None));
    assert!(!is_released(Some(&[])));
    assert!(is_released(Some(&registries(&["crates-io"]))));
    assert!(is_released(Some(&registries(&["private", "crates-io"]))));
    assert!(!is_released(Some(&registries(&["private"]))));
}

#[test]
fn paths_are_relative_to_the_root_with_forward_slashes() {
    let root = Utf8Path::new("/repo");
    assert_eq!(
        relative_path(
            root,
            Utf8Path::new("/repo/utils/tfhe-versionable/Cargo.toml")
        )
        .unwrap(),
        "utils/tfhe-versionable/Cargo.toml"
    );
    assert_eq!(
        relative_path(root, Utf8Path::new("/repo/Cargo.toml")).unwrap(),
        "Cargo.toml"
    );
    assert!(relative_path(root, Utf8Path::new("/elsewhere/Cargo.toml")).is_err());
}

#[test]
fn publish_order_puts_dependencies_first() {
    let workspace = workspace(&[
        ("tfhe", &["tfhe-csprng", "tfhe-versionable", "tfhe-fft"]),
        ("tfhe-csprng", &["tfhe-versionable"]),
        ("tfhe-fft", &[]),
        ("tfhe-versionable", &["tfhe-versionable-derive"]),
        ("tfhe-versionable-derive", &[]),
    ]);
    let names: Vec<&str> = workspace.names().collect();

    // Crates that are ready at the same time come in alphabetical order.
    assert_eq!(
        workspace.publish_order(&names),
        [
            "tfhe-fft",
            "tfhe-versionable-derive",
            "tfhe-versionable",
            "tfhe-csprng",
            "tfhe"
        ]
    );
}

#[test]
fn publish_order_only_looks_at_the_selected_crates() {
    let workspace = workspace(&[
        ("tfhe", &["tfhe-csprng"]),
        ("tfhe-csprng", &["tfhe-versionable"]),
        ("tfhe-versionable", &[]),
    ]);

    // tfhe-csprng is not selected: nothing orders tfhe after tfhe-versionable.
    assert_eq!(
        workspace.publish_order(&["tfhe-versionable", "tfhe"]),
        ["tfhe", "tfhe-versionable"]
    );
    assert_eq!(
        workspace.publish_order(&["tfhe", "tfhe-csprng"]),
        ["tfhe-csprng", "tfhe"]
    );
    assert!(workspace.publish_order(&[]).is_empty());
}

#[test]
fn publish_order_ends_on_a_dependency_cycle() {
    let workspace = workspace(&[("a", &["b"]), ("b", &["a"]), ("c", &[])]);

    assert_eq!(workspace.publish_order(&["a", "b", "c"]), ["c", "a", "b"]);
    // Not a panic either.
    assert_eq!(workspace.pruned_dependencies(&["a", "b", "c"]).len(), 3);
}

#[test]
fn pruned_dependencies_drop_what_is_reachable_otherwise() {
    let workspace = workspace(&[
        (
            "tfhe",
            &["tfhe-safe-serialize", "tfhe-versionable", "tfhe-zk-pok"],
        ),
        ("tfhe-safe-serialize", &["tfhe-versionable"]),
        ("tfhe-versionable", &[]),
        ("tfhe-zk-pok", &["tfhe-safe-serialize", "tfhe-versionable"]),
    ]);
    let names: Vec<&str> = workspace.names().collect();

    let kept = workspace.pruned_dependencies(&names);
    assert_eq!(kept["tfhe"], ["tfhe-zk-pok"]);
    assert_eq!(kept["tfhe-zk-pok"], ["tfhe-safe-serialize"]);
    assert_eq!(kept["tfhe-safe-serialize"], ["tfhe-versionable"]);
    assert!(kept["tfhe-versionable"].is_empty());
}

#[test]
fn workspace_is_read_from_cargo() {
    let package = |name: &str, rest: &str| {
        format!("[package]\nname = \"{name}\"\nversion = \"1.2.3\"\nedition = \"2021\"\n{rest}")
    };
    let directory = TempDir::new();
    directory.write(
        "Cargo.toml",
        "[workspace]\nresolver = \"2\"\nmembers = [\"released\", \"utils/*\", \"private\"]\n",
    );
    directory.write(
        "released/Cargo.toml",
        &package(
            "released",
            "[dependencies]\n\
            dependency = { version = \"1.2.3\", path = \"../utils/dependency\" }\n\
            private = { path = \"../private\" }\n\
            [dev-dependencies]\n\
            only-for-tests = { path = \"../utils/only-for-tests\" }\n\
            [build-dependencies]\n\
            only-for-build = { version = \"1.2.3\", path = \"../utils/only-for-build\" }\n\
            [target.'cfg(unix)'.dependencies]\n\
            only-for-unix = { version = \"1.2.3\", path = \"../utils/only-for-unix\" }\n",
        ),
    );
    directory.write("utils/dependency/Cargo.toml", &package("dependency", ""));
    directory.write(
        "utils/only-for-tests/Cargo.toml",
        &package("only-for-tests", "publish = [\"crates-io\"]\n"),
    );
    directory.write(
        "utils/only-for-build/Cargo.toml",
        &package("only-for-build", ""),
    );
    directory.write(
        "utils/only-for-unix/Cargo.toml",
        &package("only-for-unix", ""),
    );
    directory.write(
        "utils/elsewhere/Cargo.toml",
        &package("elsewhere", "publish = [\"another-registry\"]\n"),
    );
    directory.write(
        "private/Cargo.toml",
        &package("private", "publish = false\n"),
    );
    for member in [
        "released",
        "utils/dependency",
        "utils/only-for-tests",
        "utils/only-for-build",
        "utils/only-for-unix",
        "utils/elsewhere",
        "private",
    ] {
        directory.write(&format!("{member}/src/lib.rs"), "");
    }

    let workspace = Workspace::load(directory.path()).unwrap();

    // Neither `private` nor `elsewhere` may be published on crates.io.
    assert_eq!(
        workspace.names().collect::<Vec<_>>(),
        [
            "dependency",
            "only-for-build",
            "only-for-tests",
            "only-for-unix",
            "released"
        ]
    );
    let released = workspace.get("released").unwrap();
    assert_eq!(released.version, Version::new(1, 2, 3));
    assert_eq!(released.manifest, "released/Cargo.toml");
    assert_eq!(released.directory, "released");
    // Whatever builds the published crate counts, what only builds its tests does not.
    assert_eq!(
        released.dependencies,
        ["dependency", "only-for-build", "only-for-unix"]
    );
    let dependency = workspace.get("dependency").unwrap();
    assert_eq!(dependency.manifest, "utils/dependency/Cargo.toml");
    assert_eq!(dependency.directory, "utils/dependency");
    assert!(dependency.dependencies.is_empty());
}

#[test]
fn workspace_that_cargo_cannot_read_is_reported() {
    let directory = TempDir::new();
    directory.write("Cargo.toml", "not a manifest");

    assert!(matches!(
        Workspace::load(directory.path()),
        Err(Error::Fatal(_))
    ));
}

/// The real thing: this very repository is read, whatever crates it releases by then.
#[test]
fn this_repository_is_read() {
    let workspace = Workspace::load(&project_root()).unwrap();

    let tfhe = workspace.get("tfhe").expect("tfhe is released");
    assert_eq!(tfhe.manifest, "tfhe/Cargo.toml");
    assert_eq!(tfhe.directory, "tfhe");
    assert!(tfhe.dependencies.is_sorted());
    // This very crate has `publish = false`.
    assert!(workspace.get("tasks").is_none());

    let names: Vec<&str> = workspace.names().collect();
    assert!(names.is_sorted());
    let order = workspace.publish_order(&names);
    assert_eq!(order.len(), names.len());
    for (position, name) in order.iter().enumerate() {
        for dependency in &workspace.get(name).unwrap().dependencies {
            assert!(
                order[..position].contains(&dependency.as_str()),
                "{dependency} has to be published before {name}"
            );
        }
    }
}
