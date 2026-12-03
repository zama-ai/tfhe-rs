use super::super::Error;
use super::super::status::{Report, Status, crate_status};
use super::super::workspace::ReleaseCrate;
use super::testing::{FakeRepo, krate, manifest, tags, versions};

const MANIFEST: &str = "tfhe-csprng/Cargo.toml";
const SOURCE: &str = "tfhe-csprng/src/lib.rs";
const RELEASE_0_10_0: &str = "tfhe-csprng-0.10.0";

fn csprng(version: &str) -> ReleaseCrate {
    krate("tfhe-csprng", version, &["tfhe-versionable"])
}

/// A repository where tfhe-csprng 0.10.0 was released, and `changed` since.
fn released_then(changed: &[&str]) -> FakeRepo {
    FakeRepo::default().change(RELEASE_0_10_0, "tfhe-csprng", changed)
}

#[test]
fn released_and_untouched_is_ok() {
    let report = crate_status(
        &csprng("0.10.0"),
        &tags(&["tfhe-csprng-0.9.0", RELEASE_0_10_0]),
        &versions(&["0.9.0", "0.10.0"]),
        None,
        &released_then(&[]),
    )
    .unwrap();

    assert_eq!(
        report,
        Report {
            name: "tfhe-csprng".to_owned(),
            version: "0.10.0".to_owned(),
            published: Some("0.10.0".to_owned()),
            baseline_tag: Some(RELEASE_0_10_0.to_owned()),
            tag: RELEASE_0_10_0.to_owned(),
            tag_exists: true,
            manifest: MANIFEST.to_owned(),
            changed_files: vec![],
            status: Status::AlreadyPublished,
            detail: String::new(),
            dependencies: vec!["tfhe-versionable".to_owned()],
        }
    );
}

#[test]
fn released_and_changed_needs_a_bump() {
    let report = crate_status(
        &csprng("0.10.0"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &released_then(&[SOURCE]),
    )
    .unwrap();

    assert_eq!(report.status, Status::NeedsBump);
    assert_eq!(report.changed_files, [SOURCE]);
    assert_eq!(report.baseline_tag.as_deref(), Some(RELEASE_0_10_0));
}

#[test]
fn bumped_needs_a_tag() {
    let repo = released_then(&[MANIFEST, SOURCE])
        .file(RELEASE_0_10_0, MANIFEST, &manifest("0.10.0", ""))
        .file("HEAD", MANIFEST, &manifest("0.10.1", ""));
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::NeedsTag);
    assert_eq!(report.tag, "tfhe-csprng-0.10.1");
    assert!(!report.tag_exists);
    assert_eq!(report.baseline_tag.as_deref(), Some(RELEASE_0_10_0));
    assert_eq!(report.changed_files, [MANIFEST, SOURCE]);
    assert_eq!(report.published.as_deref(), Some("0.10.0"));
}

#[test]
fn tagged_on_head_needs_publishing() {
    let repo = FakeRepo::default().on_head(&["tfhe-csprng-0.10.1"]).file(
        "tfhe-csprng-0.10.1",
        MANIFEST,
        &manifest("0.10.1", ""),
    );
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&[RELEASE_0_10_0, "tfhe-csprng-0.10.1"]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::NeedsPublish);
    assert!(report.tag_exists);
    assert!(!report.is_tagged_elsewhere());
    // Its own tag is the newest release that is not newer than the manifest.
    assert_eq!(report.baseline_tag.as_deref(), Some("tfhe-csprng-0.10.1"));
}

#[test]
fn tagged_on_another_commit_is_not_to_publish_from_head() {
    // HEAD declares the version of a tag that is on another commit, unchanged since or not.
    for changed in [&[][..], &[SOURCE]] {
        let repo = FakeRepo::default()
            .change("tfhe-csprng-0.10.1", "tfhe-csprng", changed)
            .file("tfhe-csprng-0.10.1", MANIFEST, &manifest("0.10.1", ""))
            .file("HEAD", MANIFEST, &manifest("0.10.1", ""));
        let report = crate_status(
            &csprng("0.10.1"),
            &tags(&[RELEASE_0_10_0, "tfhe-csprng-0.10.1"]),
            &versions(&["0.10.0"]),
            None,
            &repo,
        )
        .unwrap();

        assert_eq!(report.status, Status::NeedsTag, "{changed:?}");
        assert!(report.tag_exists);
        assert!(report.is_tagged_elsewhere());
        assert_eq!(
            report.why_not_ready(),
            "its tag tfhe-csprng-0.10.1 is on another commit than HEAD"
        );
        assert_eq!(report.changed_files, changed);
    }
}

#[test]
fn tag_on_another_commit_does_not_excuse_a_bump_that_is_not_committed() {
    let repo = FakeRepo::default()
        .file("tfhe-csprng-0.10.1", MANIFEST, &manifest("0.10.1", ""))
        .file("HEAD", MANIFEST, &manifest("0.10.0", ""));
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&[RELEASE_0_10_0, "tfhe-csprng-0.10.1"]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::Mismatch);
    assert_eq!(
        report.detail,
        "HEAD declares version 0.10.0, commit the bump before tagging"
    );
    assert!(!report.is_tagged_elsewhere());
}

#[test]
fn tag_on_a_commit_declaring_another_version_is_a_mismatch() {
    let repo = FakeRepo::default().file("tfhe-csprng-0.10.1", MANIFEST, &manifest("0.10.0", ""));
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&["tfhe-csprng-0.10.1"]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::Mismatch);
    assert_eq!(
        report.detail,
        "tag tfhe-csprng-0.10.1 points at a commit declaring version 0.10.0"
    );
}

#[test]
fn tag_on_a_commit_without_the_crate_is_a_mismatch() {
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&["tfhe-csprng-0.10.1"]),
        &versions(&["0.10.0"]),
        None,
        &FakeRepo::default(),
    )
    .unwrap();

    assert_eq!(report.status, Status::Mismatch);
    assert_eq!(
        report.detail,
        "tag tfhe-csprng-0.10.1 points at a commit without tfhe-csprng/Cargo.toml"
    );
}

#[test]
fn bump_that_is_not_committed_is_a_mismatch() {
    let repo = FakeRepo::default().file("HEAD", MANIFEST, &manifest("0.10.0", ""));
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::Mismatch);
    assert_eq!(
        report.detail,
        "HEAD declares version 0.10.0, commit the bump before tagging"
    );
}

#[test]
fn crate_that_is_not_committed_is_a_mismatch() {
    let report = crate_status(&csprng("0.1.0"), &[], &[], None, &FakeRepo::default()).unwrap();

    assert_eq!(report.status, Status::Mismatch);
    assert_eq!(
        report.detail,
        "HEAD has no tfhe-csprng/Cargo.toml, commit the crate before tagging"
    );
}

#[test]
fn manifest_behind_crates_io_is_a_mismatch() {
    let repo = FakeRepo::default().file("HEAD", MANIFEST, &manifest("0.10.1", ""));
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0", "0.10.2"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::Mismatch);
    assert_eq!(
        report.detail,
        "manifest version is behind crates.io (0.10.2)"
    );
}

#[test]
fn release_branch_sits_below_the_latest_release() {
    let tfhe = krate("tfhe", "1.8.3", &[]);
    let repo = FakeRepo::default()
        .change("tfhe-rs-1.8.2", "tfhe", &["tfhe/src/lib.rs"])
        .file("HEAD", "tfhe/Cargo.toml", &manifest("1.8.3", ""));
    let report = crate_status(
        &tfhe,
        &tags(&["tfhe-rs-1.8.2", "tfhe-rs-1.9.0"]),
        &versions(&["1.8.2", "1.9.0", "1.9.1"]),
        None,
        &repo,
    )
    .unwrap();

    // 1.9.1 is out, yet 1.8.3 is ahead of everything released on the 1.8 line.
    assert_eq!(report.status, Status::NeedsTag);
    assert_eq!(report.published.as_deref(), Some("1.9.1"));
    // Compared to its own last dot release, not to the later release made on main.
    assert_eq!(report.baseline_tag.as_deref(), Some("tfhe-rs-1.8.2"));
    assert_eq!(report.changed_files, ["tfhe/src/lib.rs"]);
}

#[test]
fn prerelease_of_the_same_line_is_older() {
    let repo = FakeRepo::default().file("HEAD", MANIFEST, &manifest("1.0.0", ""));
    let report = crate_status(
        &csprng("1.0.0"),
        &tags(&["tfhe-csprng-1.0.0-alpha.9", "tfhe-csprng-1.0.0-alpha.10"]),
        &versions(&["1.0.0-alpha.9", "1.0.0-alpha.10"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::NeedsTag);
    // Ordered as semver does: alpha.10 is newer than alpha.9, unlike plain strings.
    assert_eq!(
        report.baseline_tag.as_deref(),
        Some("tfhe-csprng-1.0.0-alpha.10")
    );
    assert_eq!(report.published.as_deref(), Some("1.0.0-alpha.10"));
}

#[test]
fn dev_dependencies_are_not_a_change() {
    let before = manifest(
        "0.10.0",
        "[dependencies]\nserde = \"1.0\"\n\
        [dev-dependencies]\nclap = \"=4.6.6\"\n\
        [target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n\
        [target.'cfg(unix)'.dev-dependencies]\nnix = \"0.29\"\n",
    );
    let after = manifest(
        "0.10.0",
        "[dependencies]\nserde = \"1.0\"\n\
        [dev-dependencies]\nclap = \"=4.6.7\"\ncriterion = \"0.8\"\n\
        [target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n\
        [target.'cfg(unix)'.dev-dependencies]\nnix = \"0.30\"\n",
    );
    let repo = released_then(&[MANIFEST, SOURCE])
        .file(RELEASE_0_10_0, MANIFEST, &before)
        .file("HEAD", MANIFEST, &after);
    let report = crate_status(
        &csprng("0.10.0"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    // The manifest is out of the changes, the rest stays.
    assert_eq!(report.changed_files, [SOURCE]);
    assert_eq!(report.status, Status::NeedsBump);

    let repo = released_then(&[MANIFEST])
        .file(RELEASE_0_10_0, MANIFEST, &before)
        .file("HEAD", MANIFEST, &after);
    let report = crate_status(
        &csprng("0.10.0"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    assert!(report.changed_files.is_empty());
    assert_eq!(report.status, Status::AlreadyPublished);
}

#[test]
fn dependencies_are_a_change() {
    for (before, after) in [
        (
            "[dependencies]\nserde = \"1.0\"\n",
            "[dependencies]\nserde = \"1.1\"\n",
        ),
        (
            "[target.'cfg(unix)'.dependencies]\nlibc = \"0.2\"\n",
            "[target.'cfg(unix)'.dependencies]\nlibc = \"0.3\"\n",
        ),
        (
            "[build-dependencies]\ncmake = \"0.1\"\n",
            "[build-dependencies]\ncmake = \"0.2\"\n",
        ),
        (
            "[features]\ndefault = []\n",
            "[features]\ndefault = [\"a\"]\na = []\n",
        ),
    ] {
        let repo = released_then(&[MANIFEST])
            .file(RELEASE_0_10_0, MANIFEST, &manifest("0.10.0", before))
            .file("HEAD", MANIFEST, &manifest("0.10.0", after));
        let report = crate_status(
            &csprng("0.10.0"),
            &tags(&[RELEASE_0_10_0]),
            &versions(&["0.10.0"]),
            None,
            &repo,
        )
        .unwrap();

        assert_eq!(report.changed_files, [MANIFEST], "{before} -> {after}");
        assert_eq!(report.status, Status::NeedsBump, "{before} -> {after}");
    }
}

#[test]
fn formatting_of_the_manifest_is_not_a_change() {
    let repo = released_then(&[MANIFEST])
        .file(
            RELEASE_0_10_0,
            MANIFEST,
            &manifest(
                "0.10.0",
                "[dependencies]\nserde = \"1.0\"\nlibc = \"0.2\"\n",
            ),
        )
        .file(
            "HEAD",
            MANIFEST,
            &manifest(
                "0.10.0",
                "# sorted\n[dependencies]\nlibc    = \"0.2\"\nserde   = \"1.0\"\n",
            ),
        );
    let report = crate_status(
        &csprng("0.10.0"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::AlreadyPublished);
}

#[test]
fn manifest_that_cannot_be_read_is_an_error() {
    let repo = released_then(&[MANIFEST])
        .file(RELEASE_0_10_0, MANIFEST, "this is = not [toml")
        .file("HEAD", MANIFEST, &manifest("0.10.0", ""));
    let error = crate_status(
        &csprng("0.10.0"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &repo,
    );

    assert!(matches!(error, Err(Error::Fatal(_))), "{error:?}");
}

#[test]
fn manifest_without_its_own_version_is_an_error() {
    let repo = FakeRepo::default().file(
        "HEAD",
        MANIFEST,
        "[package]\nname = \"tfhe-csprng\"\nversion.workspace = true\n",
    );
    let error = crate_status(&csprng("0.10.1"), &[], &[], None, &repo);

    assert!(matches!(error, Err(Error::Fatal(_))), "{error:?}");
}

#[test]
fn pull_request_is_not_judged_on_a_crate_it_does_not_touch() {
    // The crate changed since its release and its manifest is behind crates.io: something is
    // wrong, which is not the doing of a pull request that leaves the crate alone.
    let judge = |base| {
        crate_status(
            &csprng("0.10.1"),
            &tags(&[RELEASE_0_10_0]),
            &versions(&["0.10.0", "0.10.2"]),
            base,
            &released_then(&[SOURCE]),
        )
        .unwrap()
    };
    assert_eq!(judge(None).status, Status::Mismatch);

    let report = judge(Some("HEAD^1"));
    assert_eq!(report.status, Status::AlreadyPublished);
    // The base replaces the last release as what the crate is compared to.
    assert_eq!(report.baseline_tag.as_deref(), Some("HEAD^1"));
    assert!(report.changed_files.is_empty());
}

#[test]
fn release_branch_at_a_published_version_needs_a_bump_once_changed() {
    // A backport lands on a release branch sitting at its last dot release, while main
    // already released the next minor.
    let tfhe = krate("tfhe", "1.8.2", &[]);
    let all_tags = tags(&["tfhe-rs-1.8.1", "tfhe-rs-1.8.2", "tfhe-rs-1.9.0"]);
    let published = versions(&["1.8.1", "1.8.2", "1.9.0"]);

    let untouched = crate_status(&tfhe, &all_tags, &published, None, &FakeRepo::default());
    assert_eq!(untouched.unwrap().status, Status::AlreadyPublished);

    let repo = FakeRepo::default().change("tfhe-rs-1.8.2", "tfhe", &["tfhe/src/lib.rs"]);
    let report = crate_status(&tfhe, &all_tags, &published, None, &repo).unwrap();
    assert_eq!(report.status, Status::NeedsBump);
    assert_eq!(report.baseline_tag.as_deref(), Some("tfhe-rs-1.8.2"));
    assert_eq!(report.published.as_deref(), Some("1.9.0"));

    let repo = FakeRepo::default().change("HEAD^1", "tfhe", &["tfhe/src/lib.rs"]);
    let report = crate_status(&tfhe, &all_tags, &published, Some("HEAD^1"), &repo).unwrap();
    assert_eq!(report.status, Status::NeedsBump);
}

#[test]
fn pull_request_changing_a_published_version_needs_a_bump() {
    let repo = FakeRepo::default().change("HEAD^1", "tfhe-csprng", &[SOURCE]);
    let report = crate_status(
        &csprng("0.10.0"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        Some("HEAD^1"),
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::NeedsBump);
    assert_eq!(report.changed_files, [SOURCE]);
}

#[test]
fn pull_request_changing_a_bumped_version_passes() {
    let repo = FakeRepo::default()
        .change("HEAD^1", "tfhe-csprng", &[SOURCE])
        .file("HEAD", MANIFEST, &manifest("0.10.1", ""));
    let report = crate_status(
        &csprng("0.10.1"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        Some("HEAD^1"),
        &repo,
    )
    .unwrap();

    assert_eq!(report.status, Status::NeedsTag);
}

#[test]
fn pull_request_adding_a_crate_is_judged() {
    // No manifest at the base: the crate does not exist there.
    let repo = FakeRepo::default()
        .change("HEAD^1", "tfhe-csprng", &[MANIFEST, SOURCE])
        .file("HEAD", MANIFEST, &manifest("0.1.0", ""));
    let report = crate_status(&csprng("0.1.0"), &[], &[], Some("HEAD^1"), &repo).unwrap();

    assert_eq!(report.status, Status::NeedsTag);
    assert_eq!(report.changed_files, [MANIFEST, SOURCE]);
    assert_eq!(report.published, None);
}

#[test]
fn never_released_crate_has_no_baseline() {
    let repo = FakeRepo::default().file("HEAD", MANIFEST, &manifest("0.1.0", ""));
    let report = crate_status(&csprng("0.1.0"), &[], &[], None, &repo).unwrap();

    assert_eq!(report.status, Status::NeedsTag);
    assert_eq!(report.baseline_tag, None);
    assert_eq!(report.published, None);
    assert!(report.changed_files.is_empty());
}

#[test]
fn tags_of_other_crates_are_not_releases() {
    let versionable = krate("tfhe-versionable", "0.8.0", &[]);
    let repo = FakeRepo::default().file("HEAD", &versionable.manifest, &manifest("0.8.0", ""));
    let report = crate_status(
        &versionable,
        &tags(&[
            "tfhe-versionable-derive-0.8.0",
            "tfhe-versionable-0.7.0",
            "tfhe-versionable-not-a-version",
            "tfhe-versionable0.8.0",
            "tfhe-rs-0.8.0",
            "0.8.0",
        ]),
        &[],
        None,
        &repo,
    )
    .unwrap();

    assert!(!report.tag_exists);
    assert_eq!(report.status, Status::NeedsTag);
    assert_eq!(
        report.baseline_tag.as_deref(),
        Some("tfhe-versionable-0.7.0")
    );
}

#[test]
fn main_crate_is_tagged_with_the_name_of_the_repository() {
    let repo = FakeRepo::default().file("HEAD", "tfhe/Cargo.toml", &manifest("1.9.0", ""));
    let report = crate_status(
        &krate("tfhe", "1.9.0", &[]),
        &tags(&["tfhe-rs-1.8.2", "tfhe-1.9.0"]),
        &versions(&["1.8.2"]),
        None,
        &repo,
    )
    .unwrap();

    assert_eq!(report.tag, "tfhe-rs-1.9.0");
    assert!(!report.tag_exists);
    assert_eq!(report.baseline_tag.as_deref(), Some("tfhe-rs-1.8.2"));
    assert_eq!(report.status, Status::NeedsTag);
}

#[test]
fn report_is_printed_as_json_with_stable_names() {
    let report = crate_status(
        &csprng("0.10.0"),
        &tags(&[RELEASE_0_10_0]),
        &versions(&["0.10.0"]),
        None,
        &released_then(&[SOURCE]),
    )
    .unwrap();

    assert_eq!(
        serde_json::to_string_pretty(&report).unwrap(),
        r#"{
  "crate": "tfhe-csprng",
  "version": "0.10.0",
  "published": "0.10.0",
  "baseline_tag": "tfhe-csprng-0.10.0",
  "tag": "tfhe-csprng-0.10.0",
  "tag_exists": true,
  "manifest": "tfhe-csprng/Cargo.toml",
  "changed_files": [
    "tfhe-csprng/src/lib.rs"
  ],
  "status": "BUMP",
  "detail": "",
  "dependencies": [
    "tfhe-versionable"
  ]
}"#
    );
}
