use super::super::{Error, Verdict};
use super::testing::{FakeRegistry, FakeRepo, TempDir, manifest};
use super::{args, registry, repo, run_on, tagged_repo};
use std::fs;

#[test]
fn report_never_rejects() {
    // tfhe-csprng changed after its release without a bump.
    let repo = repo().change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(&args(&[]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(
        out,
        "\
crate                    manifest  crates.io  baseline                       changes  status
tfhe-csprng              0.10.0    0.10.0     tfhe-csprng-0.10.0             1        BUMP
tfhe-versionable-derive  0.8.2     0.8.2      tfhe-versionable-derive-0.8.2  0        OK
tfhe                     1.1.0     1.0.0      tfhe-rs-1.0.0                  1        TAG
tfhe-versionable         0.8.2     0.8.2      tfhe-versionable-0.8.2         0        OK

Changed without a version bump:
  tfhe-csprng: 1 changed file(s) since tfhe-csprng-0.10.0, bump tfhe-csprng/Cargo.toml

Bumped but not tagged, create the tags in this order:
  git tag -s -a -m \"tfhe 1.1.0 release\" tfhe-rs-1.1.0 && git push origin tag tfhe-rs-1.1.0
"
    );
}

#[test]
fn selected_crates_are_the_only_ones_reported() {
    let (verdict, out) = run_on(&args(&["--crates", "tfhe-csprng"]), &repo(), &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(
        out,
        "\
crate        manifest  crates.io  baseline            changes  status
tfhe-csprng  0.10.0    0.10.0     tfhe-csprng-0.10.0  0        OK

Nothing to do: every released crate is up to date on crates.io.
"
    );
}

#[test]
fn crate_that_was_never_published_is_reported() {
    let registry = FakeRegistry::default().publish("tfhe", &["1.0.0"]);
    let repo = repo().on_head(&["tfhe-csprng-0.10.0"]).file(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng/Cargo.toml",
        &manifest("0.10.0", ""),
    );
    let (verdict, out) = run_on(&args(&["--crates", "tfhe-csprng"]), &repo, &registry);

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(
        out.contains("tfhe-csprng  0.10.0    -          tfhe-csprng-0.10.0  0        PUBLISH"),
        "{out}"
    );
}

#[test]
fn json_report_has_every_selected_crate_in_publish_order() {
    let (verdict, out) = run_on(
        &args(&["--json", "--crates", "tfhe", "tfhe-csprng"]),
        &repo(),
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Accepted));
    let reports: serde_json::Value = serde_json::from_str(&out).unwrap();
    let reports = reports.as_array().unwrap();
    assert_eq!(reports.len(), 2);
    assert_eq!(reports[0]["crate"], "tfhe-csprng");
    assert_eq!(reports[0]["status"], "OK");
    assert_eq!(reports[1]["crate"], "tfhe");
    assert_eq!(reports[1]["status"], "TAG");
    assert_eq!(reports[1]["dependencies"][0], "tfhe-csprng");
    assert_eq!(reports[1]["changed_files"][0], "tfhe/src/lib.rs");
    assert!(out.starts_with("[\n  {\n    \"crate\": \"tfhe-csprng\","));
}

#[test]
fn report_lists_the_changed_files_on_demand() {
    // tfhe-csprng changed after its release without a bump.
    let repo = repo().change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(&args(&["--files"]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(
        out.contains("bump tfhe-csprng/Cargo.toml\n      tfhe-csprng/src/lib.rs\n"),
        "{out}"
    );
    // Unlike a gate, the report goes on with the steps of a release.
    assert!(out.contains("git tag"), "{out}");
}

#[test]
fn mermaid_graph_shows_every_released_crate() {
    let (verdict, out) = run_on(
        &args(&["--mermaid", "--crates", "tfhe"]),
        &repo(),
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(out.contains("    tfhe_csprng --> tfhe\n"), "{out}");
    assert!(
        out.contains("    tfhe_versionable_derive --> tfhe_versionable\n"),
        "{out}"
    );
}

#[test]
fn release_gate_accepts_a_tagged_crate_that_is_not_published() {
    let (verdict, out) = run_on(
        &args(&["--release-gate", "tfhe-rs-1.1.0", "--crates", "tfhe"]),
        &tagged_repo(),
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(
        out,
        "\
crate  manifest  crates.io  baseline       changes  status
tfhe   1.1.0     1.0.0      tfhe-rs-1.1.0  0        PUBLISH
"
    );
}

#[test]
fn release_gate_rejects_what_is_not_ready() {
    // Not tagged.
    let (verdict, out) = run_on(
        &args(&["--release-gate", "HEAD", "--crates", "tfhe"]),
        &repo(),
        &registry(),
    );
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with("\n\ntfhe is not ready to release from HEAD: no tag names this version\n"),
        "{out}"
    );

    // Already published.
    let (verdict, out) = run_on(
        &args(&[
            "--release-gate",
            "tfhe-csprng-0.10.0",
            "--crates",
            "tfhe-csprng",
        ]),
        &repo().on_head(&["tfhe-csprng-0.10.0"]),
        &registry(),
    );
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe-csprng is not ready to release from tfhe-csprng-0.10.0: this version \
            is already on crates.io\n"
        ),
        "{out}"
    );

    // Tagged on a commit that declares another version.
    let repo = tagged_repo().file("tfhe-rs-1.1.0", "tfhe/Cargo.toml", &manifest("1.0.0", ""));
    let (verdict, out) = run_on(
        &args(&["--release-gate", "tfhe-rs-1.1.0", "--crates", "tfhe"]),
        &repo,
        &registry(),
    );
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe is not ready to release from tfhe-rs-1.1.0: tag tfhe-rs-1.1.0 points \
            at a commit declaring version 1.0.0\n"
        ),
        "{out}"
    );
}

#[test]
fn release_gate_refuses_a_ref_that_is_not_head() {
    // The tag of a previous release, and a ref that does not exist.
    for from in ["tfhe-rs-1.0.0", "v1.1.0"] {
        let (verdict, out) = run_on(
            &args(&["--release-gate", from, "--crates", "tfhe"]),
            &tagged_repo(),
            &registry(),
        );

        let error = verdict.unwrap_err();
        assert_eq!(
            error,
            Error::Fatal(format!(
                "the release is made from {from}, which is not the commit checked out: check it \
                out first"
            ))
        );
        assert_eq!(error.exit_code(), 1);
        assert!(out.is_empty());
    }
}

#[test]
fn release_gate_refuses_an_empty_ref() {
    let (verdict, out) = run_on(
        &args(&["--release-gate", "", "--crates", "tfhe-csprng"]),
        &repo(),
        &registry(),
    );

    assert!(matches!(verdict, Err(Error::Usage(_))), "{verdict:?}");
    assert!(out.is_empty());
}

#[test]
fn release_gate_refuses_a_ref_that_reads_as_an_option() {
    let (verdict, out) = run_on(
        &args(&["--release-gate=--output=x", "--crates", "tfhe"]),
        &repo(),
        &registry(),
    );

    assert!(matches!(verdict, Err(Error::Usage(_))), "{verdict:?}");
    assert!(out.is_empty());
}

#[test]
fn release_gate_checks_the_own_tag_of_each_crate_whatever_the_ref_is_named() {
    // tfhe-versionable and tfhe-versionable-derive 0.8.2 are not on crates.io, and released
    // together from the tag of tfhe-versionable.
    let registry = FakeRegistry::default()
        .publish("tfhe", &["1.0.0"])
        .publish("tfhe-csprng", &["0.10.0"]);
    let repo = repo()
        .file(
            "tfhe-versionable-0.8.2",
            "tfhe-versionable/Cargo.toml",
            &manifest("0.8.2", ""),
        )
        .file(
            "tfhe-versionable-derive-0.8.2",
            "tfhe-versionable-derive/Cargo.toml",
            &manifest("0.8.2", ""),
        )
        .file(
            "HEAD",
            "tfhe-versionable-derive/Cargo.toml",
            &manifest("0.8.2", ""),
        );
    let derive_from_versionable = args(&[
        "--release-gate",
        "tfhe-versionable-0.8.2",
        "--crates",
        "tfhe-versionable-derive",
    ]);

    // Both tags are on the commit checked out.
    let both_on_head = repo.on_head(&["tfhe-versionable-0.8.2", "tfhe-versionable-derive-0.8.2"]);
    let (verdict, out) = run_on(&derive_from_versionable, &both_on_head, &registry);
    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(out.ends_with("0        PUBLISH\n"), "{out}");

    // The tag of tfhe-versionable-derive is on another commit.
    let only_versionable = both_on_head.on_head(&["tfhe-versionable-0.8.2"]);
    let (verdict, out) = run_on(&derive_from_versionable, &only_versionable, &registry);
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe-versionable-derive is not ready to release from tfhe-versionable-0.8.2: \
            its tag tfhe-versionable-derive-0.8.2 is on another commit than HEAD\n"
        ),
        "{out}"
    );
}

#[test]
fn release_gate_lists_the_changed_files_on_demand() {
    // tfhe-csprng changed after its release without a bump.
    let repo = repo().on_head(&["tfhe-csprng-0.10.0"]).change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(
        &args(&[
            "--files",
            "--release-gate",
            "tfhe-csprng-0.10.0",
            "--crates",
            "tfhe-csprng",
        ]),
        &repo,
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.contains("bump tfhe-csprng/Cargo.toml\n      tfhe-csprng/src/lib.rs\n"),
        "{out}"
    );
    assert!(
        out.ends_with(
            "\n\ntfhe-csprng is not ready to release from tfhe-csprng-0.10.0: this version \
            is already on crates.io and the crate changed since\n"
        ),
        "{out}"
    );
}

#[test]
fn release_gate_prints_the_reports_as_json_on_demand() {
    let (verdict, out) = run_on(
        &args(&["--json", "--release-gate", "HEAD", "--crates", "tfhe"]),
        &repo(),
        &registry(),
    );

    // The format changes nothing to the verdict: tfhe is not tagged.
    assert_eq!(verdict, Ok(Verdict::Rejected));
    // The reports are all there is to read: no sentence tells why the crate is not ready.
    let reports: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(reports.as_array().unwrap().len(), 1);
    assert_eq!(reports[0]["crate"], "tfhe");
    assert_eq!(reports[0]["status"], "TAG");
}

#[test]
fn release_gate_without_a_tag_accepts_crates_that_are_released_or_tagged() {
    // tfhe is tagged and not published, the other crates are released.
    let (verdict, out) = run_on(&args(&["--release-gate"]), &tagged_repo(), &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(
        out,
        "\
crate                    manifest  crates.io  baseline                       changes  status
tfhe-csprng              0.10.0    0.10.0     tfhe-csprng-0.10.0             0        OK
tfhe-versionable-derive  0.8.2     0.8.2      tfhe-versionable-derive-0.8.2  0        OK
tfhe                     1.1.0     1.0.0      tfhe-rs-1.1.0                  0        PUBLISH
tfhe-versionable         0.8.2     0.8.2      tfhe-versionable-0.8.2         0        OK
"
    );

    // Nothing is left to publish: a release run again once its crates are out is not stopped.
    let registry = registry().publish("tfhe", &["1.0.0", "1.1.0"]);
    let (verdict, out) = run_on(&args(&["--release-gate"]), &tagged_repo(), &registry);
    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(!out.contains("PUBLISH"), "{out}");
}

#[test]
fn release_gate_without_a_tag_rejects_what_is_neither_released_nor_tagged() {
    let gate = args(&["--release-gate"]);
    let csprng_changed = |repo: FakeRepo| {
        repo.change(
            "tfhe-csprng-0.10.0",
            "tfhe-csprng",
            &["tfhe-csprng/src/lib.rs"],
        )
    };

    // tfhe is bumped and not tagged.
    let (verdict, out) = run_on(&gate, &repo(), &registry());
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with("\n\ntfhe is not ready to release: no tag names this version\n"),
        "{out}"
    );

    // tfhe is tagged, tfhe-csprng changed after its release without a bump.
    let (verdict, out) = run_on(&gate, &csprng_changed(tagged_repo()), &registry());
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe-csprng is not ready to release: this version is already on crates.io \
            and the crate changed since\n"
        ),
        "{out}"
    );

    // Both at once: every crate in the way is told, in the order of the report.
    let (verdict, out) = run_on(&gate, &csprng_changed(repo()), &registry());
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe-csprng is not ready to release: this version is already on crates.io \
            and the crate changed since\n\
            tfhe is not ready to release: no tag names this version\n"
        ),
        "{out}"
    );

    // 1.1.1 is out, and the manifest of tfhe declares a 1.1.0 that is not.
    let ahead = registry().publish("tfhe", &["1.0.0", "1.1.1"]);
    let (verdict, out) = run_on(&gate, &tagged_repo(), &ahead);
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe is not ready to release: manifest version is behind crates.io (1.1.1)\n"
        ),
        "{out}"
    );
}

#[test]
fn tag_on_another_commit_does_not_make_head_ready_to_publish() {
    // The tag of tfhe 1.1.0 exists, on another commit than HEAD.
    let repo = tagged_repo().on_head(&[]);
    let (verdict, out) = run_on(&args(&["--release-gate"]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert_eq!(
        out,
        "\
crate                    manifest  crates.io  baseline                       changes  status
tfhe-csprng              0.10.0    0.10.0     tfhe-csprng-0.10.0             0        OK
tfhe-versionable-derive  0.8.2     0.8.2      tfhe-versionable-derive-0.8.2  0        OK
tfhe                     1.1.0     1.0.0      tfhe-rs-1.1.0                  0        TAG
tfhe-versionable         0.8.2     0.8.2      tfhe-versionable-0.8.2         0        OK

tfhe is not ready to release: its tag tfhe-rs-1.1.0 is on another commit than HEAD
"
    );

    let (verdict, out) = run_on(
        &args(&["--release-gate", "tfhe-rs-1.1.0", "--crates", "tfhe"]),
        &repo,
        &registry(),
    );
    assert!(matches!(verdict, Err(Error::Fatal(_))), "{verdict:?}");
    assert!(out.is_empty());

    // The report tells where the release is to make from, not to tag HEAD.
    let (verdict, out) = run_on(&args(&[]), &repo, &registry());
    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(
        out.ends_with(
            "\n\nTagged on another commit than HEAD, release these from their tag in this \
            order:\n  tfhe from tag tfhe-rs-1.1.0\n"
        ),
        "{out}"
    );
    assert!(!out.contains("git tag"), "{out}");
}

#[test]
fn release_gate_only_judges_the_selected_crates() {
    // tfhe is bumped and not tagged.
    let (verdict, out) = run_on(
        &args(&["--release-gate", "--crates", "tfhe-csprng"]),
        &repo(),
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(!out.contains("not ready"), "{out}");
}

#[test]
fn release_gate_does_not_need_a_published_dependency_to_be_selected() {
    // tfhe depends on tfhe-csprng 0.10.0, which is on crates.io.
    let only_tfhe = args(&["--release-gate", "--crates", "tfhe"]);
    let (verdict, out) = run_on(&only_tfhe, &tagged_repo(), &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(
        out,
        "\
crate  manifest  crates.io  baseline       changes  status
tfhe   1.1.0     1.0.0      tfhe-rs-1.1.0  0        PUBLISH
"
    );

    // Being on crates.io is all that is asked of it: it is only judged when selected.
    let repo = tagged_repo().change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, _) = run_on(&only_tfhe, &repo, &registry());
    assert_eq!(verdict, Ok(Verdict::Accepted));
}

#[test]
fn release_gate_needs_a_dependency_that_is_not_published_to_be_selected() {
    // tfhe-csprng 0.10.0 is not on crates.io, and tagged.
    let registry = FakeRegistry::default().publish("tfhe", &["1.0.0"]);
    let tagged = tagged_repo().file(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng/Cargo.toml",
        &manifest("0.10.0", ""),
    );
    let ready = tagged.on_head(&["tfhe-rs-1.1.0", "tfhe-csprng-0.10.0"]);

    let (verdict, out) = run_on(
        &args(&["--release-gate", "--crates", "tfhe"]),
        &ready,
        &registry,
    );
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert_eq!(
        out,
        "\
crate  manifest  crates.io  baseline       changes  status
tfhe   1.1.0     1.0.0      tfhe-rs-1.1.0  0        PUBLISH

tfhe is not ready to release: needs tfhe-csprng 0.10.0 on crates.io or released along with it
"
    );

    // The same goes for a release that is told its tag.
    let (verdict, out) = run_on(
        &args(&["--release-gate", "tfhe-rs-1.1.0", "--crates", "tfhe"]),
        &ready,
        &registry,
    );
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe is not ready to release from tfhe-rs-1.1.0: needs tfhe-csprng 0.10.0 on \
            crates.io or released along with it\n"
        ),
        "{out}"
    );

    // Selected as well, it is published before tfhe.
    let both = args(&["--release-gate", "--crates", "tfhe", "tfhe-csprng"]);
    let (verdict, out) = run_on(&both, &ready, &registry);
    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(
        out,
        "\
crate        manifest  crates.io  baseline            changes  status
tfhe-csprng  0.10.0    -          tfhe-csprng-0.10.0  0        PUBLISH
tfhe         1.1.0     1.0.0      tfhe-rs-1.1.0       0        PUBLISH
"
    );

    // Selected and not ready, it is what stops the release: tfhe is not told about it.
    let not_ready = ready.on_head(&["tfhe-rs-1.1.0"]).file(
        "HEAD",
        "tfhe-csprng/Cargo.toml",
        &manifest("0.10.0", ""),
    );
    let (verdict, out) = run_on(&both, &not_ready, &registry);
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "PUBLISH\n\ntfhe-csprng is not ready to release: its tag tfhe-csprng-0.10.0 is on \
            another commit than HEAD\n"
        ),
        "{out}"
    );
}

#[test]
fn release_gate_writes_the_crates_to_publish_when_it_accepts() {
    let dir = TempDir::new();
    let list = dir.path().join("crates_to_publish");
    let gate = |crates: &[&str]| {
        let mut command_line = vec!["--release-gate", "--publish-list", list.to_str().unwrap()];
        if !crates.is_empty() {
            command_line.push("--crates");
            command_line.extend(crates);
        }
        args(&command_line)
    };

    // tfhe-csprng 0.10.0 and tfhe 1.1.0 are tagged on HEAD and not on crates.io.
    let unpublished_csprng = FakeRegistry::default().publish("tfhe", &["1.0.0"]);
    let ready = tagged_repo()
        .file(
            "tfhe-csprng-0.10.0",
            "tfhe-csprng/Cargo.toml",
            &manifest("0.10.0", ""),
        )
        .on_head(&["tfhe-rs-1.1.0", "tfhe-csprng-0.10.0"]);
    let (verdict, _) = run_on(&gate(&["tfhe", "tfhe-csprng"]), &ready, &unpublished_csprng);
    assert_eq!(verdict, Ok(Verdict::Accepted));
    // In the order to publish them, whatever the order they are selected in.
    assert_eq!(fs::read_to_string(&list).unwrap(), "tfhe-csprng tfhe\n");

    // The released crates are not in the list.
    let (verdict, _) = run_on(&gate(&[]), &tagged_repo(), &registry());
    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(fs::read_to_string(&list).unwrap(), "tfhe\n");

    // Nothing left to publish.
    let published = registry().publish("tfhe", &["1.0.0", "1.1.0"]);
    let (verdict, _) = run_on(&gate(&[]), &tagged_repo(), &published);
    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(fs::read_to_string(&list).unwrap(), "\n");
}

#[test]
fn release_gate_writes_no_list_when_it_rejects() {
    let dir = TempDir::new();
    let list = dir.path().join("crates_to_publish");

    // tfhe is not tagged.
    let (verdict, _) = run_on(
        &args(&["--release-gate", "--publish-list", list.to_str().unwrap()]),
        &repo(),
        &registry(),
    );
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(!list.exists());
}

#[test]
fn release_gate_asks_crates_io_about_the_dependencies_that_are_not_selected() {
    let registry = registry().unreachable("tfhe-csprng");
    let (verdict, out) = run_on(
        &args(&["--release-gate", "--crates", "tfhe"]),
        &tagged_repo(),
        &registry,
    );

    let error = verdict.unwrap_err();
    assert!(matches!(error, Error::Registry(_)), "{error:?}");
    assert!(out.is_empty());

    // A report of tfhe has no use for them.
    let (verdict, _) = run_on(&args(&["--crates", "tfhe"]), &tagged_repo(), &registry);
    assert_eq!(verdict, Ok(Verdict::Accepted));
}

#[test]
fn release_gate_from_a_ref_without_a_selection_wants_every_crate_to_publish() {
    // tfhe is tagged and not published, the other crates are released.
    let (verdict, out) = run_on(
        &args(&["--release-gate", "tfhe-rs-1.1.0"]),
        &tagged_repo(),
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe-csprng is not ready to release from tfhe-rs-1.1.0: this version is \
            already on crates.io\n\
            tfhe-versionable-derive is not ready to release from tfhe-rs-1.1.0: this version is \
            already on crates.io\n\
            tfhe-versionable is not ready to release from tfhe-rs-1.1.0: this version is \
            already on crates.io\n"
        ),
        "{out}"
    );
}

#[test]
fn release_gate_without_a_tag_lists_the_changed_files_on_demand() {
    // tfhe-csprng changed after its release without a bump.
    let repo = tagged_repo().change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(&args(&["--files", "--release-gate"]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\nChanged without a version bump:\n  \
            tfhe-csprng: 1 changed file(s) since tfhe-csprng-0.10.0, bump tfhe-csprng/Cargo.toml\n      \
            tfhe-csprng/src/lib.rs\n\n\
            tfhe-csprng is not ready to release: this version is already on crates.io and the \
            crate changed since\n"
        ),
        "{out}"
    );

    let (_, out) = run_on(&args(&["--release-gate"]), &repo, &registry());
    assert!(!out.contains("tfhe-csprng/src/lib.rs"), "{out}");
}

#[test]
fn release_gate_without_a_tag_prints_the_reports_as_json_on_demand() {
    // tfhe is bumped and not tagged.
    let (verdict, out) = run_on(&args(&["--json", "--release-gate"]), &repo(), &registry());

    // The verdict is the one of the gate, the reports are all that is printed.
    assert_eq!(verdict, Ok(Verdict::Rejected));
    let reports: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(reports.as_array().unwrap().len(), 4);
    assert_eq!(reports[2]["crate"], "tfhe");
    assert_eq!(reports[2]["status"], "TAG");
}

#[test]
fn release_gate_needs_the_release_tags() {
    // What a shallow clone looks like: every crate passes for never released. With all of them
    // on crates.io, tfhe-csprng passes for unchanged although it is not.
    let registry = registry().publish("tfhe", &["1.0.0", "1.1.0"]);
    let repo = repo().tags(&[]).change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(&args(&["--release-gate"]), &repo, &registry);

    let error = verdict.unwrap_err();
    assert!(matches!(error, Error::Fatal(_)), "{error:?}");
    assert_eq!(error.exit_code(), 1);
    assert!(out.is_empty());
}

#[test]
fn release_in_progress_does_not_stop_the_other_commits() {
    // What main and the pull requests see while tfhe 1.1.0 is released from its tag: they are
    // past the tagged commit, and one of them changes tfhe.
    let repo = tagged_repo()
        .on_head(&[])
        .change("HEAD^1", "tfhe", &["tfhe/src/lib.rs"]);

    // The version is still to release, which the dry run of a publication starts from.
    let (verdict, out) = run_on(&args(&["--to-release"]), &repo, &registry());
    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(out, "tfhe\n");

    // And the bump the pull request gate asks for is made.
    let (verdict, _) = run_on(&args(&["--pr-gate", "HEAD^1"]), &repo, &registry());
    assert_eq!(verdict, Ok(Verdict::Accepted));
}

#[test]
fn pull_request_gate_rejects_a_change_without_a_bump() {
    let repo = repo().change("HEAD^1", "tfhe-csprng", &["tfhe-csprng/src/lib.rs"]);
    let (verdict, out) = run_on(
        &args(&["--files", "--pr-gate", "HEAD^1"]),
        &repo,
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert_eq!(
        out,
        "\
crate                    manifest  crates.io  baseline  changes  status
tfhe-csprng              0.10.0    0.10.0     HEAD^1    1        BUMP
tfhe-versionable-derive  0.8.2     0.8.2      HEAD^1    0        PR UNTOUCHED - OK
tfhe                     1.1.0     1.0.0      HEAD^1    0        PR UNTOUCHED - OK
tfhe-versionable         0.8.2     0.8.2      HEAD^1    0        PR UNTOUCHED - OK

Changed without a version bump:
  tfhe-csprng: 1 changed file(s) since HEAD^1, bump tfhe-csprng/Cargo.toml
      tfhe-csprng/src/lib.rs
"
    );
}

#[test]
fn pull_request_gate_accepts_a_change_with_a_bump() {
    // tfhe changed, and 1.1.0 is not on crates.io.
    let repo = repo().change("HEAD^1", "tfhe", &["tfhe/src/lib.rs"]);
    let (verdict, out) = run_on(&args(&["--pr-gate", "HEAD^1"]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert!(out.contains("tfhe                     1.1.0     1.0.0      HEAD^1    1        TAG"));
    // The steps of a release are not what the gate was asked.
    assert!(!out.contains("git tag"), "{out}");
}

#[test]
fn pull_request_gate_defaults_to_the_fork_point() {
    let repo =
        repo()
            .fork_point("abc123^")
            .change("abc123^", "tfhe-csprng", &["tfhe-csprng/src/lib.rs"]);
    let (verdict, out) = run_on(&args(&["--pr-gate"]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(out.contains("since abc123^"), "{out}");

    // Without a fork point there is no verdict, which is not a pass.
    let (verdict, _) = run_on(&args(&["--pr-gate"]), &self::repo(), &registry());
    assert_eq!(verdict.unwrap_err().exit_code(), 1);
}

#[test]
fn pull_request_gate_refuses_a_base_that_reads_as_an_option() {
    let (verdict, _) = run_on(&args(&["--pr-gate=--output=x"]), &repo(), &registry());

    assert!(matches!(verdict, Err(Error::Usage(_))), "{verdict:?}");
}

#[test]
fn pull_request_gate_prints_the_reports_as_json_on_demand() {
    let repo = repo().change("HEAD^1", "tfhe-csprng", &["tfhe-csprng/src/lib.rs"]);
    let (verdict, out) = run_on(
        &args(&["--json", "--pr-gate", "HEAD^1"]),
        &repo,
        &registry(),
    );

    // The format changes nothing to the verdict: tfhe-csprng changed without a bump.
    assert_eq!(verdict, Ok(Verdict::Rejected));
    let reports: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(reports.as_array().unwrap().len(), 4);
    assert_eq!(reports[0]["crate"], "tfhe-csprng");
    assert_eq!(reports[0]["status"], "BUMP");
    assert_eq!(reports[0]["baseline_tag"], "HEAD^1");
    assert_eq!(reports[0]["changed_files"][0], "tfhe-csprng/src/lib.rs");
}

#[test]
fn unreachable_registry_is_not_a_verdict() {
    let (verdict, out) = run_on(
        &args(&["--pr-gate", "HEAD^1"]),
        &repo(),
        &registry().unreachable("tfhe-csprng"),
    );

    let error = verdict.unwrap_err();
    assert!(matches!(error, Error::Registry(_)), "{error:?}");
    assert_eq!(error.exit_code(), 2);
    assert!(out.is_empty());
}

#[test]
fn to_release_lists_what_changed_or_is_not_published() {
    // tfhe-csprng changed after its release without a bump, tfhe is bumped and not tagged.
    let repo = repo().change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(&args(&["--to-release"]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    // Nothing else is printed: the line is what a command takes its crates from. tfhe comes
    // after the tfhe-csprng it depends on, the crates that are released are left out.
    assert_eq!(out, "tfhe-csprng tfhe\n");
}

#[test]
fn to_release_lists_a_tagged_crate() {
    let repo = repo().tags(&["tfhe-rs-1.0.0", "tfhe-rs-1.1.0"]).file(
        "tfhe-rs-1.1.0",
        "tfhe/Cargo.toml",
        &manifest("1.1.0", ""),
    );
    let (verdict, out) = run_on(&args(&["--to-release"]), &repo, &registry());

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(out, "tfhe\n");
}

#[test]
fn to_release_is_an_empty_line_once_everything_is_released() {
    let registry = registry().publish("tfhe", &["1.0.0", "1.1.0"]);
    let repo = repo().tags(&[
        "tfhe-rs-1.0.0",
        "tfhe-rs-1.1.0",
        "tfhe-csprng-0.10.0",
        "tfhe-versionable-0.8.2",
        "tfhe-versionable-derive-0.8.2",
    ]);
    let (verdict, out) = run_on(&args(&["--to-release"]), &repo, &registry);

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(out, "\n");
}

#[test]
fn to_release_only_lists_the_selected_crates() {
    let repo = repo().change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(
        &args(&["--to-release", "--crates", "tfhe", "tfhe-versionable"]),
        &repo,
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(out, "tfhe\n");
}

#[test]
fn to_release_lists_nothing_on_a_mismatch() {
    // 1.1.1 is out, and the manifest of tfhe declares a 1.1.0 that is not.
    let registry = registry().publish("tfhe", &["1.0.0", "1.1.1"]);
    let repo = repo().change(
        "tfhe-csprng-0.10.0",
        "tfhe-csprng",
        &["tfhe-csprng/src/lib.rs"],
    );
    let (verdict, out) = run_on(&args(&["--to-release"]), &repo, &registry);

    let error = verdict.unwrap_err();
    assert_eq!(
        error,
        Error::Fatal(
            "cannot tell what is to release, to sort out first:\n  \
            tfhe: manifest version is behind crates.io (1.1.1)"
                .to_owned()
        )
    );
    assert_eq!(error.exit_code(), 1);
    // Not even tfhe-csprng, which is fine: a command would go on with the shorter list.
    assert!(out.is_empty());
}

#[test]
fn to_release_needs_the_release_tags() {
    // What a shallow clone looks like: every crate passes for never released.
    let (verdict, out) = run_on(&args(&["--to-release"]), &repo().tags(&[]), &registry());

    let error = verdict.unwrap_err();
    assert!(matches!(error, Error::Fatal(_)), "{error:?}");
    assert_eq!(error.exit_code(), 1);
    assert!(out.is_empty());
}
