use super::super::commands::check_release_tag;
use super::super::{Error, Verdict};
use super::testing::{FakeRegistry, manifest};
use super::{args, registry, repo, run_on, workspace};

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
    let repo = repo().file(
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
    let repo = repo().tags(&["tfhe-rs-1.0.0", "tfhe-rs-1.1.0"]).file(
        "tfhe-rs-1.1.0",
        "tfhe/Cargo.toml",
        &manifest("1.1.0", ""),
    );
    let (verdict, out) = run_on(
        &args(&["--release-gate", "tfhe-rs-1.1.0", "--crates", "tfhe"]),
        &repo,
        &registry(),
    );

    assert_eq!(verdict, Ok(Verdict::Accepted));
    assert_eq!(
        out,
        "\
tfhe-rs-1.1.0 releases tfhe 1.1.0
crate  manifest  crates.io  baseline       changes  status
tfhe   1.1.0     1.0.0      tfhe-rs-1.1.0  0        PUBLISH
"
    );
}

#[test]
fn release_gate_rejects_what_is_not_ready() {
    // Not tagged.
    let (verdict, out) = run_on(
        &args(&["--release-gate", "tfhe-rs-1.1.0", "--crates", "tfhe"]),
        &repo(),
        &registry(),
    );
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(
        out.ends_with(
            "\n\ntfhe is not ready to release from tfhe-rs-1.1.0: no tag names this version\n"
        ),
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
        &repo(),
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
    let repo = repo().tags(&["tfhe-rs-1.0.0", "tfhe-rs-1.1.0"]).file(
        "tfhe-rs-1.1.0",
        "tfhe/Cargo.toml",
        &manifest("1.0.0", ""),
    );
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
fn release_gate_refuses_the_tag_of_something_else() {
    for tag in ["tfhe-rs-1.0.0", "tfhe-csprng-1.1.0", "tfhe-1.1.0", "v1.1.0"] {
        let (verdict, out) = run_on(
            &args(&["--release-gate", tag, "--crates", "tfhe"]),
            &repo(),
            &registry(),
        );

        let error = verdict.unwrap_err();
        assert_eq!(
            error,
            Error::Fatal(format!(
                "{tag} does not release tfhe, expected tfhe-rs-1.1.0"
            ))
        );
        assert_eq!(error.exit_code(), 1);
        assert!(out.is_empty());
    }
}

#[test]
fn release_gate_refuses_an_empty_tag() {
    let (verdict, out) = run_on(
        &args(&["--release-gate", "", "--crates", "tfhe-csprng"]),
        &repo(),
        &registry(),
    );

    assert!(matches!(verdict, Err(Error::Usage(_))), "{verdict:?}");
    assert!(out.is_empty());
}

#[test]
fn release_gate_lists_the_changed_files_on_demand() {
    // tfhe-csprng changed after its release without a bump.
    let repo = repo().change(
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
        &args(&[
            "--json",
            "--release-gate",
            "tfhe-rs-1.1.0",
            "--crates",
            "tfhe",
        ]),
        &repo(),
        &registry(),
    );

    // The format changes nothing to the verdict: tfhe is not tagged.
    assert_eq!(verdict, Ok(Verdict::Rejected));
    assert!(out.contains("\n    \"crate\": \"tfhe\",\n"), "{out}");
    assert!(out.contains("\n    \"status\": \"TAG\",\n"), "{out}");
    // The reports are all there is to read: no sentence tells why the crate is not ready.
    assert!(!out.contains("not ready"), "{out}");
}

#[test]
fn crates_released_together_share_their_tags() {
    let workspace = workspace();
    let derive = workspace.get("tfhe-versionable-derive").unwrap();
    let versionable = workspace.get("tfhe-versionable").unwrap();

    for krate in [derive, versionable] {
        for tag in ["tfhe-versionable-0.8.2", "tfhe-versionable-derive-0.8.2"] {
            assert_eq!(
                check_release_tag(tag, krate),
                Ok(format!("{tag} releases {} 0.8.2", krate.name))
            );
        }
    }
    assert_eq!(
        check_release_tag("tfhe-versionable-0.8.1", derive),
        Err(Error::Fatal(
            "tfhe-versionable-0.8.1 does not release tfhe-versionable-derive, expected \
            tfhe-versionable-0.8.2 or tfhe-versionable-derive-0.8.2"
                .to_owned()
        ))
    );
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
tfhe-versionable-derive  0.8.2     0.8.2      HEAD^1    0        OK
tfhe                     1.1.0     1.0.0      HEAD^1    0        OK
tfhe-versionable         0.8.2     0.8.2      HEAD^1    0        OK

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
