use super::super::render::{MERMAID_HEADER, actions, mermaid, needs, not_ready_to_release, table};
use super::super::status::{Report, Status};
use super::super::workspace::Workspace;
use super::testing::krate;

fn report(name: &str, version: &str, status: Status) -> Report {
    Report {
        name: name.to_owned(),
        version: version.to_owned(),
        published: Some("1.0.0".to_owned()),
        baseline_tag: Some(format!("{name}-1.0.0")),
        tag: format!("{name}-{version}"),
        tag_exists: status == Status::NeedsPublish,
        manifest: format!("{name}/Cargo.toml"),
        changed_files: vec![],
        status,
        detail: String::new(),
        dependencies: vec![],
    }
}

#[test]
fn table_aligns_its_columns() {
    let never_released = Report {
        published: None,
        baseline_tag: None,
        ..report("wasm-par-mq", "0.1.0", Status::NeedsTag)
    };
    let changed = Report {
        changed_files: vec!["a".to_owned(), "b".to_owned()],
        ..report("tfhe", "1.0.0", Status::NeedsBump)
    };

    assert_eq!(
        table(&[never_released, changed]),
        [
            "crate        manifest  crates.io  baseline    changes  status",
            "wasm-par-mq  0.1.0     -          -           -        TAG",
            "tfhe         1.0.0     1.0.0      tfhe-1.0.0  2        BUMP",
        ]
    );
}

#[test]
fn table_of_nothing_is_its_header() {
    assert_eq!(
        table(&[]),
        ["crate  manifest  crates.io  baseline  changes  status"]
    );
}

#[test]
fn everything_released_is_said() {
    let reports = [report("tfhe", "1.0.0", Status::AlreadyPublished)];

    assert_eq!(
        actions(&reports, false, false),
        [
            "",
            "Nothing to do: every released crate is up to date on crates.io."
        ]
    );
    // Not the question a gate asks.
    assert!(actions(&reports, false, true).is_empty());
}

#[test]
fn missing_bumps_are_listed_with_their_files_on_demand() {
    let reports = [Report {
        changed_files: vec!["tfhe/src/lib.rs".to_owned(), "tfhe/build.rs".to_owned()],
        ..report("tfhe", "1.0.0", Status::NeedsBump)
    }];

    assert_eq!(
        actions(&reports, false, true),
        [
            "",
            "Changed without a version bump:",
            "  tfhe: 2 changed file(s) since tfhe-1.0.0, bump tfhe/Cargo.toml",
        ]
    );
    assert_eq!(
        actions(&reports, true, false),
        [
            "",
            "Changed without a version bump:",
            "  tfhe: 2 changed file(s) since tfhe-1.0.0, bump tfhe/Cargo.toml",
            "      tfhe/src/lib.rs",
            "      tfhe/build.rs",
        ]
    );
}

#[test]
fn release_steps_come_in_order_with_what_blocks_them() {
    let reports = [
        report("tfhe-csprng", "1.1.0", Status::NeedsTag),
        report("tfhe-fft", "1.1.0", Status::NeedsPublish),
        Report {
            tag_exists: true,
            ..report("tfhe-zk-pok", "1.1.0", Status::NeedsTag)
        },
        Report {
            detail: "HEAD declares version 1.0.0, commit the bump before tagging".to_owned(),
            ..report("tfhe-ntt", "1.1.0", Status::Mismatch)
        },
        Report {
            dependencies: vec![
                "tfhe-csprng".to_owned(),
                "tfhe-fft".to_owned(),
                "tfhe-ntt".to_owned(),
            ],
            ..report("tfhe", "1.1.0", Status::NeedsTag)
        },
    ];

    assert_eq!(
        actions(&reports, false, false),
        [
            "",
            "!! tfhe-ntt: HEAD declares version 1.0.0, commit the bump before tagging",
            "",
            "Bumped but not tagged, create the tags in this order:",
            "  git tag -s -a -m \"tfhe-csprng 1.1.0 release\" tfhe-csprng-1.1.0 \
            && git push origin tag tfhe-csprng-1.1.0",
            "  git tag -s -a -m \"tfhe 1.1.0 release\" tfhe-1.1.0 \
            && git push origin tag tfhe-1.1.0",
            "",
            "Tagged on another commit than HEAD, release these from their tag in this order:",
            "  tfhe-zk-pok from tag tfhe-zk-pok-1.1.0",
            "",
            "Tagged but not on crates.io, release these in this order:",
            "  tfhe-fft from tag tfhe-fft-1.1.0",
            "",
            "Note: publish tfhe-csprng, tfhe-fft before tfhe; cargo publish fails on a \
            dependency that is not on crates.io yet.",
        ]
    );
    // A gate is only told what stops it.
    assert_eq!(
        actions(&reports, false, true),
        [
            "",
            "!! tfhe-ntt: HEAD declares version 1.0.0, commit the bump before tagging",
        ]
    );
}

/// `report` with the reason its status gives, as a gate rejecting it for that has it.
fn rejected(report: &Report) -> (&Report, String) {
    (report, report.why_not_ready())
}

#[test]
fn not_ready_says_why() {
    let tag = Some("tfhe-rs-1.1.0");
    assert_eq!(
        not_ready_to_release(&[rejected(&report("tfhe", "1.1.0", Status::NeedsTag))], tag),
        [
            "",
            "tfhe is not ready to release from tfhe-rs-1.1.0: no tag names this version"
        ]
    );
    assert_eq!(
        not_ready_to_release(
            &[rejected(&report("tfhe", "1.1.0", Status::AlreadyPublished))],
            tag
        ),
        [
            "",
            "tfhe is not ready to release from tfhe-rs-1.1.0: this version is already on \
            crates.io"
        ]
    );
    assert_eq!(
        not_ready_to_release(
            &[rejected(&report("tfhe", "1.1.0", Status::NeedsBump))],
            tag
        ),
        [
            "",
            "tfhe is not ready to release from tfhe-rs-1.1.0: this version is already on \
            crates.io and the crate changed since"
        ]
    );
    let mismatch = Report {
        detail: "manifest version is behind crates.io (1.1.1)".to_owned(),
        ..report("tfhe", "1.1.0", Status::Mismatch)
    };
    assert_eq!(
        not_ready_to_release(&[rejected(&mismatch)], tag),
        [
            "",
            "tfhe is not ready to release from tfhe-rs-1.1.0: manifest version is behind \
            crates.io (1.1.1)"
        ]
    );
    assert!(not_ready_to_release(&[], tag).is_empty());
}

#[test]
fn not_ready_lists_what_stops_a_release_that_is_not_made_from_one_tag() {
    let not_tagged = report("tfhe-csprng", "1.1.0", Status::NeedsTag);
    let tagged_elsewhere = Report {
        tag_exists: true,
        ..report("tfhe", "1.1.0", Status::NeedsTag)
    };
    let changed = report("tfhe-fft", "1.0.0", Status::NeedsBump);
    // Ready but for a dependency, which its status does not tell.
    let without_a_dependency = report("tfhe-zk-pok", "1.1.0", Status::NeedsPublish);
    let missing = krate("tfhe-versionable", "0.8.1", &[]);

    assert_eq!(
        not_ready_to_release(
            &[
                rejected(&not_tagged),
                rejected(&tagged_elsewhere),
                rejected(&changed),
                (&without_a_dependency, needs(&[&missing])),
            ],
            None
        ),
        [
            "",
            "tfhe-csprng is not ready to release: no tag names this version",
            "tfhe is not ready to release: its tag tfhe-1.1.0 is on another commit than HEAD",
            "tfhe-fft is not ready to release: this version is already on crates.io and the \
            crate changed since",
            "tfhe-zk-pok is not ready to release: needs tfhe-versionable 0.8.1 on crates.io or \
            released along with it",
        ]
    );
}

#[test]
fn needs_names_the_dependencies_with_their_versions() {
    let csprng = krate("tfhe-csprng", "0.10.1", &[]);
    let fft = krate("tfhe-fft", "0.10.2", &[]);

    assert_eq!(
        needs(&[&csprng]),
        "needs tfhe-csprng 0.10.1 on crates.io or released along with it"
    );
    assert_eq!(
        needs(&[&csprng, &fft]),
        "needs tfhe-csprng 0.10.1, tfhe-fft 0.10.2 on crates.io or released along with it"
    );
}

#[test]
fn mermaid_draws_the_pruned_dependencies() {
    let workspace = Workspace::new(
        "/repo",
        [
            krate("tfhe", "1.0.0", &["tfhe-csprng", "tfhe-versionable"]),
            krate("tfhe-csprng", "1.0.0", &["tfhe-versionable"]),
            krate("tfhe-versionable", "1.0.0", &[]),
        ],
    );

    assert_eq!(
        mermaid(&workspace),
        [
            MERMAID_HEADER,
            "    tfhe_versionable[\"tfhe-versionable\"]",
            "    tfhe_csprng[\"tfhe-csprng\"]",
            "    tfhe[\"tfhe\"]",
            "    tfhe_csprng --> tfhe",
            "    tfhe_versionable --> tfhe_csprng",
        ]
    );
}
