use super::super::render::{MERMAID_HEADER, actions, mermaid, not_ready, table};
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
        tag_exists: status == Status::Publish,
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
        ..report("wasm-par-mq", "0.1.0", Status::Tag)
    };
    let changed = Report {
        changed_files: vec!["a".to_owned(), "b".to_owned()],
        ..report("tfhe", "1.0.0", Status::Bump)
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
    let reports = [report("tfhe", "1.0.0", Status::Ok)];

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
        ..report("tfhe", "1.0.0", Status::Bump)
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
        report("tfhe-csprng", "1.1.0", Status::Tag),
        report("tfhe-fft", "1.1.0", Status::Publish),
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
            ..report("tfhe", "1.1.0", Status::Tag)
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

#[test]
fn not_ready_says_why() {
    let tag = "tfhe-rs-1.1.0";
    assert_eq!(
        not_ready(&report("tfhe", "1.1.0", Status::Tag), tag),
        "tfhe is not ready to release from tfhe-rs-1.1.0: no tag names this version"
    );
    assert_eq!(
        not_ready(&report("tfhe", "1.1.0", Status::Ok), tag),
        "tfhe is not ready to release from tfhe-rs-1.1.0: this version is already on crates.io"
    );
    assert_eq!(
        not_ready(&report("tfhe", "1.1.0", Status::Bump), tag),
        "tfhe is not ready to release from tfhe-rs-1.1.0: this version is already on \
        crates.io and the crate changed since"
    );
    let mismatch = Report {
        detail: "manifest version is behind crates.io (1.1.1)".to_owned(),
        ..report("tfhe", "1.1.0", Status::Mismatch)
    };
    assert_eq!(
        not_ready(&mismatch, tag),
        "tfhe is not ready to release from tfhe-rs-1.1.0: manifest version is behind \
        crates.io (1.1.1)"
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
