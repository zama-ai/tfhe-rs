use super::super::Error;
use super::super::git::{Git, Vcs};
use super::testing::TempDir;
use std::path::Path;
use std::process::Command;

/// A scratch repository.
struct TempRepo {
    directory: TempDir,
}

impl TempRepo {
    fn new() -> Self {
        let repo = Self {
            directory: TempDir::new(),
        };
        repo.git(&["init", "--quiet"]);
        repo
    }

    /// Run a git command that sets the repository up, isolated from the configuration of
    /// the machine running the tests.
    fn git(&self, args: &[&str]) -> String {
        let path = self.directory.path();
        let output = Command::new("git")
            .args(["-c", "user.name=xtask", "-c", "user.email=xtask@localhost"])
            .args(["-c", "commit.gpgsign=false", "-c", "tag.gpgsign=false"])
            .args(args)
            .current_dir(path)
            .env("HOME", path)
            .env("XDG_CONFIG_HOME", path)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "git {args:?} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        String::from_utf8(output.stdout).unwrap().trim().to_owned()
    }

    fn write(&self, path: &str, content: &str) {
        self.directory.write(path, content);
    }

    fn remove(&self, path: &str) {
        std::fs::remove_file(self.directory.path().join(path)).unwrap();
    }

    /// Commit everything in the working tree, return the commit.
    fn commit(&self, message: &str) -> String {
        self.git(&["add", "--all"]);
        self.git(&["commit", "--quiet", "--allow-empty", "-m", message]);
        self.git(&["rev-parse", "HEAD"])
    }

    fn as_git(&self) -> Git {
        Git::new(self.directory.path())
    }
}

fn fatal_message(result: Result<String, Error>) -> String {
    match result {
        Err(Error::Fatal(message)) => message,
        other => panic!("expected a fatal error, got {other:?}"),
    }
}

#[test]
fn changed_files_are_limited_to_the_directory() {
    let repo = TempRepo::new();
    repo.write("tfhe/src/lib.rs", "one");
    repo.write("tfhe-csprng/src/lib.rs", "one");
    let base = repo.commit("base");
    repo.write("tfhe/src/lib.rs", "two");
    repo.write("tfhe/src/new.rs", "new");
    repo.write("tfhe-csprng/src/lib.rs", "two");
    repo.commit("change");

    let git = repo.as_git();
    assert_eq!(
        git.changed_files(&base, "tfhe").unwrap(),
        ["tfhe/src/lib.rs", "tfhe/src/new.rs"]
    );
    // `tfhe` is a prefix of `tfhe-csprng`, which is another crate all the same.
    assert_eq!(
        git.changed_files(&base, "tfhe-csprng").unwrap(),
        ["tfhe-csprng/src/lib.rs"]
    );
}

#[test]
fn changed_files_ignore_what_is_not_committed() {
    let repo = TempRepo::new();
    repo.write("tfhe/src/lib.rs", "one");
    let base = repo.commit("base");
    repo.write("tfhe/src/lib.rs", "not committed");

    assert!(
        repo.as_git()
            .changed_files(&base, "tfhe")
            .unwrap()
            .is_empty()
    );
}

#[test]
fn changed_files_list_deletions() {
    let repo = TempRepo::new();
    repo.write("tfhe/src/lib.rs", "one");
    repo.write("tfhe/src/gone.rs", "one");
    let base = repo.commit("base");
    repo.remove("tfhe/src/gone.rs");
    repo.commit("delete");

    assert_eq!(
        repo.as_git().changed_files(&base, "tfhe").unwrap(),
        ["tfhe/src/gone.rs"]
    );
}

#[test]
fn changed_files_fail_on_an_unknown_base() {
    let repo = TempRepo::new();
    repo.commit("base");

    let error = repo.as_git().changed_files("not-a-revision", "tfhe");
    assert!(matches!(error, Err(Error::Fatal(_))), "{error:?}");
}

#[test]
fn file_at_reads_the_file_of_that_commit() {
    let repo = TempRepo::new();
    repo.write("tfhe/Cargo.toml", "old");
    let old = repo.commit("old");
    repo.write("tfhe/Cargo.toml", "new");
    repo.commit("new");
    repo.write("tfhe/Cargo.toml", "not committed");

    let git = repo.as_git();
    assert_eq!(
        git.file_at(&old, "tfhe/Cargo.toml").unwrap().unwrap(),
        "old"
    );
    assert_eq!(
        git.file_at("HEAD", "tfhe/Cargo.toml").unwrap().unwrap(),
        "new"
    );
}

#[test]
fn file_at_tells_a_missing_file_from_a_failure() {
    let repo = TempRepo::new();
    repo.write("tfhe/src/lib.rs", "moved in from another crate");
    let before = repo.commit("before the manifest exists");
    repo.write("tfhe/Cargo.toml", "new");
    repo.commit("add the manifest");

    let git = repo.as_git();
    assert_eq!(git.file_at(&before, "tfhe/Cargo.toml").unwrap(), None);
    assert_eq!(git.file_at("HEAD", "tfhe-csprng/Cargo.toml").unwrap(), None);
    assert!(git.file_at(&before, "tfhe/src/lib.rs").unwrap().is_some());
    let error = git.file_at("not-a-revision", "tfhe/Cargo.toml");
    assert!(matches!(error, Err(Error::Fatal(_))), "{error:?}");
}

#[test]
fn file_at_reads_through_an_annotated_tag() {
    let repo = TempRepo::new();
    repo.write("tfhe/Cargo.toml", "tagged");
    repo.commit("release");
    repo.git(&["tag", "-a", "-m", "release", "tfhe-rs-1.0.0"]);
    repo.write("tfhe/Cargo.toml", "later");
    repo.commit("later");

    assert_eq!(
        repo.as_git()
            .file_at("tfhe-rs-1.0.0", "tfhe/Cargo.toml")
            .unwrap()
            .unwrap(),
        "tagged"
    );
}

#[test]
fn tags_are_listed() {
    let repo = TempRepo::new();
    repo.commit("release");
    repo.git(&["tag", "tfhe-rs-1.0.0"]);
    repo.git(&["tag", "-a", "-m", "release", "tfhe-csprng-0.1.0"]);

    assert_eq!(
        repo.as_git().tags().unwrap(),
        ["tfhe-csprng-0.1.0", "tfhe-rs-1.0.0"]
    );
    assert!(TempRepo::new().as_git().tags().unwrap().is_empty());
}

#[test]
fn tag_is_on_head_when_it_leads_to_its_commit() {
    let repo = TempRepo::new();
    repo.commit("previous release");
    repo.git(&["tag", "tfhe-rs-1.0.0"]);
    repo.git(&["tag", "-a", "-m", "release", "tfhe-csprng-0.1.0"]);
    repo.commit("release");
    repo.git(&["tag", "tfhe-rs-1.1.0"]);
    repo.git(&["tag", "-a", "-m", "release", "tfhe-csprng-0.2.0"]);
    // A branch named as a tag is not that tag.
    repo.git(&["branch", "tfhe-rs-1.0.0"]);

    let git = repo.as_git();
    assert!(git.is_on_head("tfhe-rs-1.1.0").unwrap());
    assert!(git.is_on_head("tfhe-csprng-0.2.0").unwrap());
    assert!(!git.is_on_head("tfhe-rs-1.0.0").unwrap());
    assert!(!git.is_on_head("tfhe-csprng-0.1.0").unwrap());

    // The tags are where they were, HEAD is not.
    repo.commit("after the release");
    assert!(!git.is_on_head("tfhe-rs-1.1.0").unwrap());
    assert!(!git.is_on_head("tfhe-csprng-0.2.0").unwrap());

    let error = git.is_on_head("not-a-tag");
    assert!(matches!(error, Err(Error::Fatal(_))), "{error:?}");
}

#[test]
fn ref_is_head_when_it_leads_to_its_commit() {
    let repo = TempRepo::new();
    repo.commit("previous release");
    repo.git(&["tag", "tfhe-rs-1.0.0"]);
    repo.commit("release");
    repo.git(&["tag", "-a", "-m", "release", "tfhe-csprng-0.2.0"]);
    repo.git(&["branch", "release/0.2.x"]);

    let git = repo.as_git();
    for rev in ["HEAD", "tfhe-csprng-0.2.0", "release/0.2.x"] {
        assert!(git.is_head(rev).unwrap(), "{rev}");
    }
    assert!(!git.is_head("tfhe-rs-1.0.0").unwrap());
    assert!(!git.is_head("HEAD~1").unwrap());

    let error = git.is_head("not-a-ref");
    assert!(matches!(error, Err(Error::Fatal(_))), "{error:?}");
}

#[test]
fn fork_point_is_the_parent_of_the_first_own_commit() {
    let repo = TempRepo::new();
    let main = repo.commit("main");
    repo.git(&["update-ref", "refs/remotes/origin/main", &main]);
    repo.commit("first own commit");
    repo.commit("second own commit");

    let fork_point = repo.as_git().fork_point().unwrap();
    assert_eq!(repo.git(&["rev-parse", &fork_point]), main);
}

#[test]
fn fork_point_of_a_branch_cut_from_a_release_branch() {
    let repo = TempRepo::new();
    let main = repo.commit("main");
    repo.git(&["update-ref", "refs/remotes/origin/main", &main]);
    let release = repo.commit("only on the release branch");
    repo.git(&["update-ref", "refs/remotes/origin/release/1.8.x", &release]);
    repo.commit("backport");

    let fork_point = repo.as_git().fork_point().unwrap();
    assert_eq!(repo.git(&["rev-parse", &fork_point]), release);
}

#[test]
fn fork_point_needs_commits_to_gate() {
    let repo = TempRepo::new();
    let main = repo.commit("main");
    repo.git(&["update-ref", "refs/remotes/origin/main", &main]);

    assert_eq!(
        fatal_message(repo.as_git().fork_point()),
        "HEAD has no commits of its own, there is nothing to gate."
    );
}

#[test]
fn fork_point_refuses_a_merge_commit() {
    let repo = TempRepo::new();
    let main = repo.commit("main");
    repo.git(&["update-ref", "refs/remotes/origin/main", &main]);
    repo.git(&["checkout", "--quiet", "-b", "side"]);
    repo.write("side.txt", "side");
    repo.commit("side");
    repo.git(&["checkout", "--quiet", "--detach", &main]);
    repo.write("other.txt", "other");
    repo.commit("other");
    repo.git(&["merge", "--quiet", "--no-ff", "-m", "merge", "side"]);

    assert_eq!(
        fatal_message(repo.as_git().fork_point()),
        "HEAD is a merge commit, pass a base: --pr-gate HEAD^1 in CI"
    );
}

#[test]
fn a_missing_repository_is_reported() {
    let git = Git::new(Path::new("/this/path/does/not/exist"));
    assert!(matches!(git.tags(), Err(Error::Fatal(_))));
}
