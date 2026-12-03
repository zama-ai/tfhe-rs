//! What the release status needs to know from git, asked to the `git` command line.

use super::Error;
use std::path::PathBuf;
use std::process::Command;

/// The questions asked to the repository, behind a trait so that the verdicts can be tested
/// without one.
pub trait Vcs {
    /// Names of all the tags of the repository.
    fn tags(&self) -> Result<Vec<String>, Error>;

    /// Whether `tag` is on HEAD, the commit a release is made from.
    fn is_on_head(&self, tag: &str) -> Result<bool, Error>;

    /// Whether `rev` is HEAD, or another name of its commit.
    fn is_head(&self, rev: &str) -> Result<bool, Error>;

    /// Commit this branch was cut from, be it main or a release branch.
    fn fork_point(&self) -> Result<String, Error>;

    /// Paths under `directory` that differ between the commit `base` and HEAD.
    fn changed_files(&self, base: &str, directory: &str) -> Result<Vec<String>, Error>;

    /// Content of `path` at the commit `rev`, `None` when the file does not exist there.
    fn file_at(&self, rev: &str, path: &str) -> Result<Option<String>, Error>;
}

/// The repository checked out at `root`, paths are relative to it.
pub struct Git {
    root: PathBuf,
}

impl Git {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self { root: root.into() }
    }

    fn run(&self, args: &[&str]) -> Result<String, Error> {
        let output = Command::new("git")
            .args(args)
            .current_dir(&self.root)
            .output()
            .map_err(|error| Error::Fatal(format!("could not run git: {error}")))?;
        if !output.status.success() {
            return Err(Error::Fatal(format!(
                "git {} failed:\n{}",
                args.join(" "),
                String::from_utf8_lossy(&output.stderr).trim()
            )));
        }
        String::from_utf8(output.stdout)
            .map_err(|_| Error::Fatal(format!("git {} did not print valid UTF-8", args.join(" "))))
    }
}

impl Vcs for Git {
    fn tags(&self) -> Result<Vec<String>, Error> {
        let tags = self.run(&["tag"])?;
        Ok(tags.split_whitespace().map(str::to_owned).collect())
    }

    fn is_on_head(&self, tag: &str) -> Result<bool, Error> {
        self.is_head(&format!("refs/tags/{tag}"))
    }

    fn is_head(&self, rev: &str) -> Result<bool, Error> {
        // An annotated tag is an object of its own, what counts is the commit it leads to.
        let commit = self.run(&["rev-parse", "--verify", &format!("{rev}^{{commit}}")])?;
        let head = self.run(&["rev-parse", "--verify", "HEAD^{commit}"])?;
        Ok(commit == head)
    }

    fn fork_point(&self) -> Result<String, Error> {
        if self
            .run(&["rev-parse", "HEAD^@"])?
            .split_whitespace()
            .count()
            > 1
        {
            // A merge carries the merged branch's commits, which are not this branch's work.
            return Err(Error::Fatal(
                "HEAD is a merge commit, pass a base: --pr-gate HEAD^1 in CI".to_owned(),
            ));
        }
        let own = self.run(&[
            "rev-list",
            "HEAD",
            "--not",
            "--glob=refs/remotes/origin/release/",
            "origin/main",
        ])?;
        match own.lines().last() {
            Some(oldest) => Ok(format!("{oldest}^")),
            None => Err(Error::Fatal(
                "HEAD has no commits of its own, there is nothing to gate.".to_owned(),
            )),
        }
    }

    fn changed_files(&self, base: &str, directory: &str) -> Result<Vec<String>, Error> {
        let range = format!("{base}..HEAD");
        let changed = self.run(&["diff", "--name-only", &range, "--", directory])?;
        Ok(changed.lines().map(str::to_owned).collect())
    }

    fn file_at(&self, rev: &str, path: &str) -> Result<Option<String>, Error> {
        // Asked first so that a file missing at `rev`, the manifest of a crate that did not exist
        // yet for instance, is told apart from git failing.
        if self
            .run(&["ls-tree", "--name-only", rev, "--", path])?
            .trim()
            .is_empty()
        {
            return Ok(None);
        }
        self.run(&["show", &format!("{rev}:{path}")]).map(Some)
    }
}
