mod tests;
mod types;

pub use types::*;

use crate::shortint::parameters::MetaParameters;
use std::fs;
use std::path::PathBuf;

pub struct TestJsonRecorder<'a> {
    meta_param: &'a MetaParameters,
    param_name: &'a str,
    name: String,
    kind: TestKind,
    layer: Layer,
    backend: Backend,
    run: Option<RunContext>,
}

impl<'a> TestJsonRecorder<'a> {
    pub fn new_cpu(
        meta_param: &'a MetaParameters,
        param_name: &'a str,
        layer: Layer,
        atomic_pattern: TestedAtomicPattern,
        kind: TestKind,
    ) -> Self {
        Self::new(
            meta_param,
            param_name,
            layer,
            atomic_pattern,
            kind,
            Backend::Cpu,
        )
    }

    #[cfg(feature = "gpu")]
    pub fn new_gpu(
        meta_param: &'a MetaParameters,
        param_name: &'a str,
        layer: Layer,
        atomic_pattern: TestedAtomicPattern,
        kind: TestKind,
    ) -> Self {
        Self::new(
            meta_param,
            param_name,
            layer,
            atomic_pattern,
            kind,
            Backend::Gpu,
        )
    }

    fn new(
        meta_param: &'a MetaParameters,
        param_name: &'a str,
        layer: Layer,
        atomic_pattern: TestedAtomicPattern,
        kind: TestKind,
        backend: Backend,
    ) -> Self {
        let recorder = Self {
            meta_param,
            param_name,
            name: test_name(kind, atomic_pattern),
            kind,
            layer,
            backend,
            run: run_context_from_env(),
        };
        recorder.write_without_result(false, None);
        recorder
    }

    fn write(&self, pass: bool, warning: Option<String>, results: Option<TestResult>) {
        let mut path = PathBuf::from("tests_results");
        fs::create_dir_all(&path).expect("failed to create the test results directory");
        path.push(format!("{}.json", self.file_name()));
        let output_data = TestJsonOutput {
            name: self.name.clone(),
            kind: self.kind,
            layer: self.layer,
            backend: self.backend,
            param_name: self.param_name.to_string(),
            pass,
            warning,
            run: self.run.clone(),
            parameters: self.meta_param,
            results,
        };
        let serialized_output =
            serde_json::to_string_pretty(&output_data).expect("failed to serialize test results");
        fs::write(&path, serialized_output)
            .unwrap_or_else(|err| panic!("failed to write {}: {err}", path.display()));
    }

    pub fn write_results(
        &self,
        pass: bool,
        warning: Option<String>,
        results: impl Into<TestResult>,
    ) {
        self.write(pass, warning, Some(results.into()));
    }

    pub fn write_without_result(&self, pass: bool, warning: Option<String>) {
        self.write(pass, warning, None);
    }

    fn file_name(&self) -> String {
        file_name(self.layer, &self.name, self.param_name, self.backend)
    }
}

/// Unique among the tests of a run: the CPU and GPU tests of an atomic pattern share their
/// name.
fn file_name(layer: Layer, name: &str, param_name: &str, backend: Backend) -> String {
    format!(
        "{}-{}-{}-{}",
        serialized_str(layer),
        name,
        param_name.to_lowercase(),
        serialized_str(backend),
    )
}

/// Only read when `TFHE_RS_TEST_RECORD_RESULTS=1`, set by the workflow that sends the results
/// to the database. GitHub sets the `GITHUB_*` variables, the workflow exports the
/// `TFHE_RS_TEST_*` ones.
fn run_context_from_env() -> Option<RunContext> {
    if !std::env::var("TFHE_RS_TEST_RECORD_RESULTS").is_ok_and(|v| v == "1") {
        return None;
    }

    let var = |name: &str| {
        std::env::var(name)
            .unwrap_or_else(|_| panic!("{name} must be set when TFHE_RS_TEST_RECORD_RESULTS=1"))
    };
    Some(RunContext {
        commit_sha: var("GITHUB_SHA"),
        commit_date: var("TFHE_RS_TEST_COMMIT_DATE"),
        branch: var("GITHUB_REF_NAME"),
        gh_run_id: var("GITHUB_RUN_ID"),
        gh_run_attempt: var("GITHUB_RUN_ATTEMPT"),
        machine: var("TFHE_RS_TEST_MACHINE"),
    })
}
