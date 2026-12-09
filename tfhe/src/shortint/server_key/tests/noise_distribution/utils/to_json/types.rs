//! Measured values are kept as numbers and written as strings: it keeps the `-inf` log2 of a
//! zero pfail, which a JSON number cannot represent.

use serde::ser::SerializeStruct;
use serde::{Serialize, Serializer};
use std::fmt::Display;

fn as_string<T: Display, S: Serializer>(value: &T, serializer: S) -> Result<S::Ok, S::Error> {
    serializer.collect_str(value)
}

/// The string a unit enum variant is written as, so that names built from it match the JSON.
pub(super) fn serialized_str<T: Serialize>(value: T) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .expect("unit enum variants are written as strings")
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum TestKind {
    Sanity,
    Noise,
    Pfail,
}

#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Backend {
    Cpu,
    #[cfg(feature = "gpu")]
    Gpu,
}

/// Layer of the code that runs the checked operations.
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum Layer {
    Shortint,
    #[cfg(feature = "gpu")]
    Integer,
    #[cfg(all(feature = "integer", feature = "experimental"))]
    HighLevelApi,
}

/// Atomic pattern (chain of operations) checked by a test. The CPU and GPU tests of an atomic
/// pattern share a variant, so that their results can be compared. The written name is part of
/// the test identity in the database: renaming a variant renames its tests.
#[derive(Serialize, Clone, Copy)]
#[serde(rename_all = "snake_case")]
pub enum TestedAtomicPattern {
    EncryptDpKsPbs,
    EncryptDpKsMs,
    EncryptBrDpKsPbs,
    EncryptBrDpKsMs,
    EncryptBrDpPackingKsMs,
    EncryptBrRerandDpKsMs,
    EncryptBrRerandDpKsMsPbs,
    EncryptCpkRerandKsAnyMs,
    EncryptCpkRerandKsAnyMsPbs,
    EncryptCpkRerandKsAnyMsWorstCase,
    EncryptDpKsStandardPbs128PackingKs,
    #[cfg(feature = "gpu")]
    EncryptCpkKsMs,
    #[cfg(feature = "gpu")]
    EncryptCpkKsMsPbs,
    #[cfg(feature = "gpu")]
    EncryptDpKsStandardPbs128,
    #[cfg(all(feature = "integer", feature = "experimental"))]
    EncryptCpkKsDpKsMs,
    #[cfg(all(feature = "integer", feature = "experimental"))]
    EncryptDpKsPbs128,
}

/// Name of a test in the results: `<kind>_check_<atomic_pattern>`. The kind is part of it
/// because the sanity, noise and pfail tests of an atomic pattern are distinct tests.
pub(super) fn test_name(kind: TestKind, atomic_pattern: TestedAtomicPattern) -> String {
    format!(
        "{}_check_{}",
        serialized_str(kind),
        serialized_str(atomic_pattern)
    )
}

#[derive(Serialize)]
#[serde(untagged)] // https://serde.rs/enum-representations.html#untagged
pub enum TestResult {
    NoiseCheck(Box<NoiseCheckResult>),
    Pfail(Box<PfailTestResultJson>),
}

/// A finite measured value, written as a string, or as `{ "raw": value, "log2": log2(value) }`
/// for a pfail.
#[derive(Clone, Copy)]
struct Value {
    value: f64,
    with_log2: bool,
}

impl Value {
    #[track_caller]
    fn new(value: f64, with_log2: bool) -> Self {
        assert!(value.is_finite(), "measured value is not finite: {value}");
        // The log2 of a negative value is NaN; the log2 of 0 is the `-inf` of a zero pfail.
        assert!(
            !with_log2 || value >= 0.0,
            "value written with its log2 is negative: {value}"
        );
        Self { value, with_log2 }
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if !self.with_log2 {
            return as_string(&self.value, serializer);
        }
        let mut state = serializer.serialize_struct("ValueWithLog2", 2)?;
        state.serialize_field("raw", &self.value.to_string())?;
        state.serialize_field("log2", &self.value.log2().to_string())?;
        state.end()
    }
}

#[derive(Serialize, Clone)]
pub struct Measurement {
    measured: Value,
    expected: Value,
}

impl Measurement {
    #[track_caller]
    pub fn new(measured: f64, expected: f64) -> Self {
        Self {
            measured: Value::new(measured, false),
            expected: Value::new(expected, false),
        }
    }
}

#[derive(Serialize, Clone)]
struct Interval {
    lower: Value,
    upper: Value,
}

impl Interval {
    #[track_caller]
    fn new(lower: f64, upper: f64, with_log2: bool) -> Self {
        let interval = Self {
            lower: Value::new(lower, with_log2),
            upper: Value::new(upper, with_log2),
        };
        assert!(
            lower <= upper,
            "invalid interval: lower {lower} > upper {upper}"
        );
        interval
    }
}

#[derive(Serialize, Clone)]
pub struct BoundedMeasurement {
    value: Measurement,
    /// `None` when no bounds could be computed, e.g. a pfail with no fail measured.
    confidence_interval: Option<Interval>,
}

impl BoundedMeasurement {
    /// `bounds` is `(lower, upper)`, or `None` when they cannot be computed.
    #[track_caller]
    pub fn new(measured: f64, expected: f64, bounds: Option<(f64, f64)>) -> Self {
        Self::build(measured, expected, bounds, false)
    }

    /// Same as [`Self::new`], for a pfail written with its log2.
    #[track_caller]
    pub fn with_log2(measured: f64, expected: f64, bounds: Option<(f64, f64)>) -> Self {
        Self::build(measured, expected, bounds, true)
    }

    #[track_caller]
    fn build(measured: f64, expected: f64, bounds: Option<(f64, f64)>, with_log2: bool) -> Self {
        let confidence_interval =
            bounds.map(|(lower, upper)| Interval::new(lower, upper, with_log2));
        Self {
            value: Measurement {
                measured: Value::new(measured, with_log2),
                expected: Value::new(expected, with_log2),
            },
            confidence_interval,
        }
    }
}

#[derive(Serialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum NormalityCheck {
    Passed,
    Failed,
    NotPerformed,
}

impl From<bool> for NormalityCheck {
    fn from(passed: bool) -> Self {
        if passed {
            Self::Passed
        } else {
            Self::Failed
        }
    }
}

#[derive(Serialize)]
pub struct NoiseCheckResult {
    after_ms_variance: BoundedMeasurement,
    after_ms_mean: BoundedMeasurement,
    before_ms_normality_check: NormalityCheck,
}

impl NoiseCheckResult {
    pub fn new(
        variance: BoundedMeasurement,
        mean: BoundedMeasurement,
        normality_check: NormalityCheck,
    ) -> Self {
        Self {
            after_ms_variance: variance,
            after_ms_mean: mean,
            before_ms_normality_check: normality_check,
        }
    }
}

#[derive(Serialize, Clone)]
pub struct PfailMetadata {
    pfail_with_original_precision: Value,
    pfail_with_test_precision: Value,
    #[serde(serialize_with = "as_string")]
    expected_fails_with_test_precision: u32,
    #[serde(serialize_with = "as_string")]
    total_runs: u32,
}

impl PfailMetadata {
    #[track_caller]
    pub fn new(
        pfail_with_original_precision: f64,
        pfail_with_test_precision: f64,
        expected_fails_with_test_precision: u32,
        total_runs: u32,
    ) -> Self {
        Self {
            pfail_with_original_precision: Value::new(pfail_with_original_precision, true),
            pfail_with_test_precision: Value::new(pfail_with_test_precision, true),
            expected_fails_with_test_precision,
            total_runs,
        }
    }
}

#[derive(Serialize)]
pub struct PfailTestResultJson {
    pfail_parameters: PfailMetadata,
    fails: Measurement,
    pfail_with_test_precision: BoundedMeasurement,
    equivalent_pfail_with_original_precision: BoundedMeasurement,
}

impl PfailTestResultJson {
    pub fn new(
        pfail_parameters: PfailMetadata,
        fails: Measurement,
        pfail_with_test_precision: BoundedMeasurement,
        equivalent_pfail_with_original_precision: BoundedMeasurement,
    ) -> Self {
        Self {
            pfail_parameters,
            fails,
            pfail_with_test_precision,
            equivalent_pfail_with_original_precision,
        }
    }
}

impl From<NoiseCheckResult> for TestResult {
    fn from(result: NoiseCheckResult) -> Self {
        Self::NoiseCheck(Box::new(result))
    }
}

impl From<PfailTestResultJson> for TestResult {
    fn from(result: PfailTestResultJson) -> Self {
        Self::Pfail(Box::new(result))
    }
}

#[derive(Serialize)]
pub struct TestJsonOutput<P> {
    pub(super) name: String,
    pub(super) kind: TestKind,
    pub(super) layer: Layer,
    pub(super) backend: Backend,
    pub(super) param_name: String,
    pub(super) pass: bool,
    pub(super) warning: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(super) run: Option<RunContext>,
    pub(super) parameters: P,
    pub(super) results: Option<TestResult>,
}

/// Where the test ran, only known in CI.
#[derive(Serialize, Clone)]
pub struct RunContext {
    pub(super) commit_sha: String,
    pub(super) commit_date: String,
    pub(super) branch: String,
    pub(super) gh_run_id: String,
    pub(super) gh_run_attempt: String,
    pub(super) machine: String,
}
