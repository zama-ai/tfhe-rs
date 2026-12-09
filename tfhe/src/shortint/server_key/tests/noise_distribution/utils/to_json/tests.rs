//! Locks the JSON format written by the noise and pfail tests: slab parses these
//! files, so any change here must be mirrored on its side.

use super::*;
use serde_json::{json, Value};

const ATOMIC_PATTERN: TestedAtomicPattern = TestedAtomicPattern::EncryptDpKsMs;
const PARAM_NAME: &str = "TEST_META_PARAM";

fn output(
    kind: TestKind,
    pass: bool,
    warning: Option<&str>,
    results: Option<TestResult>,
) -> TestJsonOutput<Value> {
    TestJsonOutput {
        name: test_name(kind, ATOMIC_PATTERN),
        kind,
        layer: Layer::Shortint,
        backend: Backend::Cpu,
        param_name: PARAM_NAME.to_string(),
        pass,
        warning: warning.map(str::to_string),
        run: None,
        parameters: json!({ "message_modulus": 4 }),
        results,
    }
}

fn expected(kind: &str, pass: bool, warning: Option<&str>, results: &Value) -> Value {
    json!({
        "name": format!("{kind}_check_encrypt_dp_ks_ms"),
        "kind": kind,
        "layer": "shortint",
        "backend": "cpu",
        "param_name": PARAM_NAME,
        "pass": pass,
        "warning": warning,
        "parameters": { "message_modulus": 4 },
        "results": results,
    })
}

fn assert_format(output: &TestJsonOutput<Value>, expected: &Value) {
    let written = serde_json::to_value(output).unwrap();
    assert_eq!(&written, expected, "written JSON changed");
}

/// Exact powers of two, so that their log2 is the exponent.
fn pow2(exponent: i32) -> f64 {
    2f64.powi(exponent)
}

fn pow2_json(exponent: i32) -> Value {
    json!({ "raw": 2f64.powi(exponent).to_string(), "log2": exponent.to_string() })
}

fn noise_results() -> (BoundedMeasurement, BoundedMeasurement, Value) {
    let variance = BoundedMeasurement::new(2.1e-12, 2.0e-12, Some((1.9e-12, 2.3e-12)));
    let mean = BoundedMeasurement::new(1.0e-8, 0.0, Some((-2.0e-8, 4.0e-8)));
    let json = json!({
        "after_ms_variance": {
            "value": { "measured": 2.1e-12.to_string(), "expected": 2.0e-12.to_string() },
            "confidence_interval": { "lower": 1.9e-12.to_string(), "upper": 2.3e-12.to_string() },
        },
        "after_ms_mean": {
            "value": { "measured": 1.0e-8.to_string(), "expected": "0" },
            "confidence_interval": { "lower": (-2.0e-8).to_string(), "upper": 4.0e-8.to_string() },
        },
    });
    (variance, mean, json)
}

fn pfail_metadata() -> (PfailMetadata, Value) {
    let metadata = PfailMetadata::new(pow2(-128), pow2(-16), 15, 1_000_000);
    let json = json!({
        "pfail_with_original_precision": pow2_json(-128),
        "pfail_with_test_precision": pow2_json(-16),
        "expected_fails_with_test_precision": "15",
        "total_runs": "1000000",
    });
    (metadata, json)
}

#[test]
fn test_sanity_ci_run_filter() {
    let output = output(TestKind::Sanity, true, None, None);
    let expected = expected("sanity", true, None, &Value::Null);
    assert_format(&output, &expected);
}

#[test]
fn test_crash_before_measurements_ci_run_filter() {
    let output = output(TestKind::Pfail, false, None, None);
    let expected = expected("pfail", false, None, &Value::Null);
    assert_format(&output, &expected);
}

#[test]
fn test_noise_with_passed_normality_check_ci_run_filter() {
    let (variance, mean, mut results_json) = noise_results();
    results_json["before_ms_normality_check"] = json!("passed");
    let results = Some(NoiseCheckResult::new(variance, mean, NormalityCheck::Passed).into());

    let output = output(TestKind::Noise, true, None, results);
    let expected = expected("noise", true, None, &results_json);
    assert_format(&output, &expected);
}

#[test]
fn test_noise_with_failed_normality_check_ci_run_filter() {
    let (variance, mean, mut results_json) = noise_results();
    results_json["before_ms_normality_check"] = json!("failed");
    let results = Some(NoiseCheckResult::new(variance, mean, NormalityCheck::Failed).into());

    let output = output(TestKind::Noise, false, None, results);
    let expected = expected("noise", false, None, &results_json);
    assert_format(&output, &expected);
}

#[test]
fn test_noise_without_normality_check_ci_run_filter() {
    let (variance, mean, mut results_json) = noise_results();
    results_json["before_ms_normality_check"] = json!("not_performed");
    let results = Some(NoiseCheckResult::new(variance, mean, NormalityCheck::NotPerformed).into());

    let output = output(TestKind::Noise, false, None, results);
    let expected = expected("noise", false, None, &results_json);
    assert_format(&output, &expected);
}

#[test]
fn test_pfail_with_bounds_ci_run_filter() {
    let (metadata, metadata_json) = pfail_metadata();
    let results = Some(
        PfailTestResultJson::new(
            metadata,
            Measurement::new(12.0, 15.0),
            BoundedMeasurement::new(1.2e-5, 1.5e-5, Some((5.1e-6, 2.4e-5))),
            BoundedMeasurement::with_log2(pow2(-129), pow2(-128), Some((pow2(-130), pow2(-127)))),
        )
        .into(),
    );
    let warning = Some("measured pfail is smaller than expected pfail");

    let output = output(TestKind::Pfail, true, warning, results);
    let expected = expected(
        "pfail",
        true,
        warning,
        &json!({
            "pfail_parameters": metadata_json,
            "fails": { "measured": "12", "expected": "15" },
            "pfail_with_test_precision": {
                "value": { "measured": 1.2e-5.to_string(), "expected": 1.5e-5.to_string() },
                "confidence_interval": { "lower": 5.1e-6.to_string(), "upper": 2.4e-5.to_string() },
            },
            "equivalent_pfail_with_original_precision": {
                "value": { "measured": pow2_json(-129), "expected": pow2_json(-128) },
                "confidence_interval": { "lower": pow2_json(-130), "upper": pow2_json(-127) },
            },
        }),
    );
    assert_format(&output, &expected);
}

#[test]
fn test_pfail_with_zero_fails_ci_run_filter() {
    let (metadata, metadata_json) = pfail_metadata();
    let results = Some(
        PfailTestResultJson::new(
            metadata,
            Measurement::new(0.0, 15.0),
            BoundedMeasurement::new(0.0, 1.5e-5, None),
            BoundedMeasurement::with_log2(0.0, pow2(-128), None),
        )
        .into(),
    );

    let output = output(TestKind::Pfail, true, None, results);
    let expected = expected(
        "pfail",
        true,
        None,
        &json!({
            "pfail_parameters": metadata_json,
            "fails": { "measured": "0", "expected": "15" },
            "pfail_with_test_precision": {
                "value": { "measured": "0", "expected": 1.5e-5.to_string() },
                "confidence_interval": null,
            },
            "equivalent_pfail_with_original_precision": {
                "value": {
                    "measured": { "raw": "0", "log2": "-inf" },
                    "expected": pow2_json(-128),
                },
                "confidence_interval": null,
            },
        }),
    );
    assert_format(&output, &expected);
}

#[test]
fn test_with_run_context_ci_run_filter() {
    let mut output = output(TestKind::Sanity, true, None, None);
    output.run = Some(RunContext {
        commit_sha: "0123abcd".to_string(),
        commit_date: "2026-11-27T10:00:00+01:00".to_string(),
        branch: "main".to_string(),
        gh_run_id: "9001".to_string(),
        gh_run_attempt: "1".to_string(),
        machine: "hpc7a.96xlarge".to_string(),
    });

    let mut expected = expected("sanity", true, None, &Value::Null);
    expected["run"] = json!({
        "commit_sha": "0123abcd",
        "commit_date": "2026-11-27T10:00:00+01:00",
        "branch": "main",
        "gh_run_id": "9001",
        "gh_run_attempt": "1",
        "machine": "hpc7a.96xlarge",
    });
    assert_format(&output, &expected);
}

#[test]
fn test_equal_bounds_are_accepted_ci_run_filter() {
    let measurement = BoundedMeasurement::new(1.5e-5, 1.5e-5, Some((1.5e-5, 1.5e-5)));
    let value = 1.5e-5.to_string();
    assert_eq!(
        serde_json::to_value(measurement).unwrap(),
        json!({
            "value": { "measured": value, "expected": value },
            "confidence_interval": { "lower": value, "upper": value },
        }),
    );
}

#[test]
#[should_panic(expected = "invalid interval")]
fn test_reversed_bounds_are_rejected_ci_run_filter() {
    BoundedMeasurement::new(1.2e-5, 1.5e-5, Some((2.4e-5, 5.1e-6)));
}

#[test]
#[should_panic(expected = "invalid interval")]
fn test_reversed_log2_bounds_are_rejected_ci_run_filter() {
    BoundedMeasurement::with_log2(pow2(-129), pow2(-128), Some((pow2(-127), pow2(-130))));
}

#[test]
#[should_panic(expected = "not finite")]
fn test_nan_bound_is_rejected_ci_run_filter() {
    BoundedMeasurement::new(1.2e-5, 1.5e-5, Some((f64::NAN, 2.4e-5)));
}

#[test]
#[should_panic(expected = "not finite")]
fn test_nan_measurement_is_rejected_ci_run_filter() {
    Measurement::new(f64::NAN, 15.0);
}

#[test]
#[should_panic(expected = "not finite")]
fn test_infinite_measurement_is_rejected_ci_run_filter() {
    BoundedMeasurement::new(f64::INFINITY, 1.5e-5, None);
}

#[test]
#[should_panic(expected = "is negative")]
fn test_negative_log2_value_is_rejected_ci_run_filter() {
    BoundedMeasurement::with_log2(-pow2(-129), pow2(-128), None);
}

#[test]
fn test_name_is_kind_and_atomic_pattern_ci_run_filter() {
    assert_eq!(
        test_name(TestKind::Sanity, ATOMIC_PATTERN),
        "sanity_check_encrypt_dp_ks_ms"
    );
    assert_eq!(
        test_name(TestKind::Noise, ATOMIC_PATTERN),
        "noise_check_encrypt_dp_ks_ms"
    );
    assert_eq!(
        test_name(TestKind::Pfail, ATOMIC_PATTERN),
        "pfail_check_encrypt_dp_ks_ms"
    );
}

#[test]
fn test_layer_format_ci_run_filter() {
    assert_eq!(serialized_str(Layer::Shortint), "shortint");
    #[cfg(feature = "gpu")]
    assert_eq!(serialized_str(Layer::Integer), "integer");
    #[cfg(all(feature = "integer", feature = "experimental"))]
    assert_eq!(serialized_str(Layer::HighLevelApi), "high_level_api");
}

#[test]
fn test_file_name_has_layer_name_param_and_backend_ci_run_filter() {
    let name = test_name(TestKind::Noise, ATOMIC_PATTERN);
    assert_eq!(
        file_name(Layer::Shortint, &name, PARAM_NAME, Backend::Cpu),
        "shortint-noise_check_encrypt_dp_ks_ms-test_meta_param-cpu"
    );
}
