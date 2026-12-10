use crate::core_crypto::fft_impl::common::tests::test_bootstrap_generic;
use crate::core_crypto::fft_impl::fft64::crypto::bootstrap::FourierLweBootstrapKeyOwned;
use crate::core_crypto::prelude::test::{FFT_U32_PARAMS, FFT_U64_PARAMS};

#[test]
fn test_bootstrap_u64() {
    test_bootstrap_generic::<u64, FourierLweBootstrapKeyOwned>(FFT_U64_PARAMS);
}

#[test]
fn test_bootstrap_u32() {
    test_bootstrap_generic::<u32, FourierLweBootstrapKeyOwned>(FFT_U32_PARAMS);
}

#[test]
fn test_bootstrap_key_conformance_rejects_invalid_fields() {
    use crate::conformance::ParameterSetConformant;
    use crate::core_crypto::fft_impl::fft64::crypto::bootstrap::LweBootstrapKeyConformanceParams;
    use crate::core_crypto::prelude::*;

    let params = LweBootstrapKeyConformanceParams {
        decomp_base_log: DecompositionBaseLog(2),
        decomp_level_count: DecompositionLevelCount(1),
        input_lwe_dimension: LweDimension(2),
        output_glwe_size: GlweSize(2),
        polynomial_size: PolynomialSize(256),
        ciphertext_modulus: CiphertextModulus::new_native(),
    };

    let bsk = FourierLweBootstrapKeyOwned::new(
        params.input_lwe_dimension,
        params.output_glwe_size,
        params.polynomial_size,
        params.decomp_base_log,
        params.decomp_level_count,
    );
    assert!(bsk.is_conformant(&params));

    let odd_polynomial_size_params = LweBootstrapKeyConformanceParams {
        polynomial_size: PolynomialSize(257),
        ..params
    };
    assert!(!bsk.is_conformant(&odd_polynomial_size_params));

    // Used to overflow when computing the expected size from the key fields
    let mut json = serde_json::to_value(&bsk).unwrap();
    json["input_lwe_dimension"] = serde_json::json!(usize::MAX);
    let bsk: FourierLweBootstrapKeyOwned = serde_json::from_value(json).unwrap();
    assert!(!bsk.is_conformant(&params));
}

#[test]
fn test_multi_bit_bootstrap_key_conformance_rejects_invalid_fields() {
    use crate::conformance::ParameterSetConformant;
    use crate::core_crypto::prelude::*;

    let params = MultiBitBootstrapKeyConformanceParams {
        decomp_base_log: DecompositionBaseLog(2),
        decomp_level_count: DecompositionLevelCount(1),
        input_lwe_dimension: LweDimension(4),
        output_glwe_size: GlweSize(2),
        polynomial_size: PolynomialSize(256),
        grouping_factor: LweBskGroupingFactor(2),
        ciphertext_modulus: CiphertextModulus::new_native(),
    };

    let bsk = FourierLweMultiBitBootstrapKeyOwned::new(
        params.input_lwe_dimension,
        params.output_glwe_size,
        params.polynomial_size,
        params.decomp_base_log,
        params.decomp_level_count,
        params.grouping_factor,
    );
    assert!(bsk.is_conformant(&params));

    let odd_polynomial_size_params = MultiBitBootstrapKeyConformanceParams {
        polynomial_size: PolynomialSize(257),
        ..params
    };
    assert!(!bsk.is_conformant(&odd_polynomial_size_params));

    let non_multiple_lwe_dimension_params = MultiBitBootstrapKeyConformanceParams {
        input_lwe_dimension: LweDimension(5),
        ..params
    };
    assert!(!bsk.is_conformant(&non_multiple_lwe_dimension_params));

    // Used to divide by zero
    let mut json = serde_json::to_value(&bsk).unwrap();
    json["grouping_factor"] = serde_json::json!(0usize);
    let bsk: FourierLweMultiBitBootstrapKeyOwned = serde_json::from_value(json).unwrap();
    assert!(!bsk.is_conformant(&params));
}
