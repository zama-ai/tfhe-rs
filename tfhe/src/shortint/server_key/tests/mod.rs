pub mod modulus_switch_compression;
pub mod noise_distribution;
pub mod noise_level;
pub mod parameterized_test;
pub mod parameterized_test_bivariate_pbs_compliant;
pub mod shortint_compact_pk;

/// Number of assert in randomized tests
const NB_TESTS: usize = 200;

#[test]
fn deserialize_multi_bit_bsk_with_unsupported_grouping_factor_ci_run_filter() {
    use crate::core_crypto::prelude::*;
    use crate::shortint::server_key::ShortintBootstrappingKey;
    use tfhe_versionable::{Unversionize, Versionize};

    let fourier_bsk = FourierLweMultiBitBootstrapKeyOwned::new(
        LweDimension(5),
        GlweSize(2),
        PolynomialSize(256),
        DecompositionBaseLog(2),
        DecompositionLevelCount(1),
        LweBskGroupingFactor(5),
    );
    let bsk = ShortintBootstrappingKey::<u64>::MultiBit {
        fourier_bsk,
        deterministic_execution: false,
    };

    // Nothing is derived from the grouping factor during deserialization, unsupported values are
    // rejected by the conformance check
    let versioned_bytes = bincode::serialize(&bsk.versionize()).unwrap();
    let versioned = bincode::deserialize(&versioned_bytes).unwrap();
    assert!(ShortintBootstrappingKey::<u64>::unversionize(versioned).is_ok());

    let bytes = bincode::serialize(&bsk).unwrap();
    assert!(bincode::deserialize::<ShortintBootstrappingKey<u64>>(&bytes).is_ok());
}
