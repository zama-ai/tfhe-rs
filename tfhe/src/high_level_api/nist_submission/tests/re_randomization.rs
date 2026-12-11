use crate::high_level_api::nist_submission::{
    preproc_eval, NistSubmissionReRandomize, NIST_META_PARAMS_2_2,
};
use crate::high_level_api::prelude::*;
use crate::high_level_api::tests::cpk_re_randomization::setup_re_rand_test;
use crate::high_level_api::{
    CompactPublicKey, CompressedCiphertextListBuilder, FheBool, FheInt8, FheUint64, FheUint8,
    ReRandomizationContext, ReRandomizationMetadata, ServerKey,
};
use crate::integer::IntegerRadixCiphertext;
use crate::shortint::ciphertext::test::assert_re_randomizations_only_differ_by_bootstrap;
use crate::shortint::parameters::v1_5::meta::cpu::V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
use crate::shortint::parameters::v1_6::meta::cpu::V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
use crate::shortint::parameters::MetaParameters;
use crate::shortint::Ciphertext;
use crate::{set_server_key, ClientKey};

#[test]
fn test_dyn_rerand() {
    let params = V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
    let (cks, sks, cpk) = setup_re_rand_test(params);
    set_server_key(sks.decompress());
    execute_dyn_rerand_test(&cks, &cpk);
}

fn execute_dyn_rerand_test(cks: &ClientKey, cpk: &CompactPublicKey) {
    let clear_a = rand::random::<u64>();
    let clear_b = rand::random::<u64>();
    let mut a = FheUint64::encrypt(clear_a, cks);
    let mut b = FheUint64::encrypt(clear_b, cks);

    // Simulate a 256 bits hash added as metadata
    let rand_a: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
    let rand_b: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
    a.re_randomization_metadata_mut().set_data(&rand_a);
    b.re_randomization_metadata_mut().set_data(&rand_b);

    let mut builder = CompressedCiphertextListBuilder::new();
    builder.push(a);
    builder.push(b);
    let list = builder.build().unwrap();

    let mut a: FheUint64 = list.get(0).unwrap().unwrap();
    let mut b: FheUint64 = list.get(1).unwrap().unwrap();

    assert_eq!(a.re_randomization_metadata().data(), &rand_a);
    assert_eq!(b.re_randomization_metadata().data(), &rand_b);

    let mut dyn_cts: Vec<&mut dyn NistSubmissionReRandomize> = vec![&mut a, &mut b];

    preproc_eval(&mut dyn_cts, b"FheUint64+FheUint64".as_slice(), cpk).unwrap();

    assert!(a.re_randomization_metadata().data().is_empty());
    assert!(b.re_randomization_metadata().data().is_empty());

    let c = a + b;
    let dec: u64 = c.decrypt(cks);

    assert_eq!(clear_a.wrapping_add(clear_b), dec);
}

#[test]
fn test_nist_rerand_only_skips_bootstrap() {
    execute_nist_rerand_only_skips_bootstrap_test(NIST_META_PARAMS_2_2);
}

#[test]
fn test_nist_rerand_with_derived_cpk_only_skips_bootstrap() {
    execute_nist_rerand_only_skips_bootstrap_test(
        V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128,
    );
}

fn execute_nist_rerand_only_skips_bootstrap_test(params: MetaParameters) {
    let (cks, sks, cpk) = setup_re_rand_test(params);
    let sks = sks.decompress();
    set_server_key(sks.clone());

    assert_nist_rerand_only_skips_bootstrap(
        FheUint8::encrypt(rand::random::<u8>(), &cks),
        &cpk,
        &sks,
        FheUint8::re_randomization_metadata_mut,
        |ct| ct.into_raw_parts().0.into_blocks(),
    );
    assert_nist_rerand_only_skips_bootstrap(
        FheInt8::encrypt(rand::random::<i8>(), &cks),
        &cpk,
        &sks,
        FheInt8::re_randomization_metadata_mut,
        |ct| ct.into_raw_parts().0.into_blocks(),
    );
    assert_nist_rerand_only_skips_bootstrap(
        FheBool::encrypt(rand::random::<bool>(), &cks),
        &cpk,
        &sks,
        FheBool::re_randomization_metadata_mut,
        |ct| vec![ct.into_raw_parts()],
    );
}

/// Checks that `nist_submission_re_randomize` clears the metadata of `ct` and that, with the same
/// seed, the only difference with `re_randomize` is the bootstrap that ends `re_randomize`.
fn assert_nist_rerand_only_skips_bootstrap<T>(
    mut ct: T,
    cpk: &CompactPublicKey,
    sks: &ServerKey,
    metadata_mut: impl Fn(&mut T) -> &mut ReRandomizationMetadata,
    into_blocks: impl Fn(T) -> Vec<Ciphertext>,
) where
    T: NistSubmissionReRandomize + ReRandomize + Clone,
{
    // Simulate a 256 bits hash added as metadata
    let metadata: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
    metadata_mut(&mut ct).set_data(&metadata);

    let seed = || {
        let mut re_rand_context =
            ReRandomizationContext::new(*b"TFHE_Rrd", [b"nist".as_slice()], *b"TFHE_Enc");
        re_rand_context.add_ciphertext(&ct);
        re_rand_context.finalize().next_seed().unwrap()
    };

    let mut with_bootstrap = ct.clone();
    with_bootstrap.re_randomize(cpk, seed()).unwrap();

    let mut without_bootstrap = ct.clone();
    without_bootstrap
        .nist_submission_re_randomize(cpk, seed())
        .unwrap();

    assert!(metadata_mut(&mut without_bootstrap).data().is_empty());

    assert_re_randomizations_only_differ_by_bootstrap(
        &sks.pbs_key().key,
        &into_blocks(without_bootstrap),
        &into_blocks(with_bootstrap),
    );
}

#[cfg(feature = "gpu")]
mod gpu {
    use super::*;

    #[test]
    fn test_gpu_dyn_rerand_is_not_supported() {
        let params = V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
        let (cks, sks, cpk) = setup_re_rand_test(params);
        set_server_key(sks.decompress_to_gpu());

        let clear_a = rand::random::<u64>();
        let mut a = FheUint64::encrypt(clear_a, &cks);

        // Simulate a 256 bits hash added as metadata
        let rand_a: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
        a.re_randomization_metadata_mut().set_data(&rand_a);

        let error = preproc_eval(&mut [&mut a], b"FheUint64".as_slice(), &cpk).unwrap_err();

        assert!(
            error.to_string().contains("GPU does not support"),
            "unexpected error: {error}"
        );

        assert_eq!(a.re_randomization_metadata().data(), &rand_a);

        let dec: u64 = a.decrypt(&cks);
        assert_eq!(dec, clear_a);
    }
}
