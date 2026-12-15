use crate::core_crypto::prelude::{EncryptionKeyChoice, LweCiphertext, LweSize, PBSOrder};
use crate::high_level_api::nist_submission::re_randomization::re_randomize_without_pbs;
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
use crate::shortint::ciphertext::test::assert_re_randomization_properties;
use crate::shortint::ciphertext::{
    Degree, ReRandomizationContext as ShortintReRandomizationContext,
};
use crate::shortint::key_switching_key::KeySwitchingKeyMaterialView;
use crate::shortint::parameters::v1_5::meta::cpu::V1_5_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
use crate::shortint::parameters::v1_6::meta::cpu::V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128;
use crate::shortint::parameters::{AtomicPatternKind, CiphertextModulus, MetaParameters};
use crate::shortint::{Ciphertext, ServerKey as ShortintServerKey};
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
fn test_nist_rerand() {
    execute_nist_rerand_test(NIST_META_PARAMS_2_2);
}

#[test]
fn test_nist_rerand_with_derived_cpk() {
    execute_nist_rerand_test(V1_6_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_BIG_ZKV2_TUNIFORM_2M128);
}

fn execute_nist_rerand_test(params: MetaParameters) {
    let (cks, sks, cpk) = setup_re_rand_test(params);
    let sks = sks.decompress();
    set_server_key(sks.clone());

    assert_nist_rerand_only_skips_pbs(
        FheUint8::encrypt(rand::random::<u8>(), &cks),
        &cpk,
        &sks,
        FheUint8::re_randomization_metadata_mut,
        |ct| ct.into_raw_parts().0.into_blocks(),
    );
    assert_nist_rerand_only_skips_pbs(
        FheInt8::encrypt(rand::random::<i8>(), &cks),
        &cpk,
        &sks,
        FheInt8::re_randomization_metadata_mut,
        |ct| ct.into_raw_parts().0.into_blocks(),
    );
    assert_nist_rerand_only_skips_pbs(
        FheBool::encrypt(rand::random::<bool>(), &cks),
        &cpk,
        &sks,
        FheBool::re_randomization_metadata_mut,
        |ct| vec![ct.into_raw_parts()],
    );

    execute_re_randomize_without_pbs_test(&cks, &sks, &cpk);
}

/// Checks that bootstrapping `without_pbs` with `server_key` and an identity lookup table gives
/// `with_pbs`: the re-randomizations they come from only differ by that PBS.
#[track_caller]
fn assert_re_randomizations_only_differ_by_pbs(
    server_key: &ShortintServerKey,
    without_pbs: &[Ciphertext],
    with_pbs: &[Ciphertext],
) {
    let identity_lut = server_key.generate_lookup_table(|x| x);

    assert_eq!(without_pbs.len(), with_pbs.len());
    for (without_pbs, with_pbs) in without_pbs.iter().zip(with_pbs) {
        assert_ne!(without_pbs.ct, with_pbs.ct);

        let bootstrapped = server_key.apply_lookup_table(without_pbs, &identity_lut);
        assert_eq!(bootstrapped.ct, with_pbs.ct);
    }
}

/// Checks that `nist_submission_re_randomize` clears the metadata of `ct` and that, with the same
/// seed, the only difference with `re_randomize` is the PBS that ends `re_randomize`.
fn assert_nist_rerand_only_skips_pbs<T>(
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

    let mut with_pbs = ct.clone();
    with_pbs.re_randomize(cpk, seed()).unwrap();

    let mut without_pbs = ct.clone();
    without_pbs
        .nist_submission_re_randomize(cpk, seed())
        .unwrap();

    assert!(metadata_mut(&mut without_pbs).data().is_empty());

    assert_re_randomizations_only_differ_by_pbs(
        &sks.pbs_key().key,
        &into_blocks(without_pbs),
        &into_blocks(with_pbs),
    );
}

/// Checks `re_randomize_without_pbs` on blocks, with the keys that the NIST re-randomization gets
/// from `sks` for `cpk`.
fn execute_re_randomize_without_pbs_test(cks: &ClientKey, sks: &ServerKey, cpk: &CompactPublicKey) {
    let shortint_cks = &cks.key.key.key;
    let shortint_sks = &sks.pbs_key().key;

    let re_randomization_key = sks
        .integer_re_randomization_key_from_mode(cpk.into())
        .unwrap();
    let (re_randomization_cpk, re_randomization_ksk) =
        re_randomization_key.get_cpk_and_optional_ksk();
    let shortint_cpk = &re_randomization_cpk.key;
    let shortint_ksk = re_randomization_ksk.map(|ksk| ksk.material);

    let seed = |cts: &[Ciphertext]| {
        let mut re_rand_context = ShortintReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc");
        re_rand_context.add_ciphertext_iterator(cts);
        re_rand_context.finalize().next_seed()
    };

    // The re-randomization must make a trivial ciphertext non trivial, must return any value of
    // the plaintext space, carry included, and must keep the degree, whatever it is
    {
        let trivial_clear = 1;
        let mut clears = vec![trivial_clear];
        let mut inputs = vec![shortint_sks.create_trivial(trivial_clear)];

        let message_modulus = shortint_sks.message_modulus.0;
        let max_degree = shortint_sks.max_degree().get();
        for degree in [0, 1, message_modulus - 1, max_degree] {
            for clear in 0..=degree {
                let mut ct = shortint_cks.unchecked_encrypt(clear);
                ct.degree = Degree::new(degree);

                clears.push(clear);
                inputs.push(ct);
            }
        }

        let mut without_pbs = inputs.clone();
        re_randomize_without_pbs(
            &mut without_pbs,
            shortint_cpk,
            shortint_ksk.as_ref(),
            seed(&inputs),
        )
        .unwrap();

        for ((ct, input), clear) in without_pbs.iter().zip(inputs.iter()).zip(clears.iter()) {
            assert_re_randomization_properties(shortint_cks, input, ct, *clear);
        }

        let not_trivial = &without_pbs[0];
        assert!(not_trivial.ct.get_mask().as_ref().iter().any(|&x| x != 0));

        let mut with_pbs = inputs.clone();
        shortint_cpk
            .re_randomize_ciphertexts(
                &mut with_pbs,
                shortint_ksk.as_ref(),
                shortint_sks,
                seed(&inputs),
            )
            .unwrap();

        assert_re_randomizations_only_differ_by_pbs(shortint_sks, &without_pbs, &with_pbs);
    }

    // Ciphertexts or keys that cannot be used for the re-randomization must make the call fail
    // without modifying any ciphertext
    {
        let valid = shortint_cks.encrypt(1);
        let lwe_size = valid.ct.lwe_size();
        let invalid = |update: &dyn Fn(&mut Ciphertext)| {
            let mut ct = valid.clone();
            update(&mut ct);
            ct
        };
        let among_valid = |ct: Ciphertext| vec![valid.clone(), ct, valid.clone()];

        let assert_rejected = |mut cts: Vec<Ciphertext>,
                               ksk: Option<&KeySwitchingKeyMaterialView>,
                               expected_error: &str| {
            let inputs = cts.clone();

            let error =
                re_randomize_without_pbs(&mut cts, shortint_cpk, ksk, seed(&inputs)).unwrap_err();

            assert!(
                error.to_string().contains(expected_error),
                "expected an error containing {expected_error:?}, got {error}"
            );
            assert_eq!(cts, inputs);
        };

        let other_ciphertext_modulus = CiphertextModulus::try_new_power_of_2(63).unwrap();

        assert_rejected(
            among_valid(shortint_sks.unchecked_add(&valid, &valid)),
            shortint_ksk.as_ref(),
            "nominal noise level",
        );
        assert_rejected(
            among_valid(invalid(&|ct| {
                ct.ct = LweCiphertext::new(0, LweSize(lwe_size.0 + 1), ct.ct.ciphertext_modulus())
            })),
            shortint_ksk.as_ref(),
            "same LWE size",
        );
        assert_rejected(
            among_valid(invalid(&|ct| {
                ct.ct = LweCiphertext::new(0, lwe_size, other_ciphertext_modulus)
            })),
            shortint_ksk.as_ref(),
            "same ciphertext modulus",
        );

        if let Some(ksk) = shortint_ksk {
            let bootstrap_keyswitch = invalid(&|ct| {
                ct.atomic_pattern = AtomicPatternKind::Standard(PBSOrder::BootstrapKeyswitch)
            });

            assert_rejected(
                among_valid(bootstrap_keyswitch.clone()),
                Some(&ksk),
                "same PBS order",
            );
            assert_rejected(
                vec![bootstrap_keyswitch],
                Some(&KeySwitchingKeyMaterialView {
                    destination_key: EncryptionKeyChoice::Small,
                    ..ksk
                }),
                "requires the keyswitch then bootstrap PBS order",
            );
            assert_rejected(
                vec![valid.clone()],
                Some(&KeySwitchingKeyMaterialView {
                    cast_rshift: 1,
                    ..ksk
                }),
                "non-zero shift",
            );
        }
    }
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
