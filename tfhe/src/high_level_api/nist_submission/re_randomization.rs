use crate::core_crypto::prelude::{
    keyswitch_lwe_ciphertext, lwe_ciphertext_add_assign, ContiguousEntityContainer, LweCiphertext,
    LweCiphertextCount, PBSOrder,
};
use crate::high_level_api::global_state;
use crate::high_level_api::keys::InternalServerKey;
use crate::high_level_api::nist_submission::{
    CompactPublicKey, FheBool, FheInt, FheIntId, FheUint, FheUintId,
};
use crate::high_level_api::re_randomization::ReRandContextAdd;
use crate::integer::ciphertext::{
    IntegerCiphertext, ReRandomizationSeed, ReRandomizationSeedHasher,
};
use crate::shortint::ciphertext::ReRandomizationHashAlgo;
use crate::shortint::key_switching_key::KeySwitchingKeyMaterialView;
use crate::shortint::parameters::NoiseLevel;
use crate::shortint::{Ciphertext, CompactPublicKey as ShortintCompactPublicKey};
use crate::ReRandomizationContext;
use rayon::prelude::*;

/// Does the re-randomization following NIST submission documents
///
/// An encryption of zero, generated from `seed` with `compact_public_key`, is added to each
/// ciphertext. It is first keyswitched with `key_switching_key_material` if there is one: without
/// it, the compact public key must have been generated from the secret key the ciphertexts are
/// encrypted under.
///
/// If one of the ciphertexts cannot be re-randomized with the provided keys, an error is returned
/// and no ciphertext is modified.
pub(super) fn re_randomize_without_pbs(
    cts: &mut [Ciphertext],
    compact_public_key: &ShortintCompactPublicKey,
    key_switching_key_material: Option<&KeySwitchingKeyMaterialView>,
    seed: ReRandomizationSeed,
) -> crate::Result<()> {
    if let Some(key_switching_key_material) = key_switching_key_material {
        let ksk_pbs_order = key_switching_key_material.destination_key.into_pbs_order();

        if cts
            .iter()
            .any(|ct| ct.atomic_pattern.pbs_order() != ksk_pbs_order)
        {
            return Err(crate::error!(
                "NIST re-randomization: the ciphertext and the re-randomization keyswitching key \
                do not have the same PBS order",
            ));
        }

        if ksk_pbs_order != PBSOrder::KeyswitchBootstrap {
            return Err(crate::error!(
                "NIST re-randomization requires the keyswitch then bootstrap PBS order",
            ));
        }

        if key_switching_key_material.cast_rshift != 0 {
            return Err(crate::error!(
                "NIST re-randomization does not support a re-randomization keyswitching key with \
                a non-zero shift",
            ));
        }

        if key_switching_key_material
            .key_switching_key
            .input_key_lwe_dimension()
            != compact_public_key.parameters().encryption_lwe_dimension
        {
            return Err(crate::error!(
                "NIST re-randomization: the compact public key and the re-randomization \
                keyswitching key do not have the same LWE dimension",
            ));
        }
    }

    // LWE size and ciphertext modulus of the encryptions of zero when they are added to the
    // ciphertexts
    let (zero_lwe_size, zero_ciphertext_modulus) = key_switching_key_material.map_or_else(
        || {
            let parameters = compact_public_key.parameters();

            (
                parameters.encryption_lwe_dimension.to_lwe_size(),
                parameters.ciphertext_modulus,
            )
        },
        |key_switching_key_material| {
            let key_switching_key = key_switching_key_material.key_switching_key;

            (
                key_switching_key.output_lwe_size(),
                key_switching_key.ciphertext_modulus(),
            )
        },
    );

    for ct in cts.iter() {
        if ct.ct.lwe_size() != zero_lwe_size {
            return Err(crate::error!(
                "NIST re-randomization: the ciphertext and the re-randomization keys do not have \
                the same LWE size",
            ));
        }

        if ct.ct.ciphertext_modulus() != zero_ciphertext_modulus {
            return Err(crate::error!(
                "NIST re-randomization: the ciphertext and the re-randomization keys do not have \
                the same ciphertext modulus",
            ));
        }

        if ct.noise_level() > NoiseLevel::NOMINAL {
            return Err(crate::error!(
                "NIST re-randomization requires a ciphertext with at most a nominal noise level",
            ));
        }
    }

    let encryption_of_zero =
        compact_public_key.prepare_cpk_zero_for_rerand(seed, LweCiphertextCount(cts.len()));

    let zero_lwes = encryption_of_zero.expand_into_lwe_ciphertext_list();

    cts.par_iter_mut()
        .zip(zero_lwes.par_iter())
        .for_each(|(ct, zero_lwe)| {
            match key_switching_key_material {
                Some(key_switching_key_material) => {
                    let mut keyswitched_zero_lwe =
                        LweCiphertext::new(0, zero_lwe_size, zero_ciphertext_modulus);

                    // Keyswitch from the compact public key parameters to the compute ones
                    keyswitch_lwe_ciphertext(
                        key_switching_key_material.key_switching_key,
                        &zero_lwe,
                        &mut keyswitched_zero_lwe,
                    );

                    lwe_ciphertext_add_assign(&mut ct.ct, &keyswitched_zero_lwe);
                }
                None => lwe_ciphertext_add_assign(&mut ct.ct, &zero_lwe),
            }

            // The noise level of the inputs is at most nominal, so it can be set unconditionally
            ct.set_noise_level_to_nominal();
        });

    Ok(())
}

pub trait NistSubmissionReRandomize: ReRandContextAdd {
    /// Re-randomize the ciphertext using the provided public key and seed.
    ///
    /// The random elements of the ciphertexts will be changed but it will still encrypt the same
    /// value.
    ///
    /// Unlike [`ReRandomize::re_randomize`](crate::prelude::ReRandomize::re_randomize), the
    /// ciphertext is not bootstrapped once the encryptions of zero are added to it.
    fn nist_submission_re_randomize(
        &mut self,
        compact_public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()>;
}

/// Re-randomizes the blocks that `cpu_blocks` returns following NIST submission documents.
///
/// `cpu_blocks` moves the blocks to the CPU: it is only called once the current server key is
/// known to support this re-randomization.
fn nist_submission_re_randomize_blocks(
    cpu_blocks: &mut [Ciphertext],
    compact_public_key: &CompactPublicKey,
    seed: ReRandomizationSeed,
) -> crate::Result<()> {
    global_state::with_internal_keys(|key| match key {
        InternalServerKey::Cpu(key) => {
            let re_randomization_key =
                key.integer_re_randomization_key_from_mode(compact_public_key.into())?;
            let (re_randomization_cpk, re_randomization_ksk) =
                re_randomization_key.get_cpk_and_optional_ksk();

            re_randomize_without_pbs(
                cpu_blocks,
                &re_randomization_cpk.key,
                re_randomization_ksk.map(|ksk| ksk.material).as_ref(),
                seed,
            )
        }
        #[cfg(feature = "gpu")]
        InternalServerKey::Cuda(_) => Err(crate::error!(
            "GPU does not support the NIST specific re-randomization"
        )),
        #[cfg(feature = "hpu")]
        InternalServerKey::Hpu(_) => Err(crate::error!("HPU does not support re-randomization")),
    })
}

impl NistSubmissionReRandomize for FheBool {
    fn nist_submission_re_randomize(
        &mut self,
        compact_public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        nist_submission_re_randomize_blocks(
            core::slice::from_mut(&mut self.ciphertext.as_cpu_mut().0),
            compact_public_key,
            seed,
        )?;

        self.re_randomization_metadata_mut().clear();

        Ok(())
    }
}

impl<Id> NistSubmissionReRandomize for FheUint<Id>
where
    Id: FheUintId,
{
    fn nist_submission_re_randomize(
        &mut self,
        compact_public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        nist_submission_re_randomize_blocks(
            self.ciphertext.as_cpu_mut().blocks_mut(),
            compact_public_key,
            seed,
        )?;

        self.re_randomization_metadata_mut().clear();

        Ok(())
    }
}

impl<Id> NistSubmissionReRandomize for FheInt<Id>
where
    Id: FheIntId,
{
    fn nist_submission_re_randomize(
        &mut self,
        compact_public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        nist_submission_re_randomize_blocks(
            self.ciphertext.as_cpu_mut().blocks_mut(),
            compact_public_key,
            seed,
        )?;

        self.re_randomization_metadata_mut().clear();

        Ok(())
    }
}

pub fn preproc_eval(
    inputs: &mut [&mut dyn NistSubmissionReRandomize],
    function_description: &[u8],
    compact_public_key: &CompactPublicKey,
) -> crate::Result<()> {
    let mut re_rand_context = ReRandomizationContext::new_with_hasher(
        [function_description],
        *b"TFHE_Enc",
        ReRandomizationSeedHasher::new(ReRandomizationHashAlgo::Shake256, *b"TFHE_Rrd"),
    );

    for input in inputs.iter_mut() {
        re_rand_context.add_ciphertext(&**input);
    }

    let mut seed_gen = re_rand_context.finalize();

    for input in inputs {
        let seed = seed_gen.next_seed()?;
        input.nist_submission_re_randomize(compact_public_key, seed)?;
    }

    Ok(())
}
