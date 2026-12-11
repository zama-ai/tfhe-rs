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
use crate::shortint::Ciphertext;
use crate::ReRandomizationContext;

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

/// Re-randomizes the blocks that `cpu_blocks` returns as the NIST submission specifies.
///
/// `cpu_blocks` moves the blocks to the CPU: it is only called once the current server key is
/// known to support this re-randomization.
fn nist_submission_re_randomize_blocks<'blocks>(
    cpu_blocks: impl FnOnce() -> &'blocks mut [Ciphertext],
    compact_public_key: &CompactPublicKey,
    seed: ReRandomizationSeed,
) -> crate::Result<()> {
    global_state::with_internal_keys(|key| match key {
        InternalServerKey::Cpu(key) => {
            let re_randomization_key =
                key.integer_re_randomization_key_from_mode(compact_public_key.into())?;
            let (re_randomization_cpk, re_randomization_ksk) =
                re_randomization_key.get_cpk_and_optional_ksk();

            re_randomization_cpk
                .key
                .nist_submission_re_randomize_ciphertexts(
                    cpu_blocks(),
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
            || core::slice::from_mut(&mut self.ciphertext.as_cpu_mut().0),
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
            || self.ciphertext.as_cpu_mut().blocks_mut(),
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
            || self.ciphertext.as_cpu_mut().blocks_mut(),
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
