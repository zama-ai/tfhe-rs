//! Update the random elements (mask and noise) of a ciphertext without changing its plaintext value
//!
//! This works by generating encrypted zeros using a public key, that will be added to the input
//! ciphertexts. Ciphertexts encrypted under the compute keys are then bootstrapped.

use crate::core_crypto::algorithms::lwe_encryption::re_randomization::rerand_encrypt_lwe_compact_ciphertext_list_with_compact_public_key;
use crate::core_crypto::algorithms::{keyswitch_lwe_ciphertext, lwe_ciphertext_add_assign};
use crate::core_crypto::commons::generators::NoiseRandomGenerator;
use crate::core_crypto::commons::math::random::{DefaultRandomGenerator, XofSeed};
use crate::core_crypto::commons::parameters::{LweCiphertextCount, PlaintextCount};
use crate::core_crypto::commons::traits::*;
use crate::core_crypto::entities::{LweCiphertext, LweCompactCiphertextList, PlaintextList};
use crate::core_crypto::prelude::lwe_compact_ciphertext_list_add_assign;
use crate::shortint::atomic_pattern::AtomicPattern;
use crate::shortint::ciphertext::NoiseLevel;
use crate::shortint::key_switching_key::KeySwitchingKeyMaterialView;
use crate::shortint::oprf::{OprfSeed, RandomBitsRleLeBytes};
use crate::shortint::{Ciphertext, CompactPublicKey, PBSOrder, ServerKey};

use rayon::prelude::*;
use shake::{ExtendableOutput, Update, XofReader};
use std::io::Read;

use super::CompactCiphertextList;

/// Size of the re-randomization seed in bits
const RERAND_SEED_BITS: usize = 256;

/// The XoF algorithm used to generate the re-randomization seed
#[derive(Copy, Clone, Default, Debug)]
pub enum ReRandomizationHashAlgo {
    /// Used for NIST compliance
    Shake256,
    /// Faster, should be preferred unless you have specific requirements
    #[default]
    Blake3,
}

/// The hash state used for the re-randomization seed generation
#[derive(Clone)]
// blake3 is the larger variant but we expect it to be used more in performance sensitive contexts
#[allow(clippy::large_enum_variant)]
pub enum ReRandomizationSeedHasher {
    Shake256(shake::Shake256),
    Blake3(blake3::Hasher),
}

impl ReRandomizationSeedHasher {
    /// Create a new hash state for the provided algorithm
    pub fn new(
        algo: ReRandomizationHashAlgo,
        rerand_root_seed_domain_separator: [u8; XofSeed::DOMAIN_SEP_LEN],
    ) -> Self {
        let mut hasher = match algo {
            ReRandomizationHashAlgo::Shake256 => Self::Shake256(shake::Shake256::default()),
            ReRandomizationHashAlgo::Blake3 => Self::Blake3(blake3::Hasher::default()),
        };

        hasher.update(&rerand_root_seed_domain_separator);
        hasher
    }

    /// Update the hash state with new data
    fn update(&mut self, data: &[u8]) {
        match self {
            Self::Shake256(hasher) => hasher.update(data),
            Self::Blake3(hasher) => {
                hasher.update(data);
            }
        }
    }

    /// Consume the state to generate a seed
    fn finalize(self) -> [u8; RERAND_SEED_BITS / 8] {
        let mut res = [0; RERAND_SEED_BITS / 8];
        match self {
            Self::Shake256(hasher) => {
                let mut reader = hasher.finalize_xof();
                reader.read(&mut res);
            }
            Self::Blake3(hasher) => {
                let mut reader = hasher.finalize_xof();
                reader
                    .read_exact(&mut res)
                    .expect("XoF reader should not EoF");
            }
        }
        res
    }
}

impl From<shake::Shake256> for ReRandomizationSeedHasher {
    fn from(value: shake::Shake256) -> Self {
        Self::Shake256(value)
    }
}

impl From<blake3::Hasher> for ReRandomizationSeedHasher {
    fn from(value: blake3::Hasher) -> Self {
        Self::Blake3(value)
    }
}

/// A seed that can be used to re-randomize a ciphertext
///
/// This type cannot be cloned or copied, as a seed should only be used once.
pub struct ReRandomizationSeed(pub(crate) XofSeed);

impl ReRandomizationSeed {
    pub(crate) fn new_prf_rerand_seed(
        prf_re_randomization_context: &ReRandomizationContext,
        prf_seed: impl OprfSeed,
        random_bits_rle_bytes: &RandomBitsRleLeBytes,
    ) -> Self {
        let mut seed_gen = ReRandomizationSeedGen::new_prf_rerand_seed_gen(
            prf_re_randomization_context,
            prf_seed,
            random_bits_rle_bytes,
        );

        seed_gen.next_seed()
    }
}

/// The context that will be hashed and used to generate unique [`ReRandomizationSeed`].
///
/// At this level, the context will directly hash any data passed to it.
/// This means that the order in which the data will be hashed matches exactly the order in which
/// the different `add_*` functions are called
#[derive(Clone)]
pub struct ReRandomizationContext {
    hash_state: ReRandomizationSeedHasher,
    public_encryption_domain_separator: [u8; XofSeed::DOMAIN_SEP_LEN],
}

impl ReRandomizationContext {
    /// Create a new re-randomization context with the default seed hasher (blake3).
    ///
    /// `rerand_seeder_domain_separator` is the domain separator that will be fed into the
    /// seed generator.
    /// `public_encryption_domain_separator` is the domain separator that will be used along this
    /// seed to generate the encryptions of zero.
    ///
    /// (See [`XofSeed`] for more information)
    ///
    /// # Example
    /// ```rust
    /// use tfhe::shortint::ciphertext::ReRandomizationContext;
    /// // Simulate a 256 bits nonce
    /// let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
    /// let _re_rand_context = ReRandomizationContext::new(
    ///     *b"TFHE_Rrd",
    ///     *b"TFHE_Enc"
    ///  );
    pub fn new(
        rerand_seeder_domain_separator: [u8; XofSeed::DOMAIN_SEP_LEN],
        public_encryption_domain_separator: [u8; XofSeed::DOMAIN_SEP_LEN],
    ) -> Self {
        let seed_hasher = ReRandomizationSeedHasher::new(
            ReRandomizationHashAlgo::default(),
            rerand_seeder_domain_separator,
        );

        Self::new_with_hasher(public_encryption_domain_separator, seed_hasher)
    }

    /// Create a new re-randomization context with the provided seed hasher.
    pub fn new_with_hasher(
        public_encryption_domain_separator: [u8; XofSeed::DOMAIN_SEP_LEN],
        seed_hasher: ReRandomizationSeedHasher,
    ) -> Self {
        Self {
            hash_state: seed_hasher,
            public_encryption_domain_separator,
        }
    }

    /// Adds a new ciphertext to the re-randomization context
    pub fn add_ciphertext(&mut self, ciphertext: &Ciphertext) {
        self.add_ciphertext_iterator([ciphertext]);
    }

    /// Adds bytes to the re-randomization context
    pub fn add_bytes(&mut self, data: &[u8]) {
        self.hash_state.update(data);
    }

    pub fn add_ciphertext_iterator<'a, I>(&mut self, iter: I)
    where
        I: IntoIterator<Item = &'a Ciphertext>,
    {
        // Blake3 algorithm is faster when fed with larger chunks of data, so we copy all the
        // ciphertexts into a single buffer.

        // We try to estimate the buffer size and preallocate it. This is an estimate based on the
        // following assumptions:
        // - all ciphertexts have the same size
        // - the iterator size hint is correct
        // This is not critical as a bad estimate only results in reallocations in the worst case.
        let mut iter = iter.into_iter();
        let Some(first) = iter.next() else {
            return;
        };

        let hint = iter.size_hint();
        // Use the max iterator size if it exists, or default to the min one.
        let iter_len = hint.1.unwrap_or(hint.0);
        let tot_len = first.ct.as_ref().len() * iter_len;
        let mut copied: Vec<u64> = Vec::with_capacity(tot_len);

        copied.extend(first.ct.as_ref());
        for ciphertext in iter {
            copied.extend(ciphertext.ct.as_ref());
        }

        self.add_ciphertext_data_slice(&copied);
    }

    pub(crate) fn add_ciphertext_data_slice(&mut self, slice: &[u64]) {
        self.hash_state.update(bytemuck::cast_slice(slice));
    }

    /// Consumes the context to create a seed generator
    pub fn finalize(self) -> ReRandomizationSeedGen {
        let Self {
            hash_state,
            public_encryption_domain_separator,
        } = self;

        ReRandomizationSeedGen {
            hash_state,
            next_seed_index: 0,
            public_encryption_domain_separator,
        }
    }
}

/// A generator that can be used to obtain seeds needed to re-randomize individual ciphertexts
pub struct ReRandomizationSeedGen {
    hash_state: ReRandomizationSeedHasher,
    next_seed_index: u64,
    public_encryption_domain_separator: [u8; XofSeed::DOMAIN_SEP_LEN],
}

impl ReRandomizationSeedGen {
    pub(crate) fn new_prf_rerand_seed_gen(
        prf_re_randomization_context: &ReRandomizationContext,
        prf_seed: impl OprfSeed,
        random_bits_rle_bytes: &RandomBitsRleLeBytes,
    ) -> Self {
        let mut context = prf_re_randomization_context.clone();

        let prf_seed = prf_seed.into_bytes();
        let prf_seed = prf_seed.as_ref();

        context.add_bytes(prf_seed);
        context.add_bytes(random_bits_rle_bytes.get());

        context.finalize()
    }

    pub fn next_seed(&mut self) -> ReRandomizationSeed {
        let current_seed_index = self.next_seed_index;
        self.next_seed_index += 1;

        let mut hash_state = self.hash_state.clone();
        hash_state.update(&current_seed_index.to_le_bytes());

        let seed_256 = hash_state.finalize();

        ReRandomizationSeed(XofSeed::new(
            seed_256.to_vec(),
            self.public_encryption_domain_separator,
        ))
    }
}

/// Bootstrap that ends the re-randomization of a ciphertext, once an encryption of zero is added to
/// it.
#[derive(Clone, Copy)]
enum ReRandomizationBootstrap<'key> {
    /// The ciphertext is bootstrapped by the server key with an identity lookup table.
    Identity(&'key ServerKey),
    /// The ciphertext is not bootstrapped, as the NIST submission specifies.
    #[cfg(feature = "experimental")]
    Skipped,
}

/// Checks that `ct` can be re-randomized then go through `bootstrap` without changing the value it
/// encrypts.
fn check_ciphertext_can_be_re_randomized(
    ct: &Ciphertext,
    bootstrap: ReRandomizationBootstrap<'_>,
) -> crate::Result<()> {
    if ct.noise_level() > NoiseLevel::NOMINAL {
        return Err(crate::error!(
            "Tried to re-randomize a Ciphertext with non-nominal NoiseLevel.",
        ));
    }

    match bootstrap {
        ReRandomizationBootstrap::Identity(server_key) => {
            check_ciphertext_can_be_bootstrapped(ct, server_key)
        }
        #[cfg(feature = "experimental")]
        ReRandomizationBootstrap::Skipped => Ok(()),
    }
}

/// Checks that `server_key` can bootstrap `ct` without changing the value it encrypts.
fn check_ciphertext_can_be_bootstrapped(
    ct: &Ciphertext,
    server_key: &ServerKey,
) -> crate::Result<()> {
    if ct.atomic_pattern != server_key.atomic_pattern.kind() {
        return Err(crate::error!(
            "Mismatched AtomicPatternKind between Ciphertext being re-randomized \
            and provided ServerKey.",
        ));
    }

    // The identity lookup table is built for the encoding of the server key
    if ct.message_modulus != server_key.message_modulus
        || ct.carry_modulus != server_key.carry_modulus
    {
        return Err(crate::error!(
            "Mismatched MessageModulus or CarryModulus between Ciphertext being re-randomized \
            and provided ServerKey.",
        ));
    }

    if ct.ct.lwe_size() != server_key.ciphertext_lwe_dimension().to_lwe_size() {
        return Err(crate::error!(
            "Mismatched LweSize between Ciphertext being re-randomized and provided ServerKey.",
        ));
    }

    if ct.ct.ciphertext_modulus() != server_key.ciphertext_modulus {
        return Err(crate::error!(
            "Mismatched CiphertextModulus between Ciphertext being re-randomized \
            and provided ServerKey.",
        ));
    }

    // A value above the max degree overflows in the padding bit, the bootstrap would not return it
    if server_key.max_degree().validate(ct.degree).is_err() {
        return Err(crate::error!(
            "Tried to re-randomize a Ciphertext whose Degree exceeds \
            the MaxDegree of the provided ServerKey.",
        ));
    }

    Ok(())
}

/// Applies `bootstrap` to `cts`, which must all have passed
/// [`check_ciphertext_can_be_re_randomized`] with it before the encryptions of zero were added to
/// them.
fn bootstrap_re_randomized_ciphertexts(
    cts: &mut [Ciphertext],
    bootstrap: ReRandomizationBootstrap<'_>,
) {
    match bootstrap {
        ReRandomizationBootstrap::Identity(server_key) => {
            let identity_lut = server_key.generate_lookup_table(|x| x);

            cts.par_iter_mut().for_each(|ct| {
                // The identity does not change the encrypted value: the input degree still bounds
                // it and is tighter than the degree of the lookup table, which is
                // the max degree.
                let input_degree = ct.degree;
                server_key.apply_lookup_table_assign(ct, &identity_lut);
                ct.degree = input_degree;
            });
        }
        #[cfg(feature = "experimental")]
        ReRandomizationBootstrap::Skipped => {}
    }
}

impl CompactPublicKey {
    pub(crate) fn prepare_cpk_zero_for_rerand(
        &self,
        seed: ReRandomizationSeed,
        zero_count: LweCiphertextCount,
    ) -> LweCompactCiphertextList<Vec<u64>> {
        let mut encryption_generator =
            NoiseRandomGenerator::<DefaultRandomGenerator>::new_from_seed(seed.0);

        self.prepare_cpk_zero_for_rerand_with_generator(&mut encryption_generator, zero_count)
    }

    pub(crate) fn prepare_cpk_zero_for_rerand_with_generator(
        &self,
        encryption_generator: &mut NoiseRandomGenerator<DefaultRandomGenerator>,
        zero_count: LweCiphertextCount,
    ) -> LweCompactCiphertextList<Vec<u64>> {
        let mut encryption_of_zero = LweCompactCiphertextList::new(
            0,
            self.parameters().encryption_lwe_dimension.to_lwe_size(),
            zero_count,
            self.parameters().ciphertext_modulus,
        );

        let plaintext_list = PlaintextList::new(
            0,
            PlaintextCount(encryption_of_zero.lwe_ciphertext_count().0),
        );

        let cpk_encryption_noise_distribution = self.parameters().encryption_noise_distribution;

        rerand_encrypt_lwe_compact_ciphertext_list_with_compact_public_key(
            &self.key,
            &mut encryption_of_zero,
            &plaintext_list,
            cpk_encryption_noise_distribution,
            cpk_encryption_noise_distribution,
            encryption_generator,
        );

        encryption_of_zero
    }

    /// Re-randomize a list of ciphertexts using the provided seed and compact public key
    ///
    /// The key and seed are used to generate encryptions of zero that will be added to the input
    /// ciphertexts. Each ciphertext is then bootstrapped by `server_key` with an identity lookup
    /// table: the outputs have the noise of a bootstrap output and keep the degree of the inputs.
    ///
    /// If one of the ciphertexts cannot be re-randomized with the provided keys, an error is
    /// returned and no ciphertext is modified.
    pub fn re_randomize_ciphertexts(
        &self,
        cts: &mut [Ciphertext],
        key_switching_key_material: Option<&KeySwitchingKeyMaterialView>,
        server_key: &ServerKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        self.re_randomize_ciphertexts_impl(
            cts,
            key_switching_key_material,
            ReRandomizationBootstrap::Identity(server_key),
            seed,
        )
    }

    /// Re-randomization of the NIST submission: [`Self::re_randomize_ciphertexts`] without its
    /// bootstrap.
    ///
    /// The outputs are the inputs with the encryptions of zero added to them: they keep the degree
    /// of the inputs and have a nominal noise level, the noise of the encryptions of zero is not
    /// removed by a bootstrap.
    #[cfg(feature = "experimental")]
    pub fn nist_submission_re_randomize_ciphertexts(
        &self,
        cts: &mut [Ciphertext],
        key_switching_key_material: Option<&KeySwitchingKeyMaterialView>,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        self.re_randomize_ciphertexts_impl(
            cts,
            key_switching_key_material,
            ReRandomizationBootstrap::Skipped,
            seed,
        )
    }

    /// See [`Self::re_randomize_ciphertexts`], `bootstrap` ends the re-randomization.
    fn re_randomize_ciphertexts_impl(
        &self,
        cts: &mut [Ciphertext],
        key_switching_key_material: Option<&KeySwitchingKeyMaterialView>,
        bootstrap: ReRandomizationBootstrap<'_>,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        match key_switching_key_material {
            Some(key_switching_key_material) => self.re_randomize_ciphertexts_with_keyswitch_impl(
                cts,
                bootstrap,
                key_switching_key_material,
                seed,
            ),
            None => self.re_randomize_ciphertexts_without_keyswitch_impl(cts, bootstrap, seed),
        }
    }

    /// See [`Self::re_randomize_ciphertexts`], the encryptions of zero are keyswitched with
    /// `key_switching_key_material` before they are added to the ciphertexts.
    pub fn re_randomize_ciphertexts_with_keyswitch(
        &self,
        cts: &mut [Ciphertext],
        server_key: &ServerKey,
        key_switching_key_material: &KeySwitchingKeyMaterialView,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        self.re_randomize_ciphertexts(cts, Some(key_switching_key_material), server_key, seed)
    }

    /// See [`Self::re_randomize_ciphertexts_with_keyswitch`], `bootstrap` ends the
    /// re-randomization.
    fn re_randomize_ciphertexts_with_keyswitch_impl(
        &self,
        cts: &mut [Ciphertext],
        bootstrap: ReRandomizationBootstrap<'_>,
        key_switching_key_material: &KeySwitchingKeyMaterialView,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        let ksk_pbs_order = key_switching_key_material.destination_key.into_pbs_order();
        let ksk_output_lwe_size = key_switching_key_material
            .key_switching_key
            .output_lwe_size();

        for ct in cts.iter() {
            if ct.atomic_pattern.pbs_order() != ksk_pbs_order {
                let err =
                    "Mismatched PBSOrder between Ciphertext being re-randomized and provided \
                KeySwitchingKeyMaterialView.";
                return Err(crate::error!("{}", err));
            } else if ksk_output_lwe_size != ct.ct.lwe_size() {
                let err = "Mismatched LweSize between Ciphertext being re-randomized and provided \
                KeySwitchingKeyMaterialView.";
                return Err(crate::error!("{}", err));
            }

            check_ciphertext_can_be_re_randomized(ct, bootstrap)?;
        }

        if ksk_pbs_order != PBSOrder::KeyswitchBootstrap {
            // message is ok since we know that ksk order == cts order
            return Err(crate::error!(
                "Tried to re-randomize a Ciphertext with unsupported PBSOrder. \
                Required PBSOrder::KeyswitchBootstrap.",
            ));
        }

        if key_switching_key_material.cast_rshift != 0 {
            return Err(crate::error!(
                "Tried to re-randomize a Ciphertext using KeySwitchingKeyMaterialView \
                with non-zero cast_rshift, this is unsupported.",
            ));
        }

        if key_switching_key_material
            .key_switching_key
            .input_key_lwe_dimension()
            != self.parameters().encryption_lwe_dimension
        {
            return Err(crate::error!(
                "Mismatched LweDimension between provided CompactPublicKey and \
                KeySwitchingKeyMaterialView input LweDimension.",
            ));
        }

        let encryption_of_zero =
            self.prepare_cpk_zero_for_rerand(seed, LweCiphertextCount(cts.len()));

        let zero_lwes = encryption_of_zero.expand_into_lwe_ciphertext_list();

        cts.par_iter_mut()
            .zip(zero_lwes.par_iter())
            .for_each(|(ct, lwe_randomizer_cpk)| {
                let mut lwe_randomizer_ksed = LweCiphertext::new(
                    0,
                    key_switching_key_material
                        .key_switching_key
                        .output_lwe_size(),
                    key_switching_key_material
                        .key_switching_key
                        .ciphertext_modulus(),
                );
                // Keyswitch used to convert from the cpk params to the compute ones.
                // In theory, with a cpk made from the compute secret key, this keyswitch could be
                // removed at the cost of an additional key.
                keyswitch_lwe_ciphertext(
                    key_switching_key_material.key_switching_key,
                    &lwe_randomizer_cpk,
                    &mut lwe_randomizer_ksed,
                );

                lwe_ciphertext_add_assign(&mut ct.ct, &lwe_randomizer_ksed);

                // We take ciphertexts whose noise level is Nominal or less i.e. Zero, so we can
                // unconditionally set the noise
                ct.set_noise_level_to_nominal();
            });

        bootstrap_re_randomized_ciphertexts(cts, bootstrap);

        Ok(())
    }

    /// See [`Self::re_randomize_ciphertexts`], the encryptions of zero are added to the
    /// ciphertexts without a keyswitch: the compact public key must have been generated from the
    /// secret key the ciphertexts are encrypted under.
    pub fn re_randomize_ciphertexts_without_keyswitch(
        &self,
        cts: &mut [Ciphertext],
        server_key: &ServerKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        self.re_randomize_ciphertexts(cts, None, server_key, seed)
    }

    /// See [`Self::re_randomize_ciphertexts_without_keyswitch`], `bootstrap` ends the
    /// re-randomization.
    fn re_randomize_ciphertexts_without_keyswitch_impl(
        &self,
        cts: &mut [Ciphertext],
        bootstrap: ReRandomizationBootstrap<'_>,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        let key_lwe_size = self.key.lwe_dimension().to_lwe_size();

        for ct in cts.iter() {
            if key_lwe_size != ct.ct.lwe_size() {
                let err = "Mismatched LweSize between Ciphertexts \
                    being re-randomized and provided CompactPublicKey";
                return Err(crate::error!("{}", err));
            }

            check_ciphertext_can_be_re_randomized(ct, bootstrap)?;
        }

        let encryption_of_zero =
            self.prepare_cpk_zero_for_rerand(seed, LweCiphertextCount(cts.len()));

        let zero_lwes = encryption_of_zero.expand_into_lwe_ciphertext_list();

        cts.par_iter_mut()
            .zip(zero_lwes.par_iter())
            .for_each(|(ct, lwe_randomizer_cpk)| {
                lwe_ciphertext_add_assign(&mut ct.ct, &lwe_randomizer_cpk);

                // We take ciphertexts whose noise level is Nominal or less i.e. Zero, so we can
                // unconditionally set the noise
                ct.set_noise_level_to_nominal();
            });

        bootstrap_re_randomized_ciphertexts(cts, bootstrap);

        Ok(())
    }

    /// Re-randomize compact ciphertext lists using the provided seed.
    pub fn re_randomize_compact_ciphertext_lists<'a>(
        &self,
        compact_lists: impl Iterator<Item = &'a mut CompactCiphertextList>,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        let key_lwe_size = self.key.lwe_dimension().to_lwe_size();
        let mut encryption_generator =
            NoiseRandomGenerator::<DefaultRandomGenerator>::new_from_seed(seed.0);

        for list in compact_lists {
            if key_lwe_size != list.ct_list.lwe_size() {
                return Err(crate::error!(
                    "Mismatched LweSize between Compact Lists \
                    being re-randomized and provided CompactPublicKey",
                ));
            }
            let encryption_of_zero = self.prepare_cpk_zero_for_rerand_with_generator(
                &mut encryption_generator,
                list.ct_list.lwe_ciphertext_count(),
            );
            lwe_compact_ciphertext_list_add_assign(&mut list.ct_list, &encryption_of_zero);
        }

        Ok(())
    }
}

#[cfg(test)]
pub(crate) mod test {

    use rand::Rng;

    use super::*;
    use crate::core_crypto::commons::parameters::LweSize;
    use crate::shortint::ciphertext::Degree;
    use crate::shortint::client_key::ClientKey;
    use crate::shortint::key_switching_key::{KeySwitchingKeyBuildHelper, KeySwitchingKeyMaterial};
    use crate::shortint::parameters::test_params::*;
    use crate::shortint::parameters::{
        AtomicPatternKind, AtomicPatternParameters, CarryModulus, CiphertextModulus,
        CompactPublicKeyEncryptionParameters, MessageModulus, ReRandomizationParameters,
    };
    use crate::shortint::{gen_keys, CompactPrivateKey, KeySwitchingKeyView};

    #[track_caller]
    pub(crate) fn assert_re_randomization_properties(
        client_key: &ClientKey,
        input: &Ciphertext,
        re_randomized: &Ciphertext,
        expected_clear: u64,
    ) {
        let dec_rerand = client_key.decrypt_message_and_carry(re_randomized);
        let dec_input = client_key.decrypt_message_and_carry(input);

        assert_eq!(dec_input, dec_rerand);
        assert_eq!(dec_rerand, expected_clear);

        assert_ne!(re_randomized.ct.as_ref(), input.ct.as_ref());
        assert_eq!(re_randomized.degree, input.degree);
        assert_eq!(re_randomized.noise_level(), NoiseLevel::NOMINAL);
    }

    /// Checks that bootstrapping `without_bootstrap` with `server_key` and an identity lookup table
    /// gives `with_bootstrap`: the re-randomizations they come from only differ by that bootstrap.
    #[cfg(feature = "experimental")]
    #[track_caller]
    pub(crate) fn assert_re_randomizations_only_differ_by_bootstrap(
        server_key: &ServerKey,
        without_bootstrap: &[Ciphertext],
        with_bootstrap: &[Ciphertext],
    ) {
        let identity_lut = server_key.generate_lookup_table(|x| x);

        assert_eq!(without_bootstrap.len(), with_bootstrap.len());
        for (without_bootstrap, with_bootstrap) in without_bootstrap.iter().zip(with_bootstrap) {
            assert_ne!(without_bootstrap.ct, with_bootstrap.ct);

            let bootstrapped = server_key.apply_lookup_table(without_bootstrap, &identity_lut);
            assert_eq!(bootstrapped.ct, with_bootstrap.ct);
        }
    }

    /// Test the case where we rerand more ciphertexts that what can be stored in one cpk lwe
    /// Test the trivial case
    #[test]
    fn test_rerand_with_dedicated_cpk_ci_run_filter() {
        let compute_params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let cpk_params = TEST_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2;
        let rerand_ksk_params =
            TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let rerand_params =
            ReRandomizationParameters::LegacyDedicatedCPKWithKeySwitch { rerand_ksk_params };

        test_rerand_impl(compute_params.into(), Some(cpk_params), rerand_params);
    }

    #[test]
    fn test_rerand_with_derived_cpk_ci_run_filter() {
        let compute_params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let rerand_params = ReRandomizationParameters::DerivedCPKWithoutKeySwitch;

        test_rerand_impl(compute_params.into(), None, rerand_params);
    }

    #[test]
    fn test_rerand_with_derived_cpk_ks32_ci_run_filter() {
        let compute_params = TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128;
        let rerand_params = ReRandomizationParameters::DerivedCPKWithoutKeySwitch;

        test_rerand_impl(compute_params.into(), None, rerand_params);
    }

    fn test_rerand_impl(
        compute_params: AtomicPatternParameters,
        cpk_params: Option<CompactPublicKeyEncryptionParameters>,
        rerand_params: ReRandomizationParameters,
    ) {
        let (cks, sks) = gen_keys(compute_params);

        let dedicated_compact_private_key;
        let (privk, ksk_material): (CompactPrivateKey<&[u64]>, Option<KeySwitchingKeyMaterial>) =
            match (cpk_params, rerand_params) {
                (
                    Some(cpk_params),
                    ReRandomizationParameters::LegacyDedicatedCPKWithKeySwitch {
                        rerand_ksk_params,
                    },
                ) => {
                    dedicated_compact_private_key = CompactPrivateKey::new(cpk_params);
                    (
                        (&dedicated_compact_private_key).into(),
                        Some(
                            KeySwitchingKeyBuildHelper::new(
                                (&dedicated_compact_private_key, None),
                                (&cks, &sks),
                                rerand_ksk_params,
                            )
                            .key_switching_key_material,
                        ),
                    )
                }
                // For this test we use the cks directly which is instantiated from the compute
                // params, we need the secret key to be the same otherwise we would have
                // inconsistencies in the encryptions being used
                (None, ReRandomizationParameters::DerivedCPKWithoutKeySwitch) => {
                    ((&cks).try_into().unwrap(), None)
                }
                _ => panic!("Inconsistent rerand test setup"),
            };

        let pubk = CompactPublicKey::new(&privk);
        let ksk_material = ksk_material.as_ref().map(|k| k.as_view());

        test_rerand_with_keys(
            &cks,
            &sks,
            &pubk,
            ksk_material.as_ref(),
            ReRandomizationBootstrap::Identity(&sks),
        );

        #[cfg(feature = "experimental")]
        {
            test_rerand_with_keys(
                &cks,
                &sks,
                &pubk,
                ksk_material.as_ref(),
                ReRandomizationBootstrap::Skipped,
            );
            test_nist_submission_rerand_only_skips_bootstrap(
                &cks,
                &sks,
                &pubk,
                ksk_material.as_ref(),
            );
        }
    }

    /// Checks the re-randomization with `pubk` and `ksk_material` that ends with `bootstrap`.
    fn test_rerand_with_keys(
        cks: &ClientKey,
        sks: &ServerKey,
        pubk: &CompactPublicKey,
        ksk_material: Option<&KeySwitchingKeyMaterialView>,
        bootstrap: ReRandomizationBootstrap<'_>,
    ) {
        let re_randomize = |cts: &mut [Ciphertext], seed: ReRandomizationSeed| match bootstrap {
            ReRandomizationBootstrap::Identity(server_key) => {
                pubk.re_randomize_ciphertexts(cts, ksk_material, server_key, seed)
            }
            #[cfg(feature = "experimental")]
            ReRandomizationBootstrap::Skipped => {
                pubk.nist_submission_re_randomize_ciphertexts(cts, ksk_material, seed)
            }
        };

        let pke_lwe_dim = pubk.parameters().encryption_lwe_dimension.0;
        let message_modulus = cks.parameters().message_modulus();

        {
            let mut cts = Vec::with_capacity(pke_lwe_dim * 2);
            let clears: Vec<u64> = (0..cts.capacity())
                .map(|_| rand::random::<u64>() % message_modulus.0)
                .collect();

            for &[clear1, clear2] in clears.as_chunks::<2>().0 {
                let ct1 = cks.encrypt(clear1);
                cts.push(ct1);
                let ct2 = cks.encrypt(clear2);
                cts.push(ct2);
            }

            let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
            let mut re_rand_context = ReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc");

            re_rand_context.add_ciphertext_iterator(&cts);
            re_rand_context.add_bytes(b"ct_radix");
            re_rand_context.add_bytes(b"FheUint4".as_slice());
            re_rand_context.add_bytes(&nonce);
            let mut seeder = re_rand_context.finalize();

            let inputs = cts.clone();

            re_randomize(&mut cts, seeder.next_seed()).unwrap();

            for ((ct, input), &clear) in cts.iter().zip(inputs.iter()).zip(&clears) {
                assert_re_randomization_properties(cks, input, ct, clear);
            }

            cts.par_chunks_exact(2)
                .zip(clears.par_chunks_exact(2))
                .for_each(|(pair, clear_pair)| {
                    let sum = sks.add(&pair[0], &pair[1]);
                    let dec = cks.decrypt(&sum);

                    assert_eq!(dec, (clear_pair[0] + clear_pair[1]) % message_modulus.0);
                });
        }

        {
            let random_clear = rand::random::<u64>() % cks.parameters().message_modulus().0;
            let trivial = sks.create_trivial(random_clear);

            let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());
            let mut re_rand_context = ReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc");

            re_rand_context.add_ciphertext(&trivial);
            re_rand_context.add_bytes(&nonce);
            re_rand_context.add_bytes(b"trivial");

            let mut seeder = re_rand_context.finalize();

            let mut not_trivial = trivial.clone();

            re_randomize(core::slice::from_mut(&mut not_trivial), seeder.next_seed()).unwrap();

            // non trivial ct should have a non zero mask
            assert!(not_trivial.ct.get_mask().as_ref().iter().any(|&x| x != 0));
            assert_re_randomization_properties(cks, &trivial, &not_trivial, random_clear);
        }

        // The re-randomization, bootstrap included when it has one, must return any value of the
        // plaintext space, carry included, and must not loosen the degree, whatever it is
        {
            let max_degree = sks.max_degree().get();

            let mut clears = Vec::new();
            let mut cts = Vec::new();
            for degree in [0, 1, message_modulus.0 - 1, max_degree] {
                for clear in 0..=degree {
                    let mut ct = cks.unchecked_encrypt(clear);
                    ct.degree = Degree::new(degree);

                    clears.push(clear);
                    cts.push(ct);
                }
            }

            let mut re_rand_context = ReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc");
            re_rand_context.add_ciphertext_iterator(&cts);
            re_rand_context.add_bytes(b"carry");
            let mut seeder = re_rand_context.finalize();

            let inputs = cts.clone();

            re_randomize(&mut cts, seeder.next_seed()).unwrap();

            for ((ct, input), clear) in cts.iter().zip(inputs.iter()).zip(clears.iter()) {
                assert_re_randomization_properties(cks, input, ct, *clear);
            }
        }

        // A ciphertext that cannot be re-randomized, or that the server key cannot then bootstrap
        // to the same value, must make the call fail without modifying any ciphertext
        {
            let valid = cks.encrypt(1);
            let lwe_size = valid.ct.lwe_size();
            let invalid = |update: &dyn Fn(&mut Ciphertext)| {
                let mut ct = valid.clone();
                update(&mut ct);
                ct
            };

            let other_lwe_size = invalid(&|ct| {
                ct.ct = LweCiphertext::new(0, LweSize(lwe_size.0 + 1), ct.ct.ciphertext_modulus())
            });

            let mut invalid_cts = vec![
                (sks.unchecked_add(&valid, &valid), "non-nominal NoiseLevel"),
                (other_lwe_size.clone(), "Mismatched LweSize"),
            ];

            match bootstrap {
                ReRandomizationBootstrap::Identity(server_key) => {
                    let other_atomic_pattern = match server_key.atomic_pattern.kind() {
                        AtomicPatternKind::Standard(_) => AtomicPatternKind::KeySwitch32,
                        AtomicPatternKind::KeySwitch32 => {
                            AtomicPatternKind::Standard(PBSOrder::KeyswitchBootstrap)
                        }
                    };
                    let other_ciphertext_modulus =
                        CiphertextModulus::try_new_power_of_2(63).unwrap();
                    let above_max_degree = Degree::new(server_key.max_degree().get() + 1);

                    invalid_cts.extend([
                        (
                            invalid(&|ct| ct.degree = above_max_degree),
                            "Degree exceeds",
                        ),
                        (
                            invalid(&|ct| ct.atomic_pattern = other_atomic_pattern),
                            "Mismatched AtomicPatternKind",
                        ),
                        (
                            invalid(&|ct| {
                                ct.message_modulus = MessageModulus(message_modulus.0 * 2)
                            }),
                            "Mismatched MessageModulus or CarryModulus",
                        ),
                        (
                            invalid(&|ct| ct.carry_modulus = CarryModulus(ct.carry_modulus.0 * 2)),
                            "Mismatched MessageModulus or CarryModulus",
                        ),
                        (
                            invalid(&|ct| {
                                ct.ct = LweCiphertext::new(0, lwe_size, other_ciphertext_modulus)
                            }),
                            "Mismatched CiphertextModulus",
                        ),
                    ]);

                    // For a wrong LweSize the call below fails on the check against the keys used
                    // to generate the encryptions of zero, which comes before the one against the
                    // server key
                    let error = check_ciphertext_can_be_bootstrapped(&other_lwe_size, server_key)
                        .unwrap_err();
                    assert!(
                        error.to_string().contains("provided ServerKey"),
                        "unexpected error: {error}"
                    );
                }
                #[cfg(feature = "experimental")]
                ReRandomizationBootstrap::Skipped => {}
            }

            let mut seeder = ReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc").finalize();

            for (invalid_ct, expected_error) in invalid_cts {
                let mut cts = vec![valid.clone(), invalid_ct, valid.clone()];
                let inputs = cts.clone();

                let error = re_randomize(&mut cts, seeder.next_seed()).unwrap_err();

                assert!(
                    error.to_string().contains(expected_error),
                    "expected an error containing {expected_error:?}, got {error}"
                );
                assert_eq!(cts, inputs);
            }
        }
    }

    /// Checks that, with the same seed, the re-randomization of the NIST submission and the default
    /// one only differ by the bootstrap that ends the default one.
    #[cfg(feature = "experimental")]
    fn test_nist_submission_rerand_only_skips_bootstrap(
        cks: &ClientKey,
        sks: &ServerKey,
        pubk: &CompactPublicKey,
        ksk_material: Option<&KeySwitchingKeyMaterialView>,
    ) {
        let inputs: Vec<_> = (0..cks.parameters().message_modulus().0)
            .map(|clear| cks.encrypt(clear))
            .collect();

        let seed = || {
            let mut re_rand_context = ReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc");
            re_rand_context.add_ciphertext_iterator(&inputs);
            re_rand_context.finalize().next_seed()
        };

        let mut with_bootstrap = inputs.clone();
        pubk.re_randomize_ciphertexts(&mut with_bootstrap, ksk_material, sks, seed())
            .unwrap();

        let mut without_bootstrap = inputs.clone();
        pubk.nist_submission_re_randomize_ciphertexts(&mut without_bootstrap, ksk_material, seed())
            .unwrap();

        assert_re_randomizations_only_differ_by_bootstrap(sks, &without_bootstrap, &with_bootstrap);
    }

    #[test]
    fn test_rerand_compact_list_ci_run_filter() {
        let mut rng = rand::thread_rng();
        let compute_params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let cpk_params = TEST_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2;
        let ks_params = TEST_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        const CT_COUNT: usize = 37;

        let (cks, sks) = gen_keys(compute_params);

        let privk = CompactPrivateKey::new(cpk_params);
        let pubk = CompactPublicKey::new(&privk);

        let ksk_builder = KeySwitchingKeyBuildHelper::new((&privk, None), (&cks, &sks), ks_params);
        let casting_key: KeySwitchingKeyView<'_> = ksk_builder.as_key_switching_key_view();

        let messages: [u64; CT_COUNT] =
            core::array::from_fn(|_| rng.gen_range(0..cpk_params.message_modulus.0));
        let mut enc = pubk.encrypt_slice(&messages);

        let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rng.gen());
        let mut re_rand_context = ReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc");

        re_rand_context.add_ciphertext_data_slice(enc.ct_list.as_ref());
        re_rand_context.add_bytes(&nonce);
        re_rand_context.add_bytes(b"expand");

        let mut seeder = re_rand_context.finalize();

        pubk.re_randomize_compact_ciphertext_lists(std::iter::once(&mut enc), seeder.next_seed())
            .unwrap();

        let cast = enc.expand(casting_key, None).unwrap();

        assert_eq!(cast.len(), CT_COUNT);
        for (ct, clear) in cast.iter().zip(&messages) {
            assert_eq!(cks.decrypt(ct), *clear)
        }
    }

    #[cfg(feature = "zk-pok")]
    #[test]
    fn test_rerand_proven_compact_list_ci_run_filter() {
        use crate::zk::{CompactPkeCrs, ZkComputeLoad};

        let mut rng = rand::thread_rng();
        let compute_params = TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let cpk_params = TEST_PARAM_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV2;
        let ks_params = TEST_PARAM_KEYSWITCH_PKE_TO_SMALL_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        // Make sure that the resulting proven list will be composed of multiple inner compact lists
        const CT_COUNT: usize = 37;

        let (cks, sks) = gen_keys(compute_params);

        let privk = CompactPrivateKey::new(cpk_params);
        let pubk = CompactPublicKey::new(&privk);

        let crs = CompactPkeCrs::from_shortint_params(cpk_params, LweCiphertextCount(4)).unwrap();
        let metadata = b"shortint";

        let ksk_builder = KeySwitchingKeyBuildHelper::new((&privk, None), (&cks, &sks), ks_params);
        let casting_key: KeySwitchingKeyView<'_> = ksk_builder.as_key_switching_key_view();

        let id = |x: u64| x;
        let dyn_id: &(dyn Fn(u64) -> u64 + Sync) = &id;

        let functions = vec![Some(vec![dyn_id; 1]); CT_COUNT];

        let messages: [u64; CT_COUNT] =
            core::array::from_fn(|_| rng.gen_range(0..cpk_params.message_modulus.0));
        let mut enc = pubk
            .encrypt_and_prove_slice(
                &messages,
                &crs,
                metadata,
                ZkComputeLoad::Verify,
                cpk_params.message_modulus.0,
            )
            .unwrap();

        let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rng.gen());
        let mut re_rand_context = ReRandomizationContext::new(*b"TFHE_Rrd", *b"TFHE_Enc");

        re_rand_context.add_ciphertext_data_slice(
            &enc.proved_lists
                .iter()
                .flat_map(|list| list.0.ct_list.as_ref())
                .copied()
                .collect::<Vec<_>>(),
        );
        re_rand_context.add_bytes(&nonce);
        re_rand_context.add_bytes(b"expand");

        let mut seeder = re_rand_context.finalize();

        pubk.re_randomize_compact_ciphertext_lists(
            enc.proved_lists.iter_mut().map(|(list, _)| list),
            seeder.next_seed(),
        )
        .unwrap();

        let cast = enc
            .expand_without_verification(casting_key, Some(&functions))
            .unwrap();

        assert_eq!(cast.len(), CT_COUNT);
        for (ct, clear) in cast.iter().zip(&messages) {
            assert_eq!(cks.decrypt(ct), *clear)
        }
    }
}
