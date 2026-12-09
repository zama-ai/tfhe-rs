use crate::core_crypto::gpu::lwe_compact_ciphertext_list::CudaLweCompactCiphertextList;
use crate::core_crypto::gpu::lwe_keyswitch_key::CudaLweKeyswitchKey;
use crate::core_crypto::gpu::CudaStreams;
use crate::core_crypto::prelude::LweSize;
use crate::integer::ciphertext::ReRandomizationSeed;
use crate::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
use crate::integer::gpu::ciphertext::{
    CudaIntegerRadixCiphertext, CudaRadixCiphertext, CudaSignedRadixCiphertext,
    CudaUnsignedRadixCiphertext,
};
use crate::integer::gpu::key_switching_key::CudaKeySwitchingKeyMaterial;
use crate::integer::gpu::server_key::CudaDynamicKeyswitchingKey;
use crate::integer::gpu::{
    cuda_backend_get_rerand_size_on_gpu, cuda_backend_rerand_assign, CudaServerKey,
};
use crate::integer::CompactPublicKey;
use crate::shortint::ciphertext::{MaxDegree, NoiseLevel};
use crate::shortint::parameters::AtomicPatternKind;
use crate::shortint::PBSOrder;

#[derive(Clone, Copy)]
pub enum CudaReRandomizationKey<'key> {
    LegacyDedicatedCPK {
        cpk: &'key CompactPublicKey,
        ksk: &'key CudaKeySwitchingKeyMaterial,
    },
    DerivedCPKWithoutKeySwitch {
        cpk: &'key CompactPublicKey,
    },
}

impl<'key> CudaReRandomizationKey<'key> {
    /// Checks the keys can re-randomize blocks of `radix_block_lwe_size` and returns them.
    /// The backend expands the zeros at that dimension, a mismatch reads out of bounds.
    pub(crate) fn checked_cpk_and_rerand_ksk(
        self,
        radix_block_lwe_size: LweSize,
    ) -> crate::Result<(
        &'key CompactPublicKey,
        Option<&'key CudaLweKeyswitchKey<u64>>,
    )> {
        match self {
            Self::LegacyDedicatedCPK { cpk, ksk } => {
                let lwe_keyswitch_key = &ksk.lwe_keyswitch_key;
                if lwe_keyswitch_key.output_key_lwe_size() != radix_block_lwe_size {
                    return Err(crate::error!(
                        "Mismatched LweSize between the ciphertext being re-randomized \
                        and the provided re-randomization keyswitch key output."
                    ));
                }
                if lwe_keyswitch_key.input_key_lwe_size()
                    != cpk.parameters().encryption_lwe_dimension.to_lwe_size()
                {
                    return Err(crate::error!(
                        "Mismatched LweDimension between the provided CompactPublicKey \
                        and the re-randomization keyswitch key input."
                    ));
                }
                if ksk.destination_key.into_pbs_order() != PBSOrder::KeyswitchBootstrap {
                    return Err(crate::error!(
                        "Tried to re-randomize with a re-randomization keyswitch key \
                        whose destination key uses an unsupported PBSOrder. Required \
                        PBSOrder::KeyswitchBootstrap."
                    ));
                }
                if ksk.cast_rshift != 0 {
                    return Err(crate::error!(
                        "Tried to re-randomize with a re-randomization keyswitch key that \
                        has a non-zero cast_rshift, this is unsupported."
                    ));
                }
                Ok((cpk, Some(lwe_keyswitch_key)))
            }
            Self::DerivedCPKWithoutKeySwitch { cpk } => {
                if cpk.key.key.lwe_dimension().to_lwe_size() != radix_block_lwe_size {
                    return Err(crate::error!(
                        "Mismatched LweSize between the ciphertext being re-randomized \
                        and the provided CompactPublicKey."
                    ));
                }
                Ok((cpk, None))
            }
        }
    }
}

impl CudaUnsignedRadixCiphertext {
    /// Re-randomizes the blocks, then bootstraps them with `sks` without changing the values they
    /// encrypt nor their degrees.
    pub fn re_randomize(
        &mut self,
        re_randomization_key: CudaReRandomizationKey<'_>,
        sks: &CudaServerKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        self.ciphertext
            .re_randomize(re_randomization_key, sks, seed, streams)
    }
}

impl CudaSignedRadixCiphertext {
    /// Re-randomizes the blocks, then bootstraps them with `sks` without changing the values they
    /// encrypt nor their degrees.
    pub fn re_randomize(
        &mut self,
        re_randomization_key: CudaReRandomizationKey<'_>,
        sks: &CudaServerKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        self.ciphertext
            .re_randomize(re_randomization_key, sks, seed, streams)
    }
}

impl CudaBooleanBlock {
    /// Re-randomizes the block, then bootstraps it with `sks` without changing the value it
    /// encrypts nor its degree.
    pub fn re_randomize(
        &mut self,
        re_randomization_key: CudaReRandomizationKey<'_>,
        sks: &CudaServerKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        self.0
            .re_randomize(re_randomization_key, sks, seed, streams)
    }
}

impl CudaRadixCiphertext {
    /// Re-randomizes the blocks, then bootstraps them with `sks` and an identity lookup table:
    /// the outputs have the noise of a bootstrap output and keep the degrees of the inputs.
    ///
    /// If one of the blocks cannot be re-randomized with the provided keys, an error is returned
    /// and no block is modified.
    pub fn re_randomize(
        &mut self,
        re_randomization_key: CudaReRandomizationKey<'_>,
        sks: &CudaServerKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        match re_randomization_key {
            CudaReRandomizationKey::LegacyDedicatedCPK {
                cpk: compact_public_key,
                ksk: key_switching_key_material,
            } => self.re_randomize_ciphertexts_with_keyswitch(
                compact_public_key,
                key_switching_key_material,
                sks,
                seed,
                streams,
            ),
            CudaReRandomizationKey::DerivedCPKWithoutKeySwitch {
                cpk: compact_public_key,
            } => self.re_randomize_ciphertexts_without_keyswitch(
                compact_public_key,
                sks,
                seed,
                streams,
            ),
        }
    }

    /// Checks that the blocks can be re-randomized then bootstrapped by `sks` without changing
    /// the values they encrypt.
    fn check_can_be_re_randomized(&self, sks: &CudaServerKey) -> crate::Result<()> {
        let CudaDynamicKeyswitchingKey::Standard(_) = &sks.key_switching_key else {
            return Err(crate::error!(
                "Tried to re-randomize with a CudaServerKey whose atomic pattern is not \
                supported on GPU, only the standard atomic pattern is supported.",
            ));
        };
        // The GPU lookup table application always keyswitches before bootstrapping
        if sks.pbs_order != PBSOrder::KeyswitchBootstrap {
            return Err(crate::error!(
                "Tried to re-randomize with a CudaServerKey with unsupported PBSOrder. \
                Required PBSOrder::KeyswitchBootstrap.",
            ));
        }
        let sks_atomic_pattern = AtomicPatternKind::Standard(PBSOrder::KeyswitchBootstrap);
        // The identity lookup table returns any value up to the max degree, a higher degree means
        // the value overflows in the padding bit
        let sks_max_degree =
            MaxDegree::from_msg_carry_modulus(sks.message_modulus, sks.carry_modulus);

        if self.d_blocks.lwe_dimension() != sks.bootstrapping_key.output_lwe_dimension() {
            return Err(crate::error!(
                "Mismatched LweSize between Ciphertext being re-randomized and provided \
                CudaServerKey.",
            ));
        }

        if self.d_blocks.ciphertext_modulus() != sks.ciphertext_modulus {
            return Err(crate::error!(
                "Mismatched CiphertextModulus between Ciphertext being re-randomized \
                and provided CudaServerKey.",
            ));
        }

        if let Some(msg) = self.info.blocks.iter().find_map(|ct| {
            if ct.noise_level > NoiseLevel::NOMINAL {
                Some("Tried to re-randomize a Ciphertext with non-nominal NoiseLevel.")
            } else if ct.atomic_pattern != sks_atomic_pattern {
                Some(
                    "Mismatched AtomicPatternKind between Ciphertext being re-randomized \
                    and provided CudaServerKey.",
                )
            } else if ct.message_modulus != sks.message_modulus
                || ct.carry_modulus != sks.carry_modulus
            {
                // The identity lookup table is built for the encoding of the server key
                Some(
                    "Mismatched MessageModulus or CarryModulus between Ciphertext being \
                    re-randomized and provided CudaServerKey.",
                )
            } else if sks_max_degree.validate(ct.degree).is_err() {
                Some(
                    "Tried to re-randomize a Ciphertext whose Degree exceeds \
                    the MaxDegree of the provided CudaServerKey.",
                )
            } else {
                None
            }
        }) {
            return Err(crate::error!("{}", msg));
        }

        Ok(())
    }

    /// Adds the encryptions of zero of `compact_public_key`, keyswitched by
    /// `rerand_keyswitch_key` when it is given, then bootstraps the blocks with `sks`. The
    /// degrees of the blocks are kept: the identity does not change the encrypted values, and
    /// they are tighter than the degree of the lookup table, which is the max degree.
    fn re_randomize_unchecked(
        &mut self,
        compact_public_key: &CompactPublicKey,
        rerand_keyswitch_key: Option<&CudaLweKeyswitchKey<u64>>,
        sks: &CudaServerKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) {
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &sks.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };

        let lwe_ciphertext_count = self.d_blocks.lwe_ciphertext_count();

        let encryption_of_zero = compact_public_key
            .key
            .prepare_cpk_zero_for_rerand(seed, lwe_ciphertext_count);

        let d_zero_lwes = CudaLweCompactCiphertextList::from_lwe_compact_ciphertext_list(
            &encryption_of_zero,
            streams,
        );

        // SAFETY: we have exclusive mutable access to `d_blocks` via `&mut self`,
        // `d_zero_lwes` and the keys remain valid for the kernel duration,
        // and the function synchronizes before returning.
        unsafe {
            cuda_backend_rerand_assign(
                streams,
                &mut self.d_blocks,
                &d_zero_lwes,
                rerand_keyswitch_key,
                &sks.bootstrapping_key,
                computing_ks_key,
                sks.message_modulus,
                sks.carry_modulus,
                u32::try_from(lwe_ciphertext_count.0).unwrap(),
            );
        }

        self.info.blocks.iter_mut().for_each(|ct| {
            ct.noise_level = NoiseLevel::NOMINAL;
        });
    }

    fn re_randomize_ciphertexts_with_keyswitch(
        &mut self,
        compact_public_key: &CompactPublicKey,
        key_switching_key_material: &CudaKeySwitchingKeyMaterial,
        sks: &CudaServerKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        let ksk_pbs_order = key_switching_key_material.destination_key.into_pbs_order();
        let ksk_output_lwe_size = key_switching_key_material
            .lwe_keyswitch_key
            .output_key_lwe_size();

        if let Some(msg) = self.info.blocks.iter().find_map(|ct| {
            if ct.atomic_pattern.pbs_order() != ksk_pbs_order {
                Some(
                    "Mismatched PBSOrder between Ciphertext being re-randomized and provided \
                KeySwitchingKeyMaterialView.",
                )
            } else if ksk_output_lwe_size != self.d_blocks.0.lwe_dimension.to_lwe_size() {
                Some(
                    "Mismatched LweSize between Ciphertext being re-randomized and provided \
                KeySwitchingKeyMaterialView.",
                )
            } else {
                None
            }
        }) {
            return Err(crate::error!("{}", msg));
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
            .lwe_keyswitch_key
            .input_key_lwe_size()
            != compact_public_key
                .parameters()
                .encryption_lwe_dimension
                .to_lwe_size()
        {
            return Err(crate::error!(
                "Mismatched LweDimension between provided CompactPublicKey and \
                KeySwitchingKeyMaterialView input LweDimension.",
            ));
        }

        self.check_can_be_re_randomized(sks)?;

        self.re_randomize_unchecked(
            compact_public_key,
            Some(&key_switching_key_material.lwe_keyswitch_key),
            sks,
            seed,
            streams,
        );

        Ok(())
    }

    fn re_randomize_ciphertexts_without_keyswitch(
        &mut self,
        compact_public_key: &CompactPublicKey,
        sks: &CudaServerKey,
        seed: ReRandomizationSeed,
        streams: &CudaStreams,
    ) -> crate::Result<()> {
        let key_lwe_size = compact_public_key.key.key.lwe_dimension().to_lwe_size();

        // We assume all LWEs in a CudaLweCiphertextList have the same LweSize, so this is ok
        if key_lwe_size != self.d_blocks.lwe_dimension().to_lwe_size() {
            let err = "Mismatched LweSize between Ciphertext being re-randomized and provided \
                CompactPublicKey.";
            return Err(crate::error!("{}", err));
        }

        self.check_can_be_re_randomized(sks)?;

        self.re_randomize_unchecked(compact_public_key, None, sks, seed, streams);

        Ok(())
    }
}

impl CudaServerKey {
    /// GPU memory used by [`CudaRadixCiphertext::re_randomize`] on `ct` with
    /// `re_randomization_key` and this key, in bytes.
    pub fn get_rerand_size_on_gpu<T: CudaIntegerRadixCiphertext>(
        &self,
        ct: &T,
        re_randomization_key: CudaReRandomizationKey<'_>,
        streams: &CudaStreams,
    ) -> u64 {
        let CudaDynamicKeyswitchingKey::Standard(computing_ks_key) = &self.key_switching_key else {
            panic!("Only the standard atomic pattern is supported on GPU")
        };
        let rerand_keyswitch_key = match re_randomization_key {
            CudaReRandomizationKey::LegacyDedicatedCPK { ksk, .. } => Some(&ksk.lwe_keyswitch_key),
            CudaReRandomizationKey::DerivedCPKWithoutKeySwitch { .. } => None,
        };
        let d_blocks = &ct.as_ref().d_blocks;

        cuda_backend_get_rerand_size_on_gpu(
            streams,
            &self.bootstrapping_key,
            computing_ks_key,
            rerand_keyswitch_key,
            d_blocks.lwe_dimension(),
            self.message_modulus,
            self.carry_modulus,
            d_blocks.lwe_ciphertext_count(),
        )
    }
}
