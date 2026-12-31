use super::ShortintEngine;
use crate::core_crypto::algorithms::*;
use crate::core_crypto::commons::parameters::{
    DecompositionBaseLog, DecompositionLevelCount, DynamicDistribution, GlweDimension,
    LweBskGroupingFactor, LweDimension, PolynomialSize, ThreadCount,
};
use crate::core_crypto::commons::traits::{CastInto, Container, UnsignedInteger};
use crate::core_crypto::entities::*;
use crate::error;
use crate::shortint::atomic_pattern::compressed::CompressedAtomicPatternServerKey;
use crate::shortint::atomic_pattern::AtomicPatternServerKey;
use crate::shortint::parameters::{KeySwitch32PBSParameters, KeyswitchKeyKind};
use crate::shortint::server_key::{
    ShortintBootstrappingKey, ShortintCompressedBootstrappingKey, ShortintCompressedKeyswitchKey,
    ShortintKeyswitchKey,
};
use crate::shortint::{
    CiphertextModulus, ClientKey, CompressedServerKey, PBSParameters, ServerKey,
};
use tfhe_fft::c64;

impl ShortintEngine {
    pub(crate) fn new_server_key(&mut self, cks: &ClientKey) -> ServerKey {
        let ap_key = AtomicPatternServerKey::new(cks, self);

        ServerKey {
            atomic_pattern: ap_key,
            message_modulus: cks.parameters().message_modulus(),
            carry_modulus: cks.parameters().carry_modulus(),
            max_noise_level: cks.parameters().max_noise_level(),
            ciphertext_modulus: cks.parameters().ciphertext_modulus(),
        }
    }

    pub(crate) fn get_thread_count_for_multi_bit_pbs(
        lwe_dimension: LweDimension,
        glwe_dimension: GlweDimension,
        polynomial_size: PolynomialSize,
        pbs_base_log: DecompositionBaseLog,
        pbs_level: DecompositionLevelCount,
        grouping_factor: LweBskGroupingFactor,
    ) -> ThreadCount {
        Self::try_get_thread_count_for_multi_bit_pbs(
            lwe_dimension,
            glwe_dimension,
            polynomial_size,
            pbs_base_log,
            pbs_level,
            grouping_factor,
        )
        .unwrap_or_else(|err| todo!("{err}"))
    }

    pub(crate) fn try_get_thread_count_for_multi_bit_pbs(
        lwe_dimension: LweDimension,
        glwe_dimension: GlweDimension,
        polynomial_size: PolynomialSize,
        pbs_base_log: DecompositionBaseLog,
        pbs_level: DecompositionLevelCount,
        grouping_factor: LweBskGroupingFactor,
    ) -> Result<ThreadCount, crate::Error> {
        // TODO
        // Will be used later when we dynamically compute thread counts, put them in the public
        // signature of the function for now
        let _ = (
            lwe_dimension,
            glwe_dimension,
            polynomial_size,
            pbs_base_log,
            pbs_level,
        );

        // For now optimal threads for m6i.metal across 1_1, 2_2, 3_3 and 4_4 params
        match grouping_factor.0 {
            2 => Ok(ThreadCount(5)),
            3 => Ok(ThreadCount(7)),
            4 => Ok(ThreadCount(9)),
            _ => Err(error!(
                "Currently shortint only supports grouping factor 2, 3 and 4 for multi bit PBS, \
                got {}",
                grouping_factor.0
            )),
        }
    }

    pub(crate) fn get_thread_count_for_multi_bit_bsk<C: Container<Element = c64>>(
        bsk: &FourierLweMultiBitBootstrapKey<C>,
    ) -> ThreadCount {
        Self::get_thread_count_for_multi_bit_pbs(
            bsk.input_lwe_dimension(),
            bsk.glwe_size().to_glwe_dimension(),
            bsk.polynomial_size(),
            bsk.decomposition_base_log(),
            bsk.decomposition_level_count(),
            bsk.grouping_factor(),
        )
    }

    pub(crate) fn get_thread_count_for_multi_bit_bsk_128<C: Container<Element = f64>>(
        bsk: &Fourier128LweMultiBitBootstrapKey<C>,
    ) -> ThreadCount {
        Self::get_thread_count_for_multi_bit_pbs(
            bsk.input_lwe_dimension(),
            bsk.glwe_size().to_glwe_dimension(),
            bsk.polynomial_size(),
            bsk.decomposition_base_log(),
            bsk.decomposition_level_count(),
            bsk.grouping_factor(),
        )
    }

    pub fn new_bootstrapping_key_ks32<
        InKeycont: Container<Element = u32> + Sync,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params: KeySwitch32PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> ShortintBootstrappingKey<u32> {
        let bsk = self.new_classic_bootstrapping_key(
            in_key,
            out_key,
            pbs_params.glwe_noise_distribution,
            pbs_params.pbs_base_log,
            pbs_params.pbs_level,
            pbs_params.ciphertext_modulus,
        );
        let modulus_switch_noise_reduction_key = pbs_params
            .modulus_switch_noise_reduction_params
            .to_modulus_switch_configuration(
                in_key,
                pbs_params.post_keyswitch_ciphertext_modulus,
                pbs_params.lwe_noise_distribution,
                self,
            );

        ShortintBootstrappingKey::Classic {
            bsk,
            modulus_switch_noise_reduction_key,
        }
    }

    /// Generate the keyswitch key of the
    /// [`KeySwitch32`](crate::shortint::AtomicPatternKind::KeySwitch32) atomic pattern from
    /// `in_key` to `out_key`, of the kind given by the parameters.
    pub(crate) fn new_keyswitch_key_ks32<
        InKeyCont: Container<Element = u64> + Sync,
        OutKeyCont: Container<Element = u32>,
    >(
        &mut self,
        pbs_params: KeySwitch32PBSParameters,
        in_key: &LweSecretKey<InKeyCont>,
        out_key: &LweSecretKey<OutKeyCont>,
    ) -> ShortintKeyswitchKey<u32> {
        match pbs_params.keyswitch_key_kind() {
            KeyswitchKeyKind::Classic => {
                ShortintKeyswitchKey::Classic(allocate_and_generate_new_lwe_keyswitch_key(
                    in_key,
                    out_key,
                    pbs_params.ks_base_log(),
                    pbs_params.ks_level(),
                    pbs_params.lwe_noise_distribution(),
                    pbs_params.post_keyswitch_ciphertext_modulus(),
                    &mut self.encryption_generator,
                ))
            }
            KeyswitchKeyKind::OneHot { packing_degree } => ShortintKeyswitchKey::OneHot(
                par_allocate_and_generate_new_lwe_one_hot_keyswitch_key(
                    in_key,
                    out_key,
                    pbs_params.ks_base_log(),
                    pbs_params.ks_level(),
                    packing_degree,
                    pbs_params.lwe_noise_distribution(),
                    pbs_params.post_keyswitch_ciphertext_modulus(),
                    &mut self.encryption_generator,
                ),
            ),
        }
    }

    /// Generate the compressed keyswitch key of the
    /// [`KeySwitch32`](crate::shortint::AtomicPatternKind::KeySwitch32) atomic pattern from
    /// `in_key` to `out_key`, of the kind given by the parameters.
    pub(crate) fn new_compressed_keyswitch_key_ks32<
        InKeyCont: Container<Element = u64> + Sync,
        OutKeyCont: Container<Element = u32>,
    >(
        &mut self,
        pbs_params: KeySwitch32PBSParameters,
        in_key: &LweSecretKey<InKeyCont>,
        out_key: &LweSecretKey<OutKeyCont>,
    ) -> ShortintCompressedKeyswitchKey<u32> {
        match pbs_params.keyswitch_key_kind() {
            KeyswitchKeyKind::Classic => ShortintCompressedKeyswitchKey::Classic(
                allocate_and_generate_new_seeded_lwe_keyswitch_key(
                    in_key,
                    out_key,
                    pbs_params.ks_base_log(),
                    pbs_params.ks_level(),
                    pbs_params.lwe_noise_distribution(),
                    pbs_params.post_keyswitch_ciphertext_modulus(),
                    &mut self.seeder,
                ),
            ),
            KeyswitchKeyKind::OneHot { packing_degree } => ShortintCompressedKeyswitchKey::OneHot(
                par_allocate_and_generate_new_seeded_lwe_one_hot_keyswitch_key(
                    in_key,
                    out_key,
                    pbs_params.ks_base_log(),
                    pbs_params.ks_level(),
                    packing_degree,
                    pbs_params.lwe_noise_distribution(),
                    pbs_params.post_keyswitch_ciphertext_modulus(),
                    &mut self.seeder,
                ),
            ),
        }
    }

    pub fn new_bootstrapping_key<
        InKeycont: Container<Element = u64> + Sync,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params_base: PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> ShortintBootstrappingKey<u64> {
        match pbs_params_base {
            PBSParameters::PBS(pbs_params) => {
                let bsk = self.new_classic_bootstrapping_key(
                    in_key,
                    out_key,
                    pbs_params.glwe_noise_distribution,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.ciphertext_modulus,
                );

                let modulus_switch_noise_reduction_key = pbs_params
                    .modulus_switch_noise_reduction_params
                    .to_modulus_switch_configuration(
                        in_key,
                        pbs_params.ciphertext_modulus,
                        pbs_params.lwe_noise_distribution,
                        self,
                    );

                ShortintBootstrappingKey::Classic {
                    bsk,
                    modulus_switch_noise_reduction_key,
                }
            }
            PBSParameters::MultiBitPBS(pbs_params) => {
                let fourier_bsk = self.new_multibit_bootstrapping_key(
                    in_key,
                    out_key,
                    pbs_params.glwe_noise_distribution,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.grouping_factor,
                    pbs_params.ciphertext_modulus,
                );

                ShortintBootstrappingKey::MultiBit {
                    fourier_bsk,
                    deterministic_execution: pbs_params.deterministic_execution,
                }
            }
        }
    }

    pub fn new_classic_bootstrapping_key<
        InputScalar: UnsignedInteger + CastInto<u64>,
        InKeycont: Container<Element = InputScalar>,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
        glwe_noise_distribution: DynamicDistribution<u64>,
        pbs_base_log: DecompositionBaseLog,
        pbs_level: DecompositionLevelCount,
        ciphertext_modulus: CiphertextModulus,
    ) -> FourierLweBootstrapKeyOwned {
        let bootstrap_key: LweBootstrapKeyOwned<u64> =
            par_allocate_and_generate_new_lwe_bootstrap_key(
                in_key,
                out_key,
                pbs_base_log,
                pbs_level,
                glwe_noise_distribution,
                ciphertext_modulus,
                &mut self.encryption_generator,
            );

        // Creation of the bootstrapping key in the Fourier domain
        let mut fourier_bsk = FourierLweBootstrapKey::new(
            bootstrap_key.input_lwe_dimension(),
            bootstrap_key.glwe_size(),
            bootstrap_key.polynomial_size(),
            bootstrap_key.decomposition_base_log(),
            bootstrap_key.decomposition_level_count(),
        );

        // Conversion to fourier domain
        par_convert_standard_lwe_bootstrap_key_to_fourier(&bootstrap_key, &mut fourier_bsk);

        fourier_bsk
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_multibit_bootstrapping_key<
        InKeycont: Container<Element = u64>,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
        glwe_noise_distribution: DynamicDistribution<u64>,
        pbs_base_log: DecompositionBaseLog,
        pbs_level: DecompositionLevelCount,
        grouping_factor: LweBskGroupingFactor,
        ciphertext_modulus: CiphertextModulus,
    ) -> FourierLweMultiBitBootstrapKeyOwned {
        let bootstrap_key: LweMultiBitBootstrapKeyOwned<u64> =
            par_allocate_and_generate_new_lwe_multi_bit_bootstrap_key(
                in_key,
                out_key,
                pbs_base_log,
                pbs_level,
                grouping_factor,
                glwe_noise_distribution,
                ciphertext_modulus,
                &mut self.encryption_generator,
            );

        // Creation of the bootstrapping key in the Fourier domain
        let mut fourier_bsk = FourierLweMultiBitBootstrapKey::new(
            bootstrap_key.input_lwe_dimension(),
            bootstrap_key.glwe_size(),
            bootstrap_key.polynomial_size(),
            bootstrap_key.decomposition_base_log(),
            bootstrap_key.decomposition_level_count(),
            bootstrap_key.grouping_factor(),
        );

        // Conversion to fourier domain
        par_convert_standard_lwe_multi_bit_bootstrap_key_to_fourier(
            &bootstrap_key,
            &mut fourier_bsk,
        );
        fourier_bsk
    }

    pub(crate) fn new_compressed_server_key(&mut self, cks: &ClientKey) -> CompressedServerKey {
        let compressed_ap_server_key = CompressedAtomicPatternServerKey::new(cks, self);

        let params = cks.parameters();
        let message_modulus = params.message_modulus();
        let carry_modulus = params.carry_modulus();
        let max_noise_level = params.max_noise_level();

        CompressedServerKey {
            compressed_ap_server_key,
            message_modulus,
            carry_modulus,
            max_noise_level,
        }
    }

    pub fn new_compressed_bootstrapping_key_ks32<
        InKeycont: Container<Element = u32> + Sync,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params: KeySwitch32PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> ShortintCompressedBootstrappingKey<u32> {
        let bsk = self.new_compressed_classic_bootstrapping_key(
            in_key,
            out_key,
            pbs_params.glwe_noise_distribution,
            pbs_params.pbs_base_log,
            pbs_params.pbs_level,
            pbs_params.ciphertext_modulus,
        );
        let modulus_switch_noise_reduction_key = pbs_params
            .modulus_switch_noise_reduction_params
            .to_compressed_modulus_switch_configuration(
                in_key,
                pbs_params.post_keyswitch_ciphertext_modulus,
                pbs_params.lwe_noise_distribution,
                self,
            );

        ShortintCompressedBootstrappingKey::Classic {
            bsk,
            modulus_switch_noise_reduction_key,
        }
    }

    pub fn new_compressed_bootstrapping_key<
        InKeycont: Container<Element = u64> + Sync,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        pbs_params_base: PBSParameters,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
    ) -> ShortintCompressedBootstrappingKey<u64> {
        match pbs_params_base {
            crate::shortint::PBSParameters::PBS(pbs_params) => {
                let bootstrapping_key = self.new_compressed_classic_bootstrapping_key(
                    in_key,
                    out_key,
                    pbs_params.glwe_noise_distribution,
                    pbs_params.pbs_base_log,
                    pbs_params.pbs_level,
                    pbs_params.ciphertext_modulus,
                );

                let modulus_switch_noise_reduction_key = pbs_params
                    .modulus_switch_noise_reduction_params
                    .to_compressed_modulus_switch_configuration(
                        in_key,
                        pbs_params.ciphertext_modulus,
                        pbs_params.lwe_noise_distribution,
                        self,
                    );

                ShortintCompressedBootstrappingKey::Classic {
                    bsk: bootstrapping_key,
                    modulus_switch_noise_reduction_key,
                }
            }
            crate::shortint::PBSParameters::MultiBitPBS(pbs_params) => {
                let bootstrapping_key =
                    par_allocate_and_generate_new_seeded_lwe_multi_bit_bootstrap_key(
                        in_key,
                        out_key,
                        pbs_params.pbs_base_log,
                        pbs_params.pbs_level,
                        pbs_params.glwe_noise_distribution,
                        pbs_params.grouping_factor,
                        pbs_params.ciphertext_modulus,
                        &mut self.seeder,
                    );

                ShortintCompressedBootstrappingKey::MultiBit {
                    seeded_bsk: bootstrapping_key,
                    deterministic_execution: pbs_params.deterministic_execution,
                }
            }
        }
    }

    pub fn new_compressed_classic_bootstrapping_key<
        InputScalar: UnsignedInteger + CastInto<u64>,
        InKeycont: Container<Element = InputScalar>,
        OutKeyCont: Container<Element = u64> + Sync,
    >(
        &mut self,
        in_key: &LweSecretKey<InKeycont>,
        out_key: &GlweSecretKey<OutKeyCont>,
        glwe_noise_distribution: DynamicDistribution<u64>,
        pbs_base_log: DecompositionBaseLog,
        pbs_level: DecompositionLevelCount,
        ciphertext_modulus: CiphertextModulus,
    ) -> SeededLweBootstrapKeyOwned<u64> {
        par_allocate_and_generate_new_seeded_lwe_bootstrap_key(
            in_key,
            out_key,
            pbs_base_log,
            pbs_level,
            glwe_noise_distribution,
            ciphertext_modulus,
            &mut self.seeder,
        )
    }
}
