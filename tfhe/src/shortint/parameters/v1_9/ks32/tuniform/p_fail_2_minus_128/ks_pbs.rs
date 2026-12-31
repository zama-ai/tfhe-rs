use crate::shortint::parameters::KeySwitch32PBSParameters;
#[cfg(feature = "experimental")]
use crate::shortint::parameters::{
    CarryModulus, CiphertextModulus, CiphertextModulus32, DecompositionBaseLog,
    DecompositionLevelCount, DynamicDistribution, GlweDimension, KeyswitchKeyKind, LweDimension,
    MaxNoiseLevel, MessageModulus, ModulusSwitchType, PolynomialSize,
};

/// p-fail = 2^-129.581, algorithmic cost ~ 113, 2-norm = 5
pub const V1_9_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128: KeySwitch32PBSParameters =
    crate::shortint::parameters::v1_8::V1_8_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128;

/// Experimental set at 160 bits of lattice security for both secret keys, with a one-hot keyswitch
/// key, p-fail = 2^-128.002, 2-norm = 5.
///
/// The one-hot keyswitch key adds the noise of one encryption for each non-zero digit of the
/// decomposition, instead of the digit squared times that noise with the classic key: this allows
/// a decomposition in 2 levels of base 2^11 and a small LWE dimension of 1056, at the cost of a
/// larger keyswitch key (about 1.14 GB). A GLWE dimension of 2 keeps the blind rotation at a single
/// level of decomposition.
///
/// The one-hot keyswitch key encrypts under the small LWE secret key read as a GLWE key of 33
/// polynomials of size 32. As for every GLWE key in TFHE-rs, its security is estimated as that of
/// LWE of dimension 33 × 32 = 1056.
#[cfg(feature = "experimental")]
pub const V1_9_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_SECURITY_160_2M128:
    KeySwitch32PBSParameters = KeySwitch32PBSParameters {
    lwe_dimension: LweDimension(1056),
    glwe_dimension: GlweDimension(2),
    polynomial_size: PolynomialSize(2048),
    lwe_noise_distribution: DynamicDistribution::new_t_uniform(14),
    glwe_noise_distribution: DynamicDistribution::new_t_uniform(3),
    pbs_base_log: DecompositionBaseLog(23),
    pbs_level: DecompositionLevelCount(1),
    ks_base_log: DecompositionBaseLog(11),
    ks_level: DecompositionLevelCount(2),
    message_modulus: MessageModulus(4),
    carry_modulus: CarryModulus(4),
    max_noise_level: MaxNoiseLevel::new(5),
    log2_p_fail: -128.002,
    post_keyswitch_ciphertext_modulus: CiphertextModulus32::new_native(),
    ciphertext_modulus: CiphertextModulus::new_native(),
    modulus_switch_noise_reduction_params: ModulusSwitchType::CenteredMeanNoiseReduction,
    keyswitch_key_kind: KeyswitchKeyKind::OneHot {
        packing_degree: PolynomialSize(32),
    },
};
