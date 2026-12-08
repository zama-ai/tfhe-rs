use crate::integer::{ClientKey, ServerKey};
use crate::shortint::parameters::v1_6::V1_6_PARAM_MESSAGE_1_CARRY_2_KS_PBS_GAUSSIAN_2M128;
use crate::shortint::parameters::v1_9::V1_9_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128;
use crate::shortint::parameters::{
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128, PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
};

#[test]
fn test_strings_keys_reject_incompatible_parameters() {
    // 3 bits per block: a char cannot be split into blocks of equal width
    let cks = ClientKey::new(PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128);
    let sk = ServerKey::new_radix_server_key(&cks);
    assert!(!cks.is_compatible_with_strings());
    assert!(!sk.is_compatible_with_strings());
    assert!(crate::strings::ClientKey::try_new(&cks).is_err());
    assert!(crate::strings::ServerKey::try_new(&sk).is_err());

    // Carry modulus different from the message modulus
    let cks = ClientKey::new(V1_6_PARAM_MESSAGE_1_CARRY_2_KS_PBS_GAUSSIAN_2M128);
    let sk = ServerKey::new_radix_server_key(&cks);
    assert!(!cks.is_compatible_with_strings());
    assert!(!sk.is_compatible_with_strings());
    assert!(crate::strings::ClientKey::try_new(&cks).is_err());
    assert!(crate::strings::ServerKey::try_new(&sk).is_err());

    // Both tested block widths (1 and 2 bits), since the number of blocks per char differs
    // between them
    for fhe_params in [
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        V1_9_PARAM_MESSAGE_1_CARRY_1_KS_PBS_GAUSSIAN_2M128,
    ] {
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        assert!(cks.is_compatible_with_strings());
        assert!(sk.is_compatible_with_strings());
        assert!(crate::strings::ClientKey::try_new(&cks).is_ok());
        assert!(crate::strings::ServerKey::try_new(&sk).is_ok());
    }
}
