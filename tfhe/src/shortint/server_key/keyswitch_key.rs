//! The keyswitch key of the [`KeySwitch32`](crate::shortint::AtomicPatternKind::KeySwitch32)
//! atomic pattern, of one of the kinds of [`KeyswitchKeyKind`].

use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;

use crate::conformance::ParameterSetConformant;
use crate::core_crypto::prelude::{
    keyswitch_lwe_ciphertext_with_scalar_change, one_hot_keyswitch_lwe_ciphertext,
    one_hot_keyswitch_lwe_ciphertext_list, CastFrom, CastInto, CiphertextModulus, Container,
    ContainerMut, ContiguousEntityContainer, ContiguousEntityContainerMut, DecompositionBaseLog,
    DecompositionLevelCount, LweCiphertext, LweCiphertextList, LweDimension,
    LweKeyswitchKeyConformanceParams, LweKeyswitchKeyOwned, LweOneHotKeyswitchKeyConformanceParams,
    LweOneHotKeyswitchKeyOwned, LweSize, SeededLweKeyswitchKeyOwned,
    SeededLweOneHotKeyswitchKeyOwned, UnsignedInteger, UnsignedTorus,
};
use crate::shortint::backward_compatibility::server_key::keyswitch_key::{
    ShortintCompressedKeyswitchKeyVersions, ShortintKeyswitchKeyVersions,
};
use crate::shortint::parameters::{KeySwitch32PBSParameters, KeyswitchKeyKind};

/// A keyswitch key from the large LWE secret key of an atomic pattern to its small LWE secret key,
/// of one of the kinds of [`KeyswitchKeyKind`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Versionize)]
#[versionize(ShortintKeyswitchKeyVersions)]
pub enum ShortintKeyswitchKey<Scalar>
where
    Scalar: UnsignedInteger,
{
    /// A key of the [`Classic`](KeyswitchKeyKind::Classic) kind.
    Classic(LweKeyswitchKeyOwned<Scalar>),
    /// A key of the [`OneHot`](KeyswitchKeyKind::OneHot) kind.
    OneHot(LweOneHotKeyswitchKeyOwned<Scalar>),
}

impl<Scalar: UnsignedInteger> ShortintKeyswitchKey<Scalar> {
    /// The kind of the key.
    pub fn kind(&self) -> KeyswitchKeyKind {
        match self {
            Self::Classic(_) => KeyswitchKeyKind::Classic,
            Self::OneHot(ksk) => KeyswitchKeyKind::OneHot {
                packing_degree: ksk.polynomial_size(),
            },
        }
    }

    /// The dimension of the LWE secret key the key switches from.
    pub fn input_key_lwe_dimension(&self) -> LweDimension {
        match self {
            Self::Classic(ksk) => ksk.input_key_lwe_dimension(),
            Self::OneHot(ksk) => ksk.input_key_lwe_dimension(),
        }
    }

    /// The dimension of the LWE secret key the key switches to.
    pub fn output_key_lwe_dimension(&self) -> LweDimension {
        match self {
            Self::Classic(ksk) => ksk.output_key_lwe_dimension(),
            Self::OneHot(ksk) => ksk.output_key_lwe_dimension(),
        }
    }

    /// The size of the LWE ciphertexts the keyswitch outputs.
    pub fn output_lwe_size(&self) -> LweSize {
        self.output_key_lwe_dimension().to_lwe_size()
    }

    /// The base log of the decomposition of the input mask.
    pub fn decomposition_base_log(&self) -> DecompositionBaseLog {
        match self {
            Self::Classic(ksk) => ksk.decomposition_base_log(),
            Self::OneHot(ksk) => ksk.decomposition_base_log(),
        }
    }

    /// The level count of the decomposition of the input mask.
    pub fn decomposition_level_count(&self) -> DecompositionLevelCount {
        match self {
            Self::Classic(ksk) => ksk.decomposition_level_count(),
            Self::OneHot(ksk) => ksk.decomposition_level_count(),
        }
    }

    /// The modulus of the LWE ciphertexts the keyswitch outputs.
    pub fn ciphertext_modulus(&self) -> CiphertextModulus<Scalar> {
        match self {
            Self::Classic(ksk) => ksk.ciphertext_modulus(),
            Self::OneHot(ksk) => ksk.ciphertext_modulus(),
        }
    }

    /// Keyswitch `input` to `output` with the algorithm of the kind of the key, going from
    /// `InputScalar` to the smaller `Scalar`.
    pub fn keyswitch<InputScalar, InputCont, OutputCont>(
        &self,
        input: &LweCiphertext<InputCont>,
        output: &mut LweCiphertext<OutputCont>,
    ) where
        InputScalar: UnsignedInteger + CastInto<Scalar> + CastInto<usize>,
        Scalar: CastFrom<InputScalar>,
        InputCont: Container<Element = InputScalar>,
        OutputCont: ContainerMut<Element = Scalar>,
    {
        match self {
            Self::Classic(ksk) => keyswitch_lwe_ciphertext_with_scalar_change(ksk, input, output),
            Self::OneHot(ksk) => one_hot_keyswitch_lwe_ciphertext(ksk, input, output),
        }
    }

    /// Keyswitch each ciphertext of `input_list` to the ciphertext of the same index of
    /// `output_list`, with the output of [`Self::keyswitch`] for that ciphertext.
    ///
    /// A one-hot key keyswitches the list with
    /// [`one_hot_keyswitch_lwe_ciphertext_list`], which reads each GLWE ciphertext of the key once
    /// for a group of ciphertexts; a classic key keyswitches the ciphertexts one after the other.
    /// The list is keyswitched on the calling thread.
    ///
    /// # Panics
    ///
    /// Panics if the lists do not have the same number of ciphertexts, or for the inputs on which
    /// [`Self::keyswitch`] panics.
    pub fn keyswitch_list<InputScalar, InputCont, OutputCont>(
        &self,
        input_list: &LweCiphertextList<InputCont>,
        output_list: &mut LweCiphertextList<OutputCont>,
    ) where
        InputScalar: UnsignedInteger + CastInto<Scalar> + CastInto<usize>,
        Scalar: CastFrom<InputScalar>,
        InputCont: Container<Element = InputScalar>,
        OutputCont: ContainerMut<Element = Scalar>,
    {
        assert_eq!(
            input_list.lwe_ciphertext_count(),
            output_list.lwe_ciphertext_count(),
            "Mismatched LweCiphertextCount. \
            input LweCiphertextList LweCiphertextCount: {:?}, \
            output LweCiphertextList LweCiphertextCount {:?}.",
            input_list.lwe_ciphertext_count(),
            output_list.lwe_ciphertext_count(),
        );

        match self {
            Self::Classic(ksk) => {
                for (input, mut output) in input_list.iter().zip(output_list.iter_mut()) {
                    keyswitch_lwe_ciphertext_with_scalar_change(ksk, &input, &mut output);
                }
            }
            Self::OneHot(ksk) => {
                one_hot_keyswitch_lwe_ciphertext_list(ksk, input_list, output_list)
            }
        }
    }
}

impl<Scalar: UnsignedInteger> From<LweKeyswitchKeyOwned<Scalar>> for ShortintKeyswitchKey<Scalar> {
    fn from(value: LweKeyswitchKeyOwned<Scalar>) -> Self {
        Self::Classic(value)
    }
}

impl<Scalar: UnsignedInteger> From<LweOneHotKeyswitchKeyOwned<Scalar>>
    for ShortintKeyswitchKey<Scalar>
{
    fn from(value: LweOneHotKeyswitchKeyOwned<Scalar>) -> Self {
        Self::OneHot(value)
    }
}

impl<Scalar: UnsignedInteger> AsRef<[Scalar]> for ShortintKeyswitchKey<Scalar> {
    fn as_ref(&self) -> &[Scalar] {
        match self {
            Self::Classic(ksk) => ksk.as_ref(),
            Self::OneHot(ksk) => ksk.as_ref(),
        }
    }
}

/// The compressed form of a [`ShortintKeyswitchKey`], whose masks are generated from a seed.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Versionize)]
#[versionize(ShortintCompressedKeyswitchKeyVersions)]
pub enum ShortintCompressedKeyswitchKey<Scalar>
where
    Scalar: UnsignedInteger,
{
    /// A key of the [`Classic`](KeyswitchKeyKind::Classic) kind.
    Classic(SeededLweKeyswitchKeyOwned<Scalar>),
    /// A key of the [`OneHot`](KeyswitchKeyKind::OneHot) kind.
    OneHot(SeededLweOneHotKeyswitchKeyOwned<Scalar>),
}

impl<Scalar: UnsignedInteger> ShortintCompressedKeyswitchKey<Scalar> {
    /// The kind of the key.
    pub fn kind(&self) -> KeyswitchKeyKind {
        match self {
            Self::Classic(_) => KeyswitchKeyKind::Classic,
            Self::OneHot(ksk) => KeyswitchKeyKind::OneHot {
                packing_degree: ksk.polynomial_size(),
            },
        }
    }

    /// The dimension of the LWE secret key the key switches from.
    pub fn input_key_lwe_dimension(&self) -> LweDimension {
        match self {
            Self::Classic(ksk) => ksk.input_key_lwe_dimension(),
            Self::OneHot(ksk) => ksk.input_key_lwe_dimension(),
        }
    }

    /// The dimension of the LWE secret key the key switches to.
    pub fn output_key_lwe_dimension(&self) -> LweDimension {
        match self {
            Self::Classic(ksk) => ksk.output_key_lwe_dimension(),
            Self::OneHot(ksk) => ksk.output_key_lwe_dimension(),
        }
    }

    /// The base log of the decomposition of the input mask.
    pub fn decomposition_base_log(&self) -> DecompositionBaseLog {
        match self {
            Self::Classic(ksk) => ksk.decomposition_base_log(),
            Self::OneHot(ksk) => ksk.decomposition_base_log(),
        }
    }

    /// The level count of the decomposition of the input mask.
    pub fn decomposition_level_count(&self) -> DecompositionLevelCount {
        match self {
            Self::Classic(ksk) => ksk.decomposition_level_count(),
            Self::OneHot(ksk) => ksk.decomposition_level_count(),
        }
    }

    /// The modulus of the LWE ciphertexts the keyswitch outputs.
    pub fn ciphertext_modulus(&self) -> CiphertextModulus<Scalar> {
        match self {
            Self::Classic(ksk) => ksk.ciphertext_modulus(),
            Self::OneHot(ksk) => ksk.ciphertext_modulus(),
        }
    }

    /// Decompress the key, generating its masks in parallel.
    pub fn decompress(&self) -> ShortintKeyswitchKey<Scalar>
    where
        Scalar: UnsignedTorus + Send + Sync,
    {
        match self {
            Self::Classic(ksk) => {
                ShortintKeyswitchKey::Classic(ksk.as_view().par_decompress_into_lwe_keyswitch_key())
            }
            Self::OneHot(ksk) => ShortintKeyswitchKey::OneHot(
                ksk.as_view()
                    .par_decompress_into_lwe_one_hot_keyswitch_key(),
            ),
        }
    }
}

impl<Scalar: UnsignedInteger> From<SeededLweKeyswitchKeyOwned<Scalar>>
    for ShortintCompressedKeyswitchKey<Scalar>
{
    fn from(value: SeededLweKeyswitchKeyOwned<Scalar>) -> Self {
        Self::Classic(value)
    }
}

impl<Scalar: UnsignedInteger> From<SeededLweOneHotKeyswitchKeyOwned<Scalar>>
    for ShortintCompressedKeyswitchKey<Scalar>
{
    fn from(value: SeededLweOneHotKeyswitchKeyOwned<Scalar>) -> Self {
        Self::OneHot(value)
    }
}

/// The parameters a [`ShortintKeyswitchKey`] or a [`ShortintCompressedKeyswitchKey`] must match to
/// be conformant, including its kind.
pub enum ShortintKeyswitchKeyConformanceParams<Scalar: UnsignedInteger> {
    Classic(LweKeyswitchKeyConformanceParams<Scalar>),
    OneHot(LweOneHotKeyswitchKeyConformanceParams<Scalar>),
}

impl From<&KeySwitch32PBSParameters> for ShortintKeyswitchKeyConformanceParams<u32> {
    fn from(value: &KeySwitch32PBSParameters) -> Self {
        match value.keyswitch_key_kind() {
            KeyswitchKeyKind::Classic => Self::Classic(value.into()),
            KeyswitchKeyKind::OneHot { packing_degree } => {
                Self::OneHot(LweOneHotKeyswitchKeyConformanceParams {
                    decomp_base_log: value.ks_base_log(),
                    decomp_level_count: value.ks_level(),
                    input_lwe_dimension: value
                        .glwe_dimension()
                        .to_equivalent_lwe_dimension(value.polynomial_size()),
                    output_lwe_dimension: value.lwe_dimension(),
                    polynomial_size: packing_degree,
                    ciphertext_modulus: value.post_keyswitch_ciphertext_modulus(),
                })
            }
        }
    }
}

impl<Scalar: UnsignedInteger> ParameterSetConformant for ShortintCompressedKeyswitchKey<Scalar> {
    type ParameterSet = ShortintKeyswitchKeyConformanceParams<Scalar>;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        match (self, parameter_set) {
            (Self::Classic(ksk), ShortintKeyswitchKeyConformanceParams::Classic(params)) => {
                ksk.is_conformant(params)
            }
            (Self::OneHot(ksk), ShortintKeyswitchKeyConformanceParams::OneHot(params)) => {
                ksk.is_conformant(params)
            }
            _ => false,
        }
    }
}

impl<Scalar: UnsignedInteger> ParameterSetConformant for ShortintKeyswitchKey<Scalar> {
    type ParameterSet = ShortintKeyswitchKeyConformanceParams<Scalar>;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        match (self, parameter_set) {
            (Self::Classic(ksk), ShortintKeyswitchKeyConformanceParams::Classic(params)) => {
                ksk.is_conformant(params)
            }
            (Self::OneHot(ksk), ShortintKeyswitchKeyConformanceParams::OneHot(params)) => {
                ksk.is_conformant(params)
            }
            _ => false,
        }
    }
}

// ============== Noise measurement trait implementations ============== //
use crate::core_crypto::commons::noise_formulas::noise_simulation::traits::{
    AllocateLweKeyswitchResult, LweKeyswitch,
};
use crate::core_crypto::prelude::LweCiphertextOwned;

impl<Scalar: UnsignedInteger> AllocateLweKeyswitchResult for ShortintKeyswitchKey<Scalar> {
    type Output = LweCiphertextOwned<Scalar>;
    type SideResources = ();

    fn allocate_lwe_keyswitch_result(
        &self,
        _side_resources: &mut Self::SideResources,
    ) -> Self::Output {
        Self::Output::new(
            Scalar::ZERO,
            self.output_lwe_size(),
            self.ciphertext_modulus(),
        )
    }
}

impl<InputScalar, Scalar, InputCont, OutputCont>
    LweKeyswitch<LweCiphertext<InputCont>, LweCiphertext<OutputCont>>
    for ShortintKeyswitchKey<Scalar>
where
    InputScalar: UnsignedInteger + CastInto<Scalar> + CastInto<usize>,
    Scalar: UnsignedInteger + CastFrom<InputScalar>,
    InputCont: Container<Element = InputScalar>,
    OutputCont: ContainerMut<Element = Scalar>,
{
    type SideResources = ();

    fn lwe_keyswitch(
        &self,
        input: &LweCiphertext<InputCont>,
        output: &mut LweCiphertext<OutputCont>,
        _side_resources: &mut Self::SideResources,
    ) {
        self.keyswitch(input, output);
    }
}
