use std::num::NonZeroU8;

use rayon::iter::{IntoParallelIterator, IntoParallelRefIterator, ParallelIterator};
use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;

use crate::conformance::ParameterSetConformant;
use crate::named::Named;
use crate::shortint::ciphertext::{
    Ciphertext, CompressedCiphertextList, CompressedSquashedNoiseCiphertextList, Degree,
    DegreeConformance, NoiseLevel, NoiseLevelConformance, SquashedNoiseCiphertext,
};
use crate::shortint::client_key::ClientKey;
use crate::shortint::list_compression::{
    CompressionKey, DecompressionKey, NoiseSquashingCompressionKey,
    NoiseSquashingCompressionPrivateKey,
};
use crate::shortint::noise_squashing::{
    NoiseSquashingKey, NoiseSquashingPrivateKey, NoiseSquashingPrivateKeyView,
};
use crate::shortint::oprf::{OprfSeed, VersionedOprfSeed};
use crate::shortint::parameters::{
    CiphertextConformanceParams, CompressedCiphertextListConformanceParams,
    CompressedSquashedNoiseCiphertextListConformanceParams,
};
use crate::shortint::server_key::{is_pack_possible, ServerKey};
use crate::shortint::{CarryModulus, MaxNoiseLevel, MessageModulus};
use crate::transciphering::backward_compatibility::{
    CompressedOneTimePadFheSecretMaskVersions,
    CompressedSquashedNoiseOneTimePadFheSecretMaskVersions, OneTimePadFheSecretMaskVersions,
};
use crate::transciphering::ciphers::one_time_pad::plain::OneTimePadPlainSecretMask;
use crate::transciphering::ciphers::pack_bits_lsb_first;
use crate::transciphering::{
    FheKeyStream, FheKeyStreamError, InsufficientKeystream, KeyStreamLayout,
    KeyStreamLayoutConformanceParams, StreamCipherKind, Transcipherer, TranscipheringServerKey,
};

#[derive(Debug)]
pub enum MaskGenerationError {
    InvalidMaskSize,
    IncompatibleParameters,
}

impl std::fmt::Display for MaskGenerationError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::InvalidMaskSize => write!(f, "The requested mask size is invalid"),
            Self::IncompatibleParameters => {
                write!(
                    f,
                    "The parameter set in use is not compatible with otp mask generation"
                )
            }
        }
    }
}

impl std::error::Error for MaskGenerationError {}

#[derive(Clone, Serialize, Deserialize, Versionize)]
#[versionize(OneTimePadFheSecretMaskVersions)]
pub struct OneTimePadFheSecretMask {
    /// Collection of encrypted random bits, from which one can pull secret bits to hide sensitive
    /// values by XOR-ing them together.
    secret_mask: Vec<Ciphertext>,
    /// Number of mask bits in each ciphertext
    layout: KeyStreamLayout,
}

impl OneTimePadFheSecretMask {
    /// `secret_mask` must hold Ciphertexts following `layout`, each a fresh encryption of
    /// `layout.bits_per_ct()` bits.
    pub fn try_new(secret_mask: Vec<Ciphertext>, layout: KeyStreamLayout) -> crate::Result<Self> {
        Self::check_ciphertexts(
            secret_mask.iter().map(|ct| (ct.degree, ct.noise_level())),
            &layout,
        )?;

        Ok(Self {
            secret_mask,
            layout,
        })
    }

    /// Checks of [Self::try_new] on the degree and noise level of each mask ciphertext. Shared
    /// with the GPU, so that both devices accept the same masks.
    pub(crate) fn check_ciphertexts(
        ciphertexts: impl Iterator<Item = (Degree, NoiseLevel)>,
        layout: &KeyStreamLayout,
    ) -> crate::Result<()> {
        for (degree, noise_level) in ciphertexts {
            if degree != layout.expected_degree() {
                return Err(crate::error!(
                    "Mask ciphertexts does not follow the required layout (got {}, expected \
                    {}).",
                    degree.get(),
                    layout.expected_degree().get(),
                ));
            }
            if noise_level != NoiseLevel::NOMINAL {
                return Err(crate::error!("Mask ciphertexts must have nominal noise."));
            }
        }

        Ok(())
    }

    /// # Panics
    ///
    /// Panics if `secret_mask` contains a ciphertext that is not a fresh encryption of
    /// `layout.bits_per_ct()` bits (degree == 2^bits_per_ct - 1, nominal noise).
    pub fn new(secret_mask: Vec<Ciphertext>, layout: KeyStreamLayout) -> Self {
        Self::try_new(secret_mask, layout).unwrap()
    }

    /// Generate a mask of `n_bits` encrypted random bits with the OPRF of `transciphering_key`.
    ///
    /// This will use the message space for mask bits, so that the mask can be compressed and
    /// its noise squashed by pairs of ciphertexts.
    ///
    /// The mask is generated in counter mode: the ciphertext at index `i` is generated
    /// independently, from `seed ‖ i`, with `i` as a little-endian `u32`. As a result, the mask
    /// generated for a given seed with some number of bits is a prefix of all the masks generated
    /// with the same seed and more bits. This allows a mask to be decrypted and regenerated with
    /// different lengths, as long as the regenerated length is shorter.
    ///
    /// The same seed should never be used to encrypt different data, since the generated masks
    /// would share their bits.
    pub fn new_random(
        seed: impl OprfSeed,
        transciphering_key: &TranscipheringServerKey,
        sks: &ServerKey,
        n_bits: u64,
    ) -> Result<Self, MaskGenerationError> {
        let layout = KeyStreamLayout::message_space(sks.message_modulus)
            .ok_or(MaskGenerationError::IncompatibleParameters)?;

        Self::new_random_with_layout(seed, transciphering_key, sks, n_bits, layout)
    }

    pub fn new_random_with_layout(
        seed: impl OprfSeed,
        transciphering_key: &TranscipheringServerKey,
        sks: &ServerKey,
        n_bits: u64,
        layout: KeyStreamLayout,
    ) -> Result<Self, MaskGenerationError> {
        let bits_per_ct = u64::from(layout.bits_per_ct.get());
        let ct_count =
            Self::ciphertext_count(n_bits, &layout, sks.message_modulus, sks.carry_modulus)?;
        let seed = seed.into_versioned_vec();
        let oprf_key = transciphering_key.oprf_key();

        let secret_mask = (0..ct_count)
            .into_par_iter()
            .map(|ct_index| {
                oprf_key
                    .generate_oblivious_pseudo_random_bits_single_chunk(
                        Self::block_seed(&seed, ct_index),
                        bits_per_ct,
                        bits_per_ct,
                        sks,
                    )
                    .pop()
                    .expect("bits_per_ct random bits are generated in a single ciphertext")
            })
            .collect();

        Ok(Self::new(secret_mask, layout))
    }

    /// Number of ciphertexts of a mask of n_bits bits, after the checks of the mask generation.
    /// Shared with the GPU, so that both devices refuse the same masks.
    pub(crate) fn ciphertext_count(
        n_bits: u64,
        layout: &KeyStreamLayout,
        message_modulus: MessageModulus,
        carry_modulus: CarryModulus,
    ) -> Result<u32, MaskGenerationError> {
        let bits_per_ct = u64::from(layout.bits_per_ct.get());

        if !layout.can_fit(message_modulus, carry_modulus) {
            return Err(MaskGenerationError::IncompatibleParameters);
        }

        if !n_bits.is_multiple_of(bits_per_ct) {
            return Err(MaskGenerationError::InvalidMaskSize);
        }

        u32::try_from(n_bits / bits_per_ct).map_err(|_| MaskGenerationError::InvalidMaskSize)
    }

    /// Seed of a mask ciphertext: seed || ct_index, with the index as a little endian u32
    /// (RFC030), and the [`OprfVersion`](crate::shortint::OprfVersion) of `seed`. Shared with the
    /// GPU, so that both devices draw the same mask.
    pub(crate) fn block_seed(
        seed: &VersionedOprfSeed<Vec<u8>>,
        ct_index: u32,
    ) -> VersionedOprfSeed<Vec<u8>> {
        VersionedOprfSeed::new(
            [seed.seed.as_slice(), &ct_index.to_le_bytes()].concat(),
            seed.version,
        )
    }

    /// Number of input bits this mask can encrypt
    fn bit_count(&self) -> usize {
        self.secret_mask.len() * usize::from(self.layout.bits_per_ct.get())
    }

    pub fn layout(&self) -> &KeyStreamLayout {
        &self.layout
    }

    /// Borrow the mask bits as shortint Ciphertexts
    pub fn ciphertexts(&self) -> &[Ciphertext] {
        &self.secret_mask
    }

    /// Decrypt the pad bits. Inverse of [`OneTimePadPlainSecretMask::encrypt`],
    /// so the recovered mask drives a [`OneTimePadPlainState`] that stays in
    /// step with the [`OneTimePadFheState`] built from `self`.
    ///
    /// [`OneTimePadPlainState`]: super::OneTimePadPlainState
    pub fn decrypt(&self, client_key: &ClientKey) -> OneTimePadPlainSecretMask {
        let bits_per_ct = usize::from(self.layout.bits_per_ct().get());

        let bits: Vec<bool> = self
            .secret_mask
            .iter()
            .flat_map(|ct| {
                let val = client_key.decrypt_message_and_carry(ct);
                (0..bits_per_ct).map(move |i| (val >> i) & 1 != 0)
            })
            .collect();

        let mut bytes = vec![0u8; bits.len().div_ceil(8)];
        pack_bits_lsb_first(&bits, &mut bytes);

        OneTimePadPlainSecretMask::new(bytes, bits.len())
    }

    /// Compress the mask with the compression key, so that it can be stored and decompressed
    /// later to be used for transciphering.
    ///
    /// Compression only keeps the message part of the ciphertexts, so the mask must use the
    /// message space layout, which is the default one of [`Self::new_random`]. The parameters
    /// must also have equal message and carry moduli, which is required by decompression.
    pub fn compress(
        &self,
        comp_key: &CompressionKey,
    ) -> crate::Result<CompressedOneTimePadFheSecretMask> {
        if let Some(first) = self.secret_mask.first() {
            Self::check_compressible(&self.layout, first.message_modulus, first.carry_modulus)?;
        }

        Ok(CompressedOneTimePadFheSecretMask {
            secret_mask: comp_key.compress_ciphertexts_into_list(&self.secret_mask),
            layout: self.layout.clone(),
        })
    }

    /// Checks of [Self::compress] on the layout of a mask and the moduli of its ciphertexts.
    /// Shared with the GPU, so that both devices compress the same masks.
    pub(crate) fn check_compressible(
        layout: &KeyStreamLayout,
        message_modulus: MessageModulus,
        carry_modulus: CarryModulus,
    ) -> crate::Result<()> {
        // Decompression only supports lists where the message and carry moduli are equal
        if message_modulus.0 != carry_modulus.0 {
            return Err(crate::error!(
                "Only masks with equal message and carry moduli can be compressed (got \
                {:?} and {:?})",
                message_modulus,
                carry_modulus,
            ));
        }

        let message_space = KeyStreamLayout::message_space(message_modulus);

        if message_space.as_ref() != Some(layout) {
            return Err(crate::error!(
                "Only masks using the message space of the parameters can be compressed (got \
                {} bits per ciphertext, expected {:?})",
                layout.bits_per_ct(),
                message_space.map(|layout| layout.bits_per_ct()),
            ));
        }

        Ok(())
    }

    /// Squash the noise of the mask, so that it can be decrypted with the noise squashing key.
    ///
    /// If the mask uses the message space (the default layout), and the parameters allow it, its
    /// ciphertexts are packed by pairs before being squashed, so the squashed mask holds twice as
    /// many bits per ciphertext. In that case, the mask must hold an even number of ciphertexts.
    ///
    /// Otherwise, the ciphertexts are squashed one by one and the squashed mask keeps the layout
    /// of the mask.
    pub fn squash_noise(
        &self,
        nsk: &NoiseSquashingKey,
        sks: &ServerKey,
    ) -> crate::Result<SquashedNoiseOneTimePadFheSecretMask> {
        let packed_layout = packed_squashed_layout(
            &self.layout,
            sks.message_modulus,
            sks.carry_modulus,
            sks.max_noise_level,
        );

        let Some(layout) = packed_layout else {
            let secret_mask = self
                .secret_mask
                .par_iter()
                .map(|ct| nsk.checked_squash_ciphertext_noise(ct, sks))
                .collect::<crate::Result<_>>()?;

            return Ok(SquashedNoiseOneTimePadFheSecretMask {
                secret_mask,
                layout: self.layout.clone(),
            });
        };

        if !self.secret_mask.len().is_multiple_of(2) {
            return Err(crate::error!(
                "This mask is squashed by pairs of ciphertexts, so it must hold a multiple of {} \
                bits (got {})",
                layout.bits_per_ct(),
                self.bit_count(),
            ));
        }

        let secret_mask = nsk.checked_pack_and_squash_ciphertexts_noise(&self.secret_mask, sks)?;

        Ok(SquashedNoiseOneTimePadFheSecretMask {
            secret_mask,
            layout,
        })
    }
}

/// Layout of the squashed mask if the ciphertexts of a mask with `layout` can be packed by pairs
/// before being squashed, which requires the mask to use the message space, and the parameters to
/// have room in the carries and enough noise budget for the second ciphertext.
///
/// Returns `None` if the ciphertexts must be squashed one by one.
pub(crate) fn packed_squashed_layout(
    layout: &KeyStreamLayout,
    message_modulus: MessageModulus,
    carry_modulus: CarryModulus,
    max_noise_level: MaxNoiseLevel,
) -> Option<KeyStreamLayout> {
    let can_pack = KeyStreamLayout::message_space(message_modulus).as_ref() == Some(layout)
        // Mask ciphertexts have nominal noise
        && is_pack_possible(
            message_modulus,
            carry_modulus,
            max_noise_level,
            NoiseLevel::NOMINAL,
            NoiseLevel::NOMINAL,
        )
        .is_ok();

    if !can_pack {
        return None;
    }

    let bits_per_ct = layout.bits_per_ct().get().checked_mul(2)?;
    KeyStreamLayout::try_new(NonZeroU8::new(bits_per_ct)?)
}

impl ParameterSetConformant for OneTimePadFheSecretMask {
    type ParameterSet = CiphertextConformanceParams;

    fn is_conformant(&self, params: &Self::ParameterSet) -> bool {
        let Self {
            secret_mask,
            layout,
        } = self;

        let layout_params = KeyStreamLayoutConformanceParams {
            message_modulus: params.message_modulus,
            carry_modulus: params.carry_modulus,
        };
        if !layout.is_conformant(&layout_params) {
            return false;
        }

        // Mask ciphertexts use the carry space, so their degree is above the one of a fresh
        // encryption
        let ct_params = CiphertextConformanceParams {
            degree: DegreeConformance::Exact(layout.expected_degree()),
            noise_level: NoiseLevelConformance::Exact(NoiseLevel::NOMINAL),
            ..*params
        };

        secret_mask.iter().all(|ct| ct.is_conformant(&ct_params))
    }
}

impl Named for OneTimePadFheSecretMask {
    const NAME: &'static str = "transciphering::OneTimePadFheSecretMask";
}

/// A [`OneTimePadFheSecretMask`] compressed with the compression key, obtained with
/// [`OneTimePadFheSecretMask::compress`].
#[derive(Clone, Serialize, Deserialize, Versionize)]
#[versionize(CompressedOneTimePadFheSecretMaskVersions)]
pub struct CompressedOneTimePadFheSecretMask {
    secret_mask: CompressedCiphertextList,
    layout: KeyStreamLayout,
}

impl CompressedOneTimePadFheSecretMask {
    /// For the GPU, which compresses the mask into the same list as the CPU
    #[cfg(feature = "gpu")]
    pub(crate) fn from_compressed_list(
        secret_mask: CompressedCiphertextList,
        layout: KeyStreamLayout,
    ) -> Self {
        Self {
            secret_mask,
            layout,
        }
    }

    /// Returns the underlying list of compressed shortint Ciphertexts, which holds one Ciphertext
    /// per [`KeyStreamLayout::bits_per_ct`] bits of the mask.
    pub fn compressed_list(&self) -> &CompressedCiphertextList {
        &self.secret_mask
    }

    /// Decompress the mask with the decompression key, so that it can be used for transciphering.
    pub fn decompress(
        &self,
        decomp_key: &DecompressionKey,
    ) -> crate::Result<OneTimePadFheSecretMask> {
        let secret_mask = (0..self.secret_mask.len())
            .into_par_iter()
            .map(|index| decomp_key.unpack(&self.secret_mask, index))
            .collect::<crate::Result<_>>()?;

        OneTimePadFheSecretMask::try_new(secret_mask, self.layout.clone())
    }

    pub fn layout(&self) -> &KeyStreamLayout {
        &self.layout
    }
}

#[derive(Clone)]
pub struct CompressedOneTimePadFheSecretMaskConformanceParams {
    pub list_params: CompressedCiphertextListConformanceParams,
    pub layout: KeyStreamLayout,
}

impl ParameterSetConformant for CompressedOneTimePadFheSecretMask {
    type ParameterSet = CompressedOneTimePadFheSecretMaskConformanceParams;

    // When updating this impl, it is likely that you might want to update
    // `CompressedSquashedNoiseOneTimePadFheSecretMask::is_conformant` too
    fn is_conformant(&self, params: &Self::ParameterSet) -> bool {
        let Self {
            secret_mask,
            layout,
        } = self;

        let CompressedOneTimePadFheSecretMaskConformanceParams {
            list_params,
            layout: params_layout,
        } = params;

        let layout_conformance_params = KeyStreamLayoutConformanceParams {
            message_modulus: list_params.message_modulus,
            carry_modulus: list_params.carry_modulus,
        };
        layout == params_layout
            && layout.is_conformant(&layout_conformance_params)
            && secret_mask.is_conformant(list_params)
    }
}

impl Named for CompressedOneTimePadFheSecretMask {
    const NAME: &'static str = "transciphering::CompressedOneTimePadFheSecretMask";
}

pub struct SquashedNoiseOneTimePadFheSecretMask {
    secret_mask: Vec<SquashedNoiseCiphertext>,
    layout: KeyStreamLayout,
}

impl SquashedNoiseOneTimePadFheSecretMask {
    /// For the GPU, which squashes the mask into the same ciphertexts as the CPU
    #[cfg(feature = "gpu")]
    pub(crate) fn from_squashed_ciphertexts(
        secret_mask: Vec<SquashedNoiseCiphertext>,
        layout: KeyStreamLayout,
    ) -> Self {
        Self {
            secret_mask,
            layout,
        }
    }

    pub fn decrypt(&self, key: &NoiseSquashingPrivateKey) -> OneTimePadPlainSecretMask {
        self.decrypt_with_key_view(&key.as_view())
    }

    pub(crate) fn decrypt_with_key_view(
        &self,
        key: &NoiseSquashingPrivateKeyView<'_>,
    ) -> OneTimePadPlainSecretMask {
        let decrypted: Vec<_> = self
            .secret_mask
            .iter()
            .map(|squashed_ct| key.decrypt_squashed_noise_ciphertext(squashed_ct))
            .collect();

        OneTimePadPlainSecretMask::from_squashed_noise_decrypted_values(&decrypted, &self.layout)
            .expect("ciphertexts in list does not match the layout")
    }

    pub fn compress(
        &self,
        comp_key: &NoiseSquashingCompressionKey,
    ) -> CompressedSquashedNoiseOneTimePadFheSecretMask {
        let secret_mask = comp_key.compress_noise_squashed_ciphertexts_into_list(&self.secret_mask);

        CompressedSquashedNoiseOneTimePadFheSecretMask {
            secret_mask,
            layout: self.layout.clone(),
        }
    }

    pub fn ciphertexts(&self) -> &[SquashedNoiseCiphertext] {
        &self.secret_mask
    }

    pub fn layout(&self) -> &KeyStreamLayout {
        &self.layout
    }
}

#[derive(Clone, Serialize, Deserialize, Versionize)]
#[versionize(CompressedSquashedNoiseOneTimePadFheSecretMaskVersions)]
pub struct CompressedSquashedNoiseOneTimePadFheSecretMask {
    secret_mask: CompressedSquashedNoiseCiphertextList,
    layout: KeyStreamLayout,
}

impl CompressedSquashedNoiseOneTimePadFheSecretMask {
    /// For the GPU, which compresses the mask into the same list as the CPU
    #[cfg(feature = "gpu")]
    pub(crate) fn from_compressed_list(
        secret_mask: CompressedSquashedNoiseCiphertextList,
        layout: KeyStreamLayout,
    ) -> Self {
        Self {
            secret_mask,
            layout,
        }
    }

    /// Extracts the squashed mask, which is encrypted under the noise squashing compression key.
    pub fn decompress(&self) -> crate::Result<SquashedNoiseOneTimePadFheSecretMask> {
        let secret_mask = self.secret_mask.unpack_range(0..self.secret_mask.len())?;

        Ok(SquashedNoiseOneTimePadFheSecretMask {
            secret_mask,
            layout: self.layout.clone(),
        })
    }

    pub fn decrypt(
        &self,
        key: &NoiseSquashingCompressionPrivateKey,
    ) -> crate::Result<OneTimePadPlainSecretMask> {
        let values = key.unpack_and_decrypt_squashed_noise_ciphertexts(&self.secret_mask);

        OneTimePadPlainSecretMask::from_squashed_noise_decrypted_values(&values, &self.layout)
    }

    pub fn layout(&self) -> &KeyStreamLayout {
        &self.layout
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams {
    pub list_params: CompressedSquashedNoiseCiphertextListConformanceParams,
    pub layout: KeyStreamLayout,
}

impl ParameterSetConformant for CompressedSquashedNoiseOneTimePadFheSecretMask {
    type ParameterSet = CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams;

    // When updating this impl, it is likely that you might want to update
    // `CompressedOneTimePadFheSecretMask::is_conformant` too
    fn is_conformant(&self, params: &Self::ParameterSet) -> bool {
        let Self {
            secret_mask,
            layout,
        } = self;

        let CompressedSquashedNoiseOneTimePadFheSecretMaskConformanceParams {
            list_params,
            layout: params_layout,
        } = params;

        let layout_conformance_params = KeyStreamLayoutConformanceParams {
            message_modulus: list_params.message_modulus,
            carry_modulus: list_params.carry_modulus,
        };
        layout == params_layout
            && layout.is_conformant(&layout_conformance_params)
            && secret_mask.is_conformant(list_params)
    }
}

pub struct OneTimePadFheState {
    secret_mask: OneTimePadFheSecretMask,
    /// Current keystream bit position.
    current_counter: u64,
}

impl OneTimePadFheState {
    pub fn new(secret_mask: OneTimePadFheSecretMask) -> Self {
        Self {
            secret_mask,
            current_counter: 0,
        }
    }

    pub fn remaining_bits(&self) -> u64 {
        let bit_count_u64: u64 = self.secret_mask.bit_count().try_into().unwrap();
        bit_count_u64.saturating_sub(self.current_counter)
    }
}

impl OneTimePadFheSecretMask {
    /// The `n_bits` bits of keystream starting at the bit position `counter` of the mask
    pub(crate) fn keystream_at(
        &self,
        counter: u64,
        n_bits: usize,
    ) -> Result<FheKeyStream, FheKeyStreamError> {
        let bits_per_ct = u64::from(self.layout.bits_per_ct().get());
        if !counter.is_multiple_of(bits_per_ct) {
            return Err(FheKeyStreamError::UnalignedCounter);
        }

        if n_bits == 0 {
            return FheKeyStream::try_new(vec![], self.layout().clone());
        }

        let n_bits = u64::try_from(n_bits).unwrap();
        let n_blocks = n_bits.div_ceil(bits_per_ct);

        let bit_count_u64: u64 = self.bit_count().try_into().unwrap();
        let remaining_bits = bit_count_u64.saturating_sub(counter);
        if remaining_bits < n_bits {
            return Err(InsufficientKeystream.into());
        }

        // We checked above that we will not start in the middle of a ciphertext, and that the mask
        // holds enough ciphertexts
        let start_ciphertext_idx = usize::try_from(counter / bits_per_ct).unwrap();
        let stop_ciphertext_idx = start_ciphertext_idx + usize::try_from(n_blocks).unwrap();

        FheKeyStream::try_new(
            self.secret_mask[start_ciphertext_idx..stop_ciphertext_idx].to_vec(),
            self.layout.clone(),
        )
    }
}

impl Transcipherer for OneTimePadFheState {
    fn kind(&self) -> StreamCipherKind {
        StreamCipherKind::OneTimePad
    }

    fn next_keystream_bits(
        &mut self,
        _sks: &ServerKey,
        n_bits: usize,
    ) -> Result<FheKeyStream, FheKeyStreamError> {
        let keystream = self
            .secret_mask
            .keystream_at(self.current_counter, n_bits)?;

        self.current_counter = self
            .current_counter
            .checked_add(u64::try_from(n_bits).unwrap())
            .unwrap();

        Ok(keystream)
    }

    fn seek(&mut self, _sks: &ServerKey, target_counter: u64) {
        // setting a counter that is greater than the pad size will return an error at keystream
        // generation time
        self.current_counter = target_counter;
    }

    fn current_counter(&self) -> u64 {
        self.current_counter
    }
}
