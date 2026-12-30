#[cfg(feature = "zk-pok")]
use super::ReRandomizationSeed;
use super::{DataKind, Expandable};
use crate::conformance::{ListSizeConstraint, ParameterSetConformant};
use crate::core_crypto::prelude::{LweCiphertextListConformanceParams, Numeric};
use crate::integer::backward_compatibility::ciphertext::CompactCiphertextListVersions;
#[cfg(feature = "zk-pok")]
use crate::integer::backward_compatibility::ciphertext::ProvenCompactCiphertextListVersions;
use crate::integer::block_decomposition::DecomposableInto;
use crate::integer::encryption::{create_clear_radix_block_iterator, KnowsMessageModulus};
use crate::integer::parameters::CompactCiphertextListConformanceParams;
pub use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
use crate::integer::CompactPublicKey;
use crate::shortint::ciphertext::Degree;
#[cfg(feature = "zk-pok")]
use crate::shortint::ciphertext::ProvenCompactCiphertextListConformanceParams;
#[cfg(feature = "zk-pok")]
use crate::shortint::parameters::{
    CarryModulus, CiphertextModulus, CompactCiphertextListExpansionKind,
    CompactPublicKeyEncryptionParameters, LweDimension,
};
use crate::shortint::parameters::{CiphertextListConformanceParams, ExpandFunctionsOwned};
use crate::shortint::public_key::SeededEncryptionMode;
use crate::shortint::{Ciphertext, MessageModulus};
#[cfg(feature = "zk-pok")]
use crate::zk::{
    CompactPkeCrs, CompactPkeProofConformanceParams, ZkComputeLoad, ZkPkeV2SupportedHashConfig,
    ZkVerificationOutcome,
};
use std::num::{NonZero, NonZeroUsize};
use std::ops::Range;

use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;

pub trait Compactable {
    fn compact_into(
        self,
        messages: &mut Vec<u64>,
        message_modulus: MessageModulus,
        num_blocks: Option<usize>,
    ) -> Option<DataKind>;
}

impl Compactable for bool {
    fn compact_into(
        self,
        messages: &mut Vec<u64>,
        _message_modulus: MessageModulus,
        _num_blocks: Option<usize>,
    ) -> Option<DataKind> {
        messages.push(self as u64);
        Some(DataKind::Boolean)
    }
}

impl<T> Compactable for T
where
    T: Numeric + DecomposableInto<u64> + std::ops::Shl<usize, Output = T>,
{
    fn compact_into(
        self,
        messages: &mut Vec<u64>,
        message_modulus: MessageModulus,
        num_blocks: Option<usize>,
    ) -> Option<DataKind> {
        let num_blocks =
            num_blocks.unwrap_or_else(|| T::BITS.div_ceil(message_modulus.0.ilog2() as usize));
        let num_blocks = NonZero::new(num_blocks)?;
        let decomposer = create_clear_radix_block_iterator(self, message_modulus, num_blocks.get());
        messages.extend(decomposer);

        if T::IS_SIGNED {
            Some(DataKind::Signed(num_blocks))
        } else {
            Some(DataKind::Unsigned(num_blocks))
        }
    }
}

pub struct CompactCiphertextListBuilder {
    pub(crate) messages: Vec<u64>,
    pub(crate) info: Vec<DataKind>,
    pub(crate) pk: CompactPublicKey,
}

impl CompactCiphertextListBuilder {
    pub fn new(pk: &CompactPublicKey) -> Self {
        Self {
            messages: vec![],
            info: vec![],
            pk: pk.clone(),
        }
    }

    /// Pushes Some(kind), and checks that the current block count
    /// is coherent with the pushed kind
    ///
    /// This is to be called after `Compactable::compact_into`
    ///
    /// `count_before` block count before calling Compactable::compact_into
    /// `maybe_kind`: the kind returned by the Compactable::compact_into call
    fn push_and_check_kind_coherence(
        &mut self,
        count_before: usize,
        maybe_kind: Option<DataKind>,
    ) -> Result<(), ()> {
        let added_blocks = match maybe_kind {
            Some(kind) => {
                let msg_modulus = self.pk.key.message_modulus();
                self.info.push(kind);
                kind.num_blocks(msg_modulus).map_err(|_| ())?
            }
            None => 0,
        };

        if self.messages.len() == count_before + added_blocks {
            Ok(())
        } else {
            Err(())
        }
    }

    pub fn push<T>(&mut self, data: T) -> &mut Self
    where
        T: Compactable,
    {
        let n = self.messages.len();
        let msg_modulus = self.pk.key.message_modulus();
        let maybe_kind = data.compact_into(&mut self.messages, msg_modulus, None);

        self.push_and_check_kind_coherence(n, maybe_kind)
            .expect("Internal error: non coherent block count after push");

        self
    }

    pub fn push_with_num_blocks<T>(&mut self, data: T, num_blocks: usize) -> &mut Self
    where
        // The extra `Numeric` bound is to prevent T from being `bool`
        T: Compactable + Numeric,
    {
        if num_blocks == 0 {
            return self;
        }

        let n = self.messages.len();
        let msg_modulus = self.pk.key.message_modulus();
        let maybe_kind = data.compact_into(&mut self.messages, msg_modulus, Some(num_blocks));

        self.push_and_check_kind_coherence(n, maybe_kind)
            .expect("Internal error: non coherent block count after push");
        self
    }

    pub fn extend<T>(&mut self, values: impl Iterator<Item = T>) -> &mut Self
    where
        T: Compactable,
    {
        for value in values {
            self.push(value);
        }
        self
    }

    pub fn extend_with_num_blocks<T>(
        &mut self,
        values: impl Iterator<Item = T>,
        num_blocks: usize,
    ) -> &mut Self
    where
        T: Compactable + Numeric,
    {
        for value in values {
            self.push_with_num_blocks(value, num_blocks);
        }
        self
    }

    pub fn build(&self) -> CompactCiphertextList {
        let ct_list = self.pk.key.encrypt_slice(self.messages.as_slice());
        CompactCiphertextList {
            ct_list,
            info: self.info.clone(),
        }
    }

    pub fn build_packed(&self) -> crate::Result<CompactCiphertextList> {
        if self.pk.key.parameters.carry_modulus.0 < self.pk.key.parameters.message_modulus.0 {
            return Err(crate::Error::new("In order to build a packed compact ciphertext list, parameters must have CarryModulus >= MessageModulus".to_string()));
        }

        // Here self.messages are decomposed blocks in range [0..message_modulus[
        let msg_mod = self.pk.key.message_modulus().0;
        let packed_messaged_iter = self
            .messages
            .chunks(2)
            .map(|two_values| (two_values.get(1).copied().unwrap_or(0) * msg_mod) + two_values[0]);
        let ct_list = self
            .pk
            .key
            .encrypt_iter_with_modulus(packed_messaged_iter, msg_mod * msg_mod);

        Ok(CompactCiphertextList {
            ct_list,
            info: self.info.clone(),
        })
    }

    pub fn build_packed_seeded(
        &self,
        seed: &[u8],
        mode: SeededEncryptionMode,
    ) -> crate::Result<CompactCiphertextList> {
        if self.pk.key.parameters.carry_modulus.0 < self.pk.key.parameters.message_modulus.0 {
            return Err(crate::Error::new("In order to build a packed compact ciphertext list, parameters must have CarryModulus >= MessageModulus".to_string()));
        }

        let msg_mod = self.pk.key.message_modulus().0;
        let packed_messaged_iter = self
            .messages
            .chunks(2)
            .map(|two_values| (two_values.get(1).copied().unwrap_or(0) * msg_mod) + two_values[0]);
        let ct_list = self.pk.key.encrypt_iter_with_modulus_seeded(
            packed_messaged_iter,
            msg_mod * msg_mod,
            seed,
            mode,
        )?;

        Ok(CompactCiphertextList {
            ct_list,
            info: self.info.clone(),
        })
    }

    #[cfg(feature = "zk-pok")]
    pub fn build_with_proof(
        &self,
        crs: &CompactPkeCrs,
        metadata: &[u8],
        load: ZkComputeLoad,
    ) -> crate::Result<ProvenCompactCiphertextList> {
        let ct_list = self.pk.key.encrypt_and_prove_slice(
            self.messages.as_slice(),
            crs,
            metadata,
            load,
            self.pk.key.parameters.message_modulus.0,
        )?;
        Ok(ProvenCompactCiphertextList {
            ct_list,
            info: self.info.clone(),
        })
    }

    #[cfg(feature = "zk-pok")]
    pub fn build_with_proof_packed(
        &self,
        crs: &CompactPkeCrs,
        metadata: &[u8],
        load: ZkComputeLoad,
    ) -> crate::Result<ProvenCompactCiphertextList> {
        if self.pk.key.parameters.carry_modulus.0 < self.pk.key.parameters.message_modulus.0 {
            return Err(crate::Error::new(
                "In order to build a packed ProvenCompactCiphertextList, \
                parameters must have CarryModulus >= MessageModulus"
                    .to_string(),
            ));
        }

        let msg_mod = self.pk.key.parameters.message_modulus.0;
        let packed_messages = self
            .messages
            .chunks(2)
            .map(|two_values| (two_values.get(1).copied().unwrap_or(0) * msg_mod) + two_values[0])
            .collect::<Vec<_>>();
        let ct_list = self.pk.key.encrypt_and_prove_slice(
            packed_messages.as_slice(),
            crs,
            metadata,
            load,
            msg_mod * msg_mod,
        )?;
        Ok(ProvenCompactCiphertextList {
            ct_list,
            info: self.info.clone(),
        })
    }

    #[cfg(feature = "zk-pok")]
    pub fn build_with_proof_packed_seeded(
        &self,
        crs: &CompactPkeCrs,
        metadata: &[u8],
        load: ZkComputeLoad,
        seed: &[u8],
        mode: SeededEncryptionMode,
    ) -> crate::Result<ProvenCompactCiphertextList> {
        if self.pk.key.parameters.carry_modulus.0 < self.pk.key.parameters.message_modulus.0 {
            return Err(crate::Error::new(
                "In order to build a packed ProvenCompactCiphertextList, \
                parameters must have CarryModulus >= MessageModulus"
                    .to_string(),
            ));
        }

        let msg_mod = self.pk.key.parameters.message_modulus.0;
        let packed_messages = self
            .messages
            .chunks(2)
            .map(|two_values| (two_values.get(1).copied().unwrap_or(0) * msg_mod) + two_values[0])
            .collect::<Vec<_>>();
        let ct_list = self.pk.key.encrypt_and_prove_slice_seeded(
            packed_messages.as_slice(),
            crs,
            metadata,
            load,
            msg_mod * msg_mod,
            seed,
            mode,
        )?;
        Ok(ProvenCompactCiphertextList {
            ct_list,
            info: self.info.clone(),
        })
    }
}

pub struct CompactCiphertextListExpander {
    pub(crate) expanded_blocks: Vec<Ciphertext>,
    info: Vec<DataKind>,
}

impl CompactCiphertextListExpander {
    pub(crate) fn new(expanded_blocks: Vec<Ciphertext>, info: Vec<DataKind>) -> Self {
        Self {
            expanded_blocks,
            info,
        }
    }

    pub fn len(&self) -> usize {
        self.info.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_kind_of(&self, index: usize) -> Option<DataKind> {
        self.info.get(index).copied()
    }

    /// Kind and range of the ciphertexts of the item at `index`, or None if `index` is out of
    /// bounds
    fn block_range(&self, index: usize) -> crate::Result<Option<(DataKind, Range<usize>)>> {
        let Some((kind, range)) = DataKind::locate(
            &self.info,
            index,
            self.expanded_blocks
                .first()
                .map(|block| block.message_modulus),
        )?
        else {
            return Ok(None);
        };

        if range.end > self.expanded_blocks.len() {
            return Err(crate::error!(
                "Invalid list: its metadata describes more than the {} ciphertexts it holds",
                self.expanded_blocks.len()
            ));
        }

        Ok(Some((kind, range)))
    }

    fn blocks_of(&self, index: usize) -> crate::Result<Option<(&[Ciphertext], DataKind)>> {
        let Some((current_info, block_range)) = self.block_range(index)? else {
            return Ok(None);
        };

        Ok(Some((&self.expanded_blocks[block_range], current_info)))
    }

    pub fn get<T>(&self, index: usize) -> crate::Result<Option<T>>
    where
        T: Expandable,
    {
        self.blocks_of(index)?
            .map(|(blocks, kind)| T::from_expanded_blocks(blocks.to_owned(), kind))
            .transpose()
    }

    /// Returns the message modulus of the blocks in the list, or None if the list holds no block
    pub(crate) fn message_modulus(&self) -> Option<MessageModulus> {
        self.expanded_blocks
            .first()
            .map(|block| block.message_modulus)
    }
}

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Versionize)]
#[versionize(CompactCiphertextListVersions)]
pub struct CompactCiphertextList {
    pub(crate) ct_list: crate::shortint::ciphertext::CompactCiphertextList,
    // Integers stored can have a heterogeneous number of blocks and signedness
    // We store this info to safeguard the expansion
    pub(crate) info: Vec<DataKind>,
}

impl ParameterSetConformant for CompactCiphertextList {
    type ParameterSet = CompactCiphertextListConformanceParams;

    fn is_conformant(&self, params: &CompactCiphertextListConformanceParams) -> bool {
        let Self { ct_list, info } = self;

        let CompactCiphertextListConformanceParams {
            encryption_lwe_dimension,
            message_modulus,
            carry_modulus,
            ciphertext_modulus,
            expansion_kind,
            num_elements_constraint,
            allow_unpacked,
        } = params;

        if !num_elements_constraint.is_valid(info.len()) {
            return false;
        }

        // Early return if the list is considered empty
        match (ct_list.is_empty(), info.is_empty()) {
            (true, true) => return true,
            (true, false) => return false,
            (false, true) => return false,
            (false, false) => {}
        }

        let is_packed = self.is_packed();
        let is_unpacked = !is_packed;
        let forbid_unpacked = !allow_unpacked;

        if is_unpacked && forbid_unpacked {
            return false;
        }

        let Ok(total_expected_num_blocks) = self.expected_num_block() else {
            // Return early if the sum overflowed
            return false;
        };

        let total_expected_lwe_count = if is_packed {
            total_expected_num_blocks.div_ceil(2)
        } else {
            total_expected_num_blocks
        };

        let degree = if is_packed {
            Degree::new(message_modulus.0 * message_modulus.0 - 1)
        } else {
            Degree::new(message_modulus.0 - 1)
        };

        let shortint_params = CiphertextListConformanceParams {
            expansion_kind: *expansion_kind,
            message_modulus: *message_modulus,
            carry_modulus: *carry_modulus,
            ct_list_params: LweCiphertextListConformanceParams {
                lwe_dim: *encryption_lwe_dimension,
                lwe_ciphertext_count_constraint: ListSizeConstraint::exact_size(
                    total_expected_lwe_count,
                ),
                ct_modulus: *ciphertext_modulus,
            },
            degree,
        };

        ct_list.is_conformant(&shortint_params)
    }
}

/// Number of bits needed to store one ASCII char, according to the spec
const ASCII_USEFUL_BITS: u32 = 7;

struct IntegerUnpackingToShortintCastingModeHelper {
    msg_extract: Box<dyn Fn(u64) -> u64 + Sync>,
    carry_extract: Box<dyn Fn(u64) -> u64 + Sync>,
    msg_extract_bool: Box<dyn Fn(u64) -> u64 + Sync>,
    carry_extract_bool: Box<dyn Fn(u64) -> u64 + Sync>,
    message_modulus: MessageModulus,
    strings_helper: Option<StringsUnpackingToShortintCastingModeHelper>,
}

struct StringsUnpackingToShortintCastingModeHelper {
    msg_extract_last_char_block: Box<dyn Fn(u64) -> u64 + Sync>,
    carry_extract_last_char_block: Box<dyn Fn(u64) -> u64 + Sync>,
    blocks_per_char: NonZeroUsize,
}

impl IntegerUnpackingToShortintCastingModeHelper {
    pub fn new(message_modulus: MessageModulus) -> Self {
        let blocks_per_char = message_modulus.num_blocks_per_ascii_char().ok();
        let message_modulus = message_modulus.0;

        let msg_extract = Box::new(move |x: u64| x % message_modulus);
        let carry_extract = Box::new(move |x: u64| (x / message_modulus) % message_modulus);
        let msg_extract_bool = Box::new(move |x: u64| {
            let tmp = x % message_modulus;
            u64::from(tmp != 0)
        });
        let carry_extract_bool = Box::new(move |x: u64| {
            let tmp = (x / message_modulus) % message_modulus;
            u64::from(tmp != 0)
        });

        let strings_helper = blocks_per_char.map(|blocks_per_char| {
            // Number of meaningful bits in the most significant block of a char: the char is a 7
            // bits value stored in ASCII_CHAR_BITS bits (currently 8), so the upper
            // bits of the last block must be sanitized to 0.
            let bits_of_last_char_block = ASCII_USEFUL_BITS
                .saturating_sub((blocks_per_char.get() as u32 - 1) * message_modulus.ilog2());

            let msg_extract_last_char_block =
                Box::new(move |x: u64| x % (1 << bits_of_last_char_block));

            let carry_extract_last_char_block = Box::new(move |x: u64| {
                let x = x / message_modulus;
                x % (1 << bits_of_last_char_block)
            });

            StringsUnpackingToShortintCastingModeHelper {
                msg_extract_last_char_block,
                carry_extract_last_char_block,
                blocks_per_char,
            }
        });

        Self {
            msg_extract,
            carry_extract,
            msg_extract_bool,
            carry_extract_bool,
            message_modulus: MessageModulus(message_modulus),
            strings_helper,
        }
    }

    fn strings_helper(&self) -> crate::Result<&StringsUnpackingToShortintCastingModeHelper> {
        self.strings_helper.as_ref().ok_or_else(|| {
            crate::error!(
                "The compact ciphertext list contains a string but the parameters of the server \
                key (message modulus {}) are not compatible with strings",
                self.message_modulus.0
            )
        })
    }

    /// Number of blocks described by the metadata of a list
    fn block_count(&self, infos: &[DataKind]) -> crate::Result<usize> {
        DataKind::total_block_count(infos, self.message_modulus)
    }

    /// Generate functions to unpack message and carries and additionally sanitizes blocks
    ///
    /// * boolean blocks: make sure they encrypt a 0 or a 1
    /// * last block of ascii char: make sure only necessary bits contain information
    /// * default case: make sure they have no carries
    pub fn generate_unpack_and_sanitize_functions<'a>(
        &'a self,
        infos: &[DataKind],
        expected_lwe_count: usize,
    ) -> crate::Result<ExpandFunctionsOwned<'a>> {
        let packed_block_count = self.block_count(infos)?.div_ceil(2);
        if packed_block_count != expected_lwe_count {
            return Err(crate::error!(
                "Invalid compact ciphertext list: its metadata describes {packed_block_count} \
                 packed ciphertexts, got {expected_lwe_count}"
            ));
        }
        let mut functions: ExpandFunctionsOwned<'a> =
            vec![Some(Vec::with_capacity(2)); packed_block_count];
        let mut overall_block_idx = 0;

        // Small helper that handles the dispatch between the msg_fn and carry_fn
        // depending on the overall block index (to know if the data is in the carry or msg)
        let mut push_functions =
            |block_count: usize,
             msg_fn: &'a (dyn Fn(u64) -> u64 + Sync),
             carry_fn: &'a (dyn Fn(u64) -> u64 + Sync)| {
                for _ in 0..block_count {
                    let is_in_msg_part = overall_block_idx % 2 == 0;
                    let sub_vec = functions[overall_block_idx / 2].as_mut().unwrap();
                    if is_in_msg_part {
                        sub_vec.push(msg_fn);
                    } else {
                        sub_vec.push(carry_fn);
                    }
                    overall_block_idx += 1;
                }
            };

        for data_kind in infos {
            let block_count = data_kind.num_blocks(self.message_modulus)?;
            match data_kind {
                DataKind::Boolean => {
                    push_functions(
                        block_count,
                        &self.msg_extract_bool,
                        &self.carry_extract_bool,
                    );
                }
                DataKind::String { n_chars, .. } => {
                    let StringsUnpackingToShortintCastingModeHelper {
                        msg_extract_last_char_block,
                        carry_extract_last_char_block,
                        blocks_per_char,
                    } = self.strings_helper()?;
                    for _ in 0..*n_chars {
                        push_functions(
                            blocks_per_char.get() - 1,
                            &self.msg_extract,
                            &self.carry_extract,
                        );
                        push_functions(
                            1,
                            msg_extract_last_char_block,
                            carry_extract_last_char_block,
                        );
                    }
                }
                _ => {
                    push_functions(block_count, &self.msg_extract, &self.carry_extract);
                }
            }
        }

        Ok(functions)
    }

    /// Generate functions to sanitize blocks depending on the data kind:
    ///
    /// * boolean blocks: make sure they encrypt a 0 or a 1
    /// * last block of ascii char: make sure only necessary bits contain information
    /// * default case: make sure they have no carries
    pub fn generate_sanitize_without_unpacking_functions<'a>(
        &'a self,
        infos: &[DataKind],
        expected_lwe_count: usize,
    ) -> crate::Result<ExpandFunctionsOwned<'a>> {
        let total_block_count = self.block_count(infos)?;
        if total_block_count != expected_lwe_count {
            return Err(crate::error!(
                "Invalid compact ciphertext list: its metadata describes {total_block_count} \
                 ciphertexts, got {expected_lwe_count}"
            ));
        }
        let mut functions = Vec::with_capacity(total_block_count);

        let mut push_functions = |block_count: usize, func: &'a (dyn Fn(u64) -> u64 + Sync)| {
            for _ in 0..block_count {
                functions.push(Some(vec![func]));
            }
        };

        for data_kind in infos {
            let block_count = data_kind.num_blocks(self.message_modulus)?;
            match data_kind {
                DataKind::Boolean => {
                    push_functions(block_count, self.msg_extract_bool.as_ref());
                }
                DataKind::String { n_chars, .. } => {
                    let StringsUnpackingToShortintCastingModeHelper {
                        msg_extract_last_char_block,
                        carry_extract_last_char_block: _,
                        blocks_per_char,
                    } = self.strings_helper()?;
                    for _ in 0..*n_chars {
                        push_functions(blocks_per_char.get() - 1, self.msg_extract.as_ref());
                        push_functions(1, msg_extract_last_char_block);
                    }
                }
                _ => {
                    push_functions(block_count, self.msg_extract.as_ref());
                }
            }
        }

        Ok(functions)
    }

    /// Generate the functions to apply on the blocks of a list during its expansion, unpacking
    /// them if the list is packed
    fn generate_expand_functions<'a>(
        &'a self,
        infos: &[DataKind],
        is_packed: bool,
        expected_lwe_count: usize,
    ) -> crate::Result<ExpandFunctionsOwned<'a>> {
        if is_packed {
            self.generate_unpack_and_sanitize_functions(infos, expected_lwe_count)
        } else {
            self.generate_sanitize_without_unpacking_functions(infos, expected_lwe_count)
        }
    }

    /// Build a helper that outputs blocks with the message modulus of the key used for the
    /// expansion
    fn from_expansion_mode(expansion_mode: IntegerCompactCiphertextListExpansionMode<'_>) -> Self {
        let message_modulus = match expansion_mode {
            IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(
                key_switching_key_view,
            ) => key_switching_key_view.key.dest_server_key.message_modulus,
            IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(sks) => {
                sks.message_modulus()
            }
        };

        Self::new(message_modulus)
    }
}

impl CompactCiphertextList {
    pub fn is_packed(&self) -> bool {
        self.ct_list.is_packed()
    }

    pub fn needs_casting(&self) -> bool {
        self.ct_list.needs_casting()
    }

    pub fn builder(pk: &CompactPublicKey) -> CompactCiphertextListBuilder {
        CompactCiphertextListBuilder::new(pk)
    }

    pub fn len(&self) -> usize {
        self.info.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_kind_of(&self, index: usize) -> Option<DataKind> {
        self.info.get(index).copied()
    }

    /// Deconstruct a [`CompactCiphertextList`] into its constituents.
    pub fn into_raw_parts(
        self,
    ) -> (
        crate::shortint::ciphertext::CompactCiphertextList,
        Vec<DataKind>,
    ) {
        let Self { ct_list, info } = self;
        (ct_list, info)
    }

    /// Construct a [`CompactCiphertextList`] from its constituents.
    ///
    /// # Panics
    ///
    /// Panics if the constituents are not compatible with each others.
    pub fn from_raw_parts(
        ct_list: crate::shortint::ciphertext::CompactCiphertextList,
        info: Vec<DataKind>,
    ) -> Self {
        let sself = Self { ct_list, info };
        let expected_lwe_count: usize = {
            let unpacked_expected_lwe_count =
                DataKind::total_block_count(&sself.info, sself.message_modulus()).unwrap();
            if sself.is_packed() {
                unpacked_expected_lwe_count.div_ceil(2)
            } else {
                unpacked_expected_lwe_count
            }
        };

        assert_eq!(
            sself.ct_list.ct_list.lwe_ciphertext_count().0,
            expected_lwe_count,
            "CompactCiphertextList LweCiphertextCount is expected \
            to be equal to the sum of blocks in the info vec {} vs {:?}",
            expected_lwe_count,
            sself.ct_list.ct_list.lwe_ciphertext_count()
        );

        sself
    }

    /// Allows to change the info about the data kind store in the [`CompactCiphertextList`].
    ///
    /// This can be useful if you are loading an old version of the [`CompactCiphertextList`] which
    /// did not store the metadata before.
    ///
    /// The user is responsible of ensuring data consistency as the library cannot do that
    /// automatically. This can be a problem for boolean data if a block does not encrypt a 0 or a
    /// 1.
    ///
    /// ```rust
    /// use tfhe::integer::ciphertext::{
    ///     CompactCiphertextList, DataKind, RadixCiphertext, SignedRadixCiphertext,
    /// };
    /// use tfhe::integer::{ClientKey, CompactPublicKey};
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128;
    ///
    /// let num_blocks = 4usize;
    ///
    /// let cks = ClientKey::new(fhe_params);
    /// let pk = CompactPublicKey::new(&cks);
    ///
    /// let mut compact_ct = CompactCiphertextList::builder(&pk).push(-1i8).build();
    ///
    /// let sanity_check_expander = compact_ct.expand_without_key().unwrap();
    /// let sanity_expanded = sanity_check_expander
    ///     .get::<SignedRadixCiphertext>(0)
    ///     .unwrap()
    ///     .unwrap();
    /// let sanity_decrypted: i8 = cks.decrypt_signed_radix(&sanity_expanded);
    /// assert_eq!(-1i8, sanity_decrypted);
    ///
    /// compact_ct
    ///     .reinterpret_data(&[DataKind::Unsigned(num_blocks.try_into().unwrap())])
    ///     .unwrap();
    ///
    /// let expander = compact_ct.expand_without_key().unwrap();
    ///
    /// let expanded = expander.get::<RadixCiphertext>(0).unwrap().unwrap();
    /// let decrypted: u8 = cks.decrypt_radix(&expanded);
    /// // -1i8 == u8::MAX
    /// assert_eq!(u8::MAX, decrypted);
    /// ```
    pub fn reinterpret_data(&mut self, info: &[DataKind]) -> Result<(), crate::Error> {
        let current_lwe_count = DataKind::total_block_count(&self.info, self.message_modulus())?;
        let new_lwe_count = DataKind::total_block_count(info, self.message_modulus())?;

        if current_lwe_count != new_lwe_count {
            return Err(crate::Error::new(
                "Unable to reintrepret CompactCiphertextList with information that does \
                not have the same number blocks stored as the list being modified"
                    .to_string(),
            ));
        }

        self.info.copy_from_slice(info);

        Ok(())
    }

    pub fn ciphertext_count(&self) -> usize {
        self.len()
    }

    pub fn expand(
        &self,
        expansion_mode: IntegerCompactCiphertextListExpansionMode<'_>,
    ) -> crate::Result<CompactCiphertextListExpander> {
        if self.is_empty() {
            return Ok(CompactCiphertextListExpander::new(vec![], vec![]));
        }
        if self.ct_list.is_empty() {
            return Err(crate::error!(
                "Invalid compact ciphertext list: it holds no ciphertext but its metadata \
                describes {} items",
                self.info.len()
            ));
        }
        let helper =
            IntegerUnpackingToShortintCastingModeHelper::from_expansion_mode(expansion_mode);
        let functions =
            helper.generate_expand_functions(&self.info, self.is_packed(), self.ct_list.len())?;

        let casted_blocks = match expansion_mode {
            IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(
                key_switching_key_view,
            ) => self
                .ct_list
                .expand(key_switching_key_view.key, Some(functions.as_slice()))?,
            IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(sks) => self
                .ct_list
                .expand_without_casting_and_apply_functions(&sks.key, &functions)?,
        };

        Ok(CompactCiphertextListExpander::new(
            casted_blocks,
            self.info.clone(),
        ))
    }

    /// Expand an unpacked list without a server key.
    ///
    /// No sanitizing lookup table is applied to its blocks, so they may hold values above the
    /// degree they advertise.
    /// Use [`expand`](Self::expand) if you need sanitization or unpacking.
    ///
    /// Return an error if the list is packed or needs casting
    pub fn expand_without_key(&self) -> crate::Result<CompactCiphertextListExpander> {
        if self.is_empty() {
            return Ok(CompactCiphertextListExpander::new(vec![], vec![]));
        }
        if self.ct_list.is_empty() {
            return Err(crate::error!(
                "Invalid compact ciphertext list: it holds no ciphertext but its metadata \
                describes {} items",
                self.info.len()
            ));
        }
        if self.is_packed() {
            return Err(crate::error!(
                "Cannot expand a packed CompactCiphertextList without a key, please provide an \
                integer::ServerKey with IntegerCompactCiphertextListExpansionMode::\
                UnpackAndSanitizeIfNecessary and call `expand`.",
            ));
        }
        if self.needs_casting() {
            return Err(crate::error!(
                "Cannot expand a CompactCiphertextList that requires casting without a key, \
                please provide a KeySwitchingKeyView with IntegerCompactCiphertextListExpansion\
                Mode::CastAndUnpackIfNecessary and call `expand`.",
            ));
        }

        let blocks = self.ct_list.expand_without_casting()?;

        Ok(CompactCiphertextListExpander::new(
            blocks,
            self.info.clone(),
        ))
    }

    pub fn size_elements(&self) -> usize {
        self.ct_list.size_elements()
    }

    pub fn size_bytes(&self) -> usize {
        self.ct_list.size_bytes()
    }

    pub fn message_modulus(&self) -> MessageModulus {
        self.ct_list.message_modulus
    }

    /// Computes the expected number of blocks based on the `info` metadata.
    ///
    /// Returns an error if the sum overflows
    fn expected_num_block(&self) -> crate::Result<usize> {
        DataKind::total_block_count(&self.info, self.message_modulus())
    }
}

#[cfg(feature = "zk-pok")]
#[derive(Clone, PartialEq, Serialize, Deserialize, Versionize)]
#[versionize(ProvenCompactCiphertextListVersions)]
pub struct ProvenCompactCiphertextList {
    pub(crate) ct_list: crate::shortint::ciphertext::ProvenCompactCiphertextList,
    // Integers stored can have a heterogeneous number of blocks and signedness
    // We store this info to safeguard the expansion
    pub(crate) info: Vec<DataKind>,
}

#[cfg(feature = "zk-pok")]
impl ProvenCompactCiphertextList {
    pub fn into_raw_parts(
        self,
    ) -> (
        crate::shortint::ciphertext::ProvenCompactCiphertextList,
        Vec<DataKind>,
    ) {
        let Self { ct_list, info } = self;
        (ct_list, info)
    }

    pub fn builder(pk: &CompactPublicKey) -> CompactCiphertextListBuilder {
        CompactCiphertextListBuilder::new(pk)
    }

    pub fn verify(
        &self,
        crs: &CompactPkeCrs,
        public_key: &CompactPublicKey,
        metadata: &[u8],
    ) -> ZkVerificationOutcome {
        self.ct_list.verify(crs, &public_key.key, metadata)
    }

    pub fn verify_and_expand(
        &self,
        crs: &CompactPkeCrs,
        public_key: &CompactPublicKey,
        metadata: &[u8],
        expansion_mode: IntegerCompactCiphertextListExpansionMode<'_>,
    ) -> crate::Result<CompactCiphertextListExpander> {
        if self.verify(crs, public_key, metadata) == ZkVerificationOutcome::Invalid {
            return Err(crate::ErrorKind::InvalidZkProof.into());
        }

        self.expand_without_verification(expansion_mode)
    }

    pub fn verify_re_randomize_and_expand(
        &self,
        crs: &CompactPkeCrs,
        public_key: &CompactPublicKey,
        metadata: &[u8],
        expansion_mode: IntegerCompactCiphertextListExpansionMode<'_>,
        seed: ReRandomizationSeed,
    ) -> crate::Result<CompactCiphertextListExpander> {
        if self.verify(crs, public_key, metadata) == ZkVerificationOutcome::Invalid {
            return Err(crate::ErrorKind::InvalidZkProof.into());
        }

        self.re_randomize_and_expand_without_verification(expansion_mode, public_key, seed)
    }

    pub fn re_randomize(
        &mut self,
        public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<()> {
        public_key.key.re_randomize_compact_ciphertext_lists(
            self.ct_list.proved_lists.iter_mut().map(|(list, _)| list),
            seed,
        )
    }

    #[doc(hidden)]
    /// This function allows to expand a ciphertext without verifying the associated proof.
    ///
    /// If you are here you were probably looking for it: use at your own risks.
    pub fn expand_without_verification(
        &self,
        expansion_mode: IntegerCompactCiphertextListExpansionMode<'_>,
    ) -> crate::Result<CompactCiphertextListExpander> {
        if self.is_empty() {
            return Ok(CompactCiphertextListExpander::new(Vec::new(), Vec::new()));
        }
        if self.ct_list.ciphertext_count() == 0 {
            return Err(crate::error!(
                "Invalid compact ciphertext list: it holds no ciphertext but its metadata \
                describes {} items",
                self.info.len()
            ));
        }

        let helper =
            IntegerUnpackingToShortintCastingModeHelper::from_expansion_mode(expansion_mode);
        let functions = helper.generate_expand_functions(
            &self.info,
            self.is_packed(),
            self.ct_list.ciphertext_count(),
        )?;

        let casted_blocks = match expansion_mode {
            IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(
                key_switching_key_view,
            ) => self.ct_list.expand_without_verification(
                key_switching_key_view.key,
                Some(functions.as_slice()),
            )?,
            IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(sks) => self
                .ct_list
                .expand_without_verification_or_casting(&sks.key, &functions)?,
        };

        Ok(CompactCiphertextListExpander::new(
            casted_blocks,
            self.info.clone(),
        ))
    }

    #[doc(hidden)]
    /// This function allows to re_randomize and expand a ciphertext without verifying the
    /// associated proof.
    ///
    /// If you are here you were probably looking for it: use at your own risks.
    pub fn re_randomize_and_expand_without_verification(
        &self,
        expansion_mode: IntegerCompactCiphertextListExpansionMode<'_>,
        public_key: &CompactPublicKey,
        seed: ReRandomizationSeed,
    ) -> crate::Result<CompactCiphertextListExpander> {
        let mut rerandomized = self.clone();
        rerandomized.re_randomize(public_key, seed)?;

        rerandomized.expand_without_verification(expansion_mode)
    }

    pub fn is_packed(&self) -> bool {
        self.ct_list
            .proved_lists
            .first()
            .is_some_and(|(list, _)| list.is_packed())
    }

    pub fn needs_casting(&self) -> bool {
        self.ct_list
            .proved_lists
            .first()
            .is_some_and(|(list, _)| list.needs_casting())
    }

    pub fn proof_size(&self) -> usize {
        self.ct_list.proof_size()
    }

    pub fn message_modulus(&self) -> MessageModulus {
        self.ct_list.message_modulus()
    }

    pub fn len(&self) -> usize {
        self.info.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get_kind_of(&self, index: usize) -> Option<DataKind> {
        self.info.get(index).copied()
    }

    /// Computes the expected number of blocks based on the `info` metadata.
    ///
    /// Returns an error if the sum overflows
    fn expected_num_block(&self) -> crate::Result<usize> {
        DataKind::total_block_count(&self.info, self.message_modulus())
    }
}

#[cfg(feature = "zk-pok")]
#[derive(Copy, Clone)]
pub struct IntegerProvenCompactCiphertextListConformanceParams {
    pub encryption_lwe_dimension: LweDimension,
    pub message_modulus: MessageModulus,
    pub carry_modulus: CarryModulus,
    pub ciphertext_modulus: CiphertextModulus,
    pub expansion_kind: CompactCiphertextListExpansionKind,
    pub max_elements_per_compact_list: usize,
    pub allow_unpacked: bool,
    pub zk_conformance_params: CompactPkeProofConformanceParams,
}

#[cfg(feature = "zk-pok")]
impl IntegerProvenCompactCiphertextListConformanceParams {
    pub fn from_crs_and_parameters(
        value: CompactPublicKeyEncryptionParameters,
        crs: &CompactPkeCrs,
    ) -> Self {
        Self::from_public_key_encryption_parameters_and_crs_parameters(value, crs)
    }

    pub fn from_public_key_encryption_parameters_and_crs_parameters(
        value: CompactPublicKeyEncryptionParameters,
        crs: &CompactPkeCrs,
    ) -> Self {
        Self {
            encryption_lwe_dimension: value.encryption_lwe_dimension,
            message_modulus: value.message_modulus,
            carry_modulus: value.carry_modulus,
            ciphertext_modulus: value.ciphertext_modulus,
            expansion_kind: value.expansion_kind,
            max_elements_per_compact_list: crs.max_num_messages().0,
            allow_unpacked: false,
            zk_conformance_params: CompactPkeProofConformanceParams::new(crs.scheme_version()),
        }
    }

    /// Forbid proofs coming with the provided [`ZkComputeLoad`]
    pub fn forbid_compute_load(self, forbidden_compute_load: ZkComputeLoad) -> Self {
        Self {
            zk_conformance_params: self
                .zk_conformance_params
                .forbid_compute_load(forbidden_compute_load),
            ..self
        }
    }

    /// Forbid proofs coming with the provided [`ZkPkeV2SupportedHashConfig`]. This has no effect on
    /// PkeV1 proofs
    pub fn forbid_hash_config(self, forbidden_hash_config: ZkPkeV2SupportedHashConfig) -> Self {
        Self {
            zk_conformance_params: self
                .zk_conformance_params
                .forbid_hash_config(forbidden_hash_config),
            ..self
        }
    }

    /// Allow the list to be composed of unpacked ciphertexts.
    pub fn allow_unpacked(self) -> Self {
        Self {
            allow_unpacked: true,
            ..self
        }
    }
}

#[cfg(feature = "zk-pok")]
impl ParameterSetConformant for ProvenCompactCiphertextList {
    type ParameterSet = IntegerProvenCompactCiphertextListConformanceParams;

    fn is_conformant(&self, parameter_set: &Self::ParameterSet) -> bool {
        let Self { ct_list, info } = self;

        // Early return if the list is considered empty
        match (ct_list.proved_lists.is_empty(), info.is_empty()) {
            (true, true) => return true,
            (true, false) => return false,
            (false, true) => return false,
            (false, false) => {}
        }

        let IntegerProvenCompactCiphertextListConformanceParams {
            encryption_lwe_dimension,
            message_modulus,
            carry_modulus,
            ciphertext_modulus,
            expansion_kind,
            max_elements_per_compact_list,
            allow_unpacked,
            zk_conformance_params,
        } = *parameter_set;

        let is_packed = self.is_packed();
        let is_unpacked = !is_packed;
        let forbid_unpacked = !allow_unpacked;

        if is_unpacked && forbid_unpacked {
            return false;
        }

        let Ok(total_expected_num_blocks) = self.expected_num_block() else {
            // Return early if the sum overflowed
            return false;
        };

        let total_expected_lwe_count = if is_packed {
            total_expected_num_blocks.div_ceil(2)
        } else {
            total_expected_num_blocks
        };

        let a = ProvenCompactCiphertextListConformanceParams {
            expansion_kind,
            encryption_lwe_dimension,
            message_modulus,
            carry_modulus,
            ciphertext_modulus,
            max_lwe_count_per_compact_list: max_elements_per_compact_list,
            // packing by 2
            total_expected_lwe_count,
            zk_conformance_params,
        };

        ct_list.is_conformant(&a)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::integer::{gen_keys, ClientKey, CompactPublicKey, RadixCiphertext, ServerKey};
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
    };

    #[test]
    fn test_expand_list_with_more_blocks_in_metadata_than_ciphertexts() {
        let (cks, sks) = gen_keys(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let pk = CompactPublicKey::new(&cks);

        let mut builder = CompactCiphertextList::builder(&pk);
        builder.push_with_num_blocks(0u8, 2);

        let list = CompactCiphertextList {
            ct_list: builder.build().ct_list,
            info: vec![DataKind::Unsigned(NonZero::new(usize::MAX).unwrap())],
        };

        assert!(list
            .expand(IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(&sks))
            .is_err());
    }

    /// A list whose metadata only describes items without blocks (empty strings) holds no
    /// ciphertext, expanding it must be an error
    #[test]
    fn test_expand_list_with_metadata_but_no_ciphertext() {
        let (cks, sks) = gen_keys(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let pk = CompactPublicKey::new(&cks);

        let list = CompactCiphertextList {
            ct_list: CompactCiphertextList::builder(&pk).build().ct_list,
            info: vec![DataKind::String {
                n_chars: 0,
                padded: false,
            }],
        };

        assert!(list
            .expand(IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(&sks))
            .is_err());
        assert!(list.expand_without_key().is_err());
    }

    /// A compact list may claim to contain strings while the server key parameters do not support
    /// them. As the list is untrusted, this must be an error and not a panic.
    #[test]
    fn test_string_in_list_with_params_incompatible_with_strings() {
        let params = TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128;
        assert!(params.message_modulus.num_blocks_per_ascii_char().is_err());

        let infos = [
            DataKind::Unsigned(NonZero::new(2).unwrap()),
            DataKind::String {
                n_chars: 3,
                padded: false,
            },
        ];

        // These parameters do not support strings, so generating functions should return an error
        let helper = IntegerUnpackingToShortintCastingModeHelper::new(params.message_modulus);
        assert!(helper
            .generate_unpack_and_sanitize_functions(&infos, 1)
            .is_err());
        assert!(helper
            .generate_sanitize_without_unpacking_functions(&infos, 2)
            .is_err());

        // Without strings, the same parameters work
        assert!(helper
            .generate_unpack_and_sanitize_functions(&infos[..1], 1)
            .is_ok());
        assert!(helper
            .generate_sanitize_without_unpacking_functions(&infos[..1], 2)
            .is_ok());

        let cks = ClientKey::new(params);
        let sks = ServerKey::new_radix_server_key(&cks);

        let pk = CompactPublicKey::new(&cks);
        let mut builder = CompactCiphertextList::builder(&pk);
        builder.push_with_num_blocks(0u8, 2);
        let ct_list = builder.build().ct_list;

        let functions = helper
            .generate_sanitize_without_unpacking_functions(&infos[..1], ct_list.len())
            .unwrap();
        assert!(ct_list
            .expand_without_casting_and_apply_functions(&sks.key, &functions)
            .is_ok());

        // Craft a fake list with an empty string and check that it does not make expand panic
        let list = CompactCiphertextList {
            ct_list: builder.build().ct_list,
            info: infos.to_vec(),
        };
        assert!(list
            .expand(IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(&sks))
            .is_err());
    }

    #[test]
    fn test_expand_without_key_needs_an_unpacked_list() {
        let num_blocks = 4;
        let (cks, _sks) = gen_keys(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let pk = CompactPublicKey::new(&cks);

        let mut builder = CompactCiphertextList::builder(&pk);
        builder.push_with_num_blocks(17u8, num_blocks);

        let expander = builder.build().expand_without_key().unwrap();
        let expanded: RadixCiphertext = expander.get(0).unwrap().unwrap();
        let decrypted: u8 = cks.decrypt_radix(&expanded);
        assert_eq!(decrypted, 17);

        // Unpacking requires a key
        assert!(builder
            .build_packed()
            .unwrap()
            .expand_without_key()
            .is_err());
    }
}

#[cfg(feature = "zk-pok")]
#[cfg(test)]
mod zk_pok_tests {
    // Test utils for tests here
    impl ProvenCompactCiphertextList {
        /// For testing and creating potentially invalid lists
        fn infos_mut(&mut self) -> &mut Vec<DataKind> {
            &mut self.info
        }
    }

    /// The kind of each item of a list, and the value that an expansion must give for each item
    type Labelling = (Vec<DataKind>, Vec<u128>);

    impl DataKind {
        /// Two messages, each to encrypt in `num_blocks_per_msg` blocks, and two labellings of
        /// these blocks: every block as a boolean, and a random mix of booleans and unsigned
        /// integers. Each labelling comes with the value that an expansion must give for each of
        /// its items. A boolean gives 1 if the message of its block is not 0, else 0. An unsigned
        /// integer gives the value of the messages of its blocks.
        pub(crate) fn boolean_relabellings(
            num_blocks_per_msg: usize,
            message_modulus: crate::shortint::MessageModulus,
        ) -> ([u64; 2], [Labelling; 2]) {
            // With 2 bits of message and 2 bits of carry, each group of 4 bits is the message of
            // one packed LWE ciphertext (two blocks of 2 bits), so this value holds the 16 values
            // of a packed LWE ciphertext
            const ALL_PACKED_VALUES: u64 = 0xFEDC_BA98_7654_3210;

            let msgs = [ALL_PACKED_VALUES, random::<u64>()];
            let bits_per_block = message_modulus.0.ilog2() as usize;
            let block_messages = msgs
                .iter()
                .flat_map(|msg| {
                    (0..num_blocks_per_msg).map(move |block_idx| {
                        (msg >> (block_idx * bits_per_block)) % message_modulus.0
                    })
                })
                .collect::<Vec<_>>();

            let mut randomly_labelled_infos = Vec::new();
            let mut curr_block_count = 0;
            for _ in 0..block_messages.len() {
                if random::<bool>() {
                    if let Some(count) = NonZeroUsize::new(curr_block_count) {
                        randomly_labelled_infos.push(Self::Unsigned(count));
                        curr_block_count = 0;
                    }
                    randomly_labelled_infos.push(Self::Boolean);
                } else {
                    curr_block_count += 1;
                }
            }
            if let Some(count) = NonZeroUsize::new(curr_block_count) {
                randomly_labelled_infos.push(Self::Unsigned(count));
            }

            let labellings = [
                vec![Self::Boolean; block_messages.len()],
                randomly_labelled_infos,
            ]
            .map(|infos| {
                assert_eq!(
                    Self::total_block_count(&infos, message_modulus).unwrap(),
                    block_messages.len()
                );
                let mut remaining_messages = block_messages.as_slice();
                let expected_values = infos
                    .iter()
                    .map(|kind| {
                        let num_blocks = kind.num_blocks(message_modulus).unwrap();
                        let (item_messages, rest) = remaining_messages.split_at(num_blocks);
                        remaining_messages = rest;
                        match kind {
                            Self::Boolean => u128::from(item_messages[0] != 0),
                            _ => item_messages.iter().rev().fold(0u128, |acc, message| {
                                (acc << bits_per_block) | u128::from(*message)
                            }),
                        }
                    })
                    .collect();
                (infos, expected_values)
            });

            (msgs, labellings)
        }
    }

    use super::{DataKind, ProvenCompactCiphertextList};
    use crate::conformance::{ListSizeConstraint, ParameterSetConformant};
    use crate::core_crypto::prelude::LweCiphertextCount;
    use crate::integer::ciphertext::{
        CompactCiphertextList, IntegerProvenCompactCiphertextListConformanceParams,
    };
    use crate::integer::key_switching_key::KeySwitchingKey;
    use crate::integer::parameters::IntegerCompactCiphertextListExpansionMode;
    use crate::integer::{
        BooleanBlock, ClientKey, CompactPrivateKey, CompactPublicKey, RadixCiphertext, ServerKey,
    };
    use crate::shortint::ciphertext::Degree;
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
        TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1,
    };
    use crate::shortint::parameters::{
        PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    };
    use crate::zk::{CompactPkeCrs, ZkComputeLoad, ZkVerificationOutcome};
    use crate::CompactCiphertextListConformanceParams;
    use rand::random;
    use std::num::NonZeroUsize;

    /// A proven list without any inner list holds no ciphertext, expanding it must be an error even
    /// if its metadata describes items
    #[test]
    fn test_expand_proven_list_with_metadata_but_no_ciphertext() {
        let cks = ClientKey::new(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let sks = ServerKey::new_radix_server_key(&cks);

        let list = ProvenCompactCiphertextList {
            ct_list: crate::shortint::ciphertext::ProvenCompactCiphertextList {
                proved_lists: vec![],
            },
            info: vec![DataKind::String {
                n_chars: 0,
                padded: false,
            }],
        };

        assert!(list
            .expand_without_verification(
                IntegerCompactCiphertextListExpansionMode::UnpackAndSanitizeIfNecessary(&sks)
            )
            .is_err());
    }

    fn test_zk_list(is_packed: bool) {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let ksk_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let metadata = b"integer";

        let num_blocks = 4usize;
        let modulus = pke_params
            .message_modulus
            .0
            .checked_pow(num_blocks as u32)
            .unwrap();

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(512)).unwrap();
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let conformance_params =
            IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                pke_params, &crs,
            );

        let msgs = (0..512)
            .map(|_| random::<u64>() % modulus)
            .collect::<Vec<_>>();

        let mut builder = CompactCiphertextList::builder(&pk);
        builder.extend_with_num_blocks(msgs.iter().copied(), num_blocks);

        let proven_ct = if is_packed {
            builder
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap()
        } else {
            builder
                .build_with_proof(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap()
        };

        if is_packed {
            assert!(proven_ct.is_conformant(&conformance_params));
        } else {
            assert!(!proven_ct.is_conformant(&conformance_params));
            assert!(proven_ct.is_conformant(&conformance_params.allow_unpacked()));
        }

        let expander = proven_ct
            .verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();

        for (idx, msg) in msgs.iter().copied().enumerate() {
            let expanded = expander.get::<RadixCiphertext>(idx).unwrap().unwrap();
            let decrypted = cks.decrypt_radix::<u64>(&expanded);
            assert_eq!(msg, decrypted);
        }

        let unverified_expander = proven_ct
            .expand_without_verification(
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();

        for (idx, msg) in msgs.iter().copied().enumerate() {
            let expanded = unverified_expander
                .get::<RadixCiphertext>(idx)
                .unwrap()
                .unwrap();
            let decrypted = cks.decrypt_radix::<u64>(&expanded);
            assert_eq!(msg, decrypted);
        }
    }

    #[test]
    fn test_zk_compact_ciphertext_list_encryption() {
        test_zk_list(true);
    }

    #[test]
    fn test_unpacked_list() {
        test_zk_list(false);
    }

    #[test]
    fn test_zk_empty_list() {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let ksk_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let metadata = b"integer";

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(512)).unwrap();
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let conformance_params =
            IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                pke_params, &crs,
            );

        // Test by pushing with zero blocks
        {
            let proven_ct = CompactCiphertextList::builder(&pk)
                .push_with_num_blocks(1u8, 0)
                .push_with_num_blocks(-1i8, 0)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            assert!(proven_ct.is_empty());
            assert_eq!(proven_ct.len(), 0);
            assert_eq!(
                proven_ct.verify(&crs, &pk, metadata),
                ZkVerificationOutcome::Valid
            );
            assert!(proven_ct.is_conformant(&conformance_params));
            assert!(matches!(
                proven_ct.verify_and_expand(
                    &crs,
                    &pk,
                    metadata,
                    IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
                ),
                Ok(vec) if vec.is_empty()
            ));
        }

        // Test by pushing with nothing
        {
            let proven_ct = CompactCiphertextList::builder(&pk)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            assert!(proven_ct.is_empty());
            assert_eq!(proven_ct.len(), 0);
            assert_eq!(
                proven_ct.verify(&crs, &pk, metadata),
                ZkVerificationOutcome::Valid
            );
            assert!(proven_ct.is_conformant(&conformance_params));
            assert!(matches!(
                proven_ct.verify_and_expand(
                    &crs,
                    &pk,
                    metadata,
                    IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
                ),
                Ok(vec) if vec.is_empty()
            ));
        }

        // Test with empty ct vec and not empty info vec
        {
            let mut proven_ct = CompactCiphertextList::builder(&pk)
                .push(1u8)
                .push(-1i8)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            proven_ct.ct_list.proved_lists = Vec::new();

            assert!(!proven_ct.is_conformant(&conformance_params));
        }

        // Test with not empty ct vec and empty info vec
        {
            let mut proven_ct = CompactCiphertextList::builder(&pk)
                .push(1u8)
                .push(-1i8)
                .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
                .unwrap();

            proven_ct.info = Vec::new();

            assert!(!proven_ct.is_conformant(&conformance_params));
        }
    }

    #[test]
    fn test_empty_list() {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let ksk_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let conformance_params =
            CompactCiphertextListConformanceParams::from_parameters_and_size_constraint(
                pke_params,
                ListSizeConstraint::exact_size(0),
            );

        // Test by pushing with zero blocks
        {
            let ct = CompactCiphertextList::builder(&pk)
                .push_with_num_blocks(1u8, 0)
                .push_with_num_blocks(-1i8, 0)
                .build_packed()
                .unwrap();

            assert!(ct.is_empty());
            assert_eq!(ct.len(), 0);
            assert!(ct.is_conformant(&conformance_params));
            assert!(matches!(
                ct.expand(
                    IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
                ),
                Ok(vec) if vec.is_empty()
            ));
        }

        // Test by pushing with nothing
        {
            let ct = CompactCiphertextList::builder(&pk).build_packed().unwrap();

            assert!(ct.is_empty());
            assert_eq!(ct.len(), 0);
            assert!(ct.is_conformant(&conformance_params));
            assert!(matches!(
                ct.expand(
                    IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
                ),
                Ok(vec) if vec.is_empty()
            ));
        }

        // A list that only holds an empty string has no ciphertext. This corner case is not
        // officially supported, so conformance must reject it
        for is_packed in [false, true] {
            let builder = CompactCiphertextList::builder(&pk);
            let ct_list = if is_packed {
                builder.build_packed().unwrap().ct_list
            } else {
                builder.build().ct_list
            };
            let ct = CompactCiphertextList {
                ct_list,
                info: vec![DataKind::String {
                    n_chars: 0,
                    padded: false,
                }],
            };

            let conformance_params =
                CompactCiphertextListConformanceParams::from_parameters_and_size_constraint(
                    pke_params,
                    ListSizeConstraint::exact_size(1),
                );
            assert!(!ct.is_conformant(&conformance_params));
            assert!(!ct.is_conformant(&conformance_params.allow_unpacked()));
        }
    }

    /// A proven list that only holds an empty string has no ciphertext. This corner case is not
    /// officially supported, so conformance must reject it
    #[cfg(feature = "strings")]
    #[test]
    fn test_proven_list_with_empty_string() {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let metadata = b"integer";

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(16)).unwrap();
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        // Unpacked lists are allowed, so that the list is only rejected for being empty
        let conformance_params =
            IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                pke_params, &crs,
            );

        let empty_string = crate::strings::ciphertext::ClearString::new(String::new());

        for is_packed in [false, true] {
            let mut builder = CompactCiphertextList::builder(&pk);
            builder.push(&empty_string);

            let proven_ct = if is_packed {
                builder.build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            } else {
                builder.build_with_proof(&crs, metadata, ZkComputeLoad::Proof)
            }
            .unwrap();

            assert!(!proven_ct.is_conformant(&conformance_params));
            assert!(!proven_ct.is_conformant(&conformance_params.allow_unpacked()));
        }
    }

    /// In this test we check the behavior of the proven list when the info vec
    /// is modified
    #[test]
    fn test_attack_list_info() {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let ksk_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let metadata = b"integer";

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(2)).unwrap();
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let conformance_params =
            IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                pke_params, &crs,
            );

        let mut proven_ct = CompactCiphertextList::builder(&pk)
            .push_with_num_blocks(1u8, 4)
            .push_with_num_blocks(-1i8, 4)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        assert_eq!(proven_ct.len(), 2);
        assert!(!proven_ct.is_empty());
        assert_eq!(
            proven_ct.info,
            vec![
                DataKind::Unsigned(4.try_into().unwrap()),
                DataKind::Signed(4.try_into().unwrap())
            ]
        );
        assert_eq!(proven_ct.ct_list.proved_lists.len(), 2);
        assert!(proven_ct.is_conformant(&conformance_params));

        // Change the info vec, conformance should no longer work
        let saved_info = std::mem::take(&mut proven_ct.info);
        assert!(!proven_ct.is_conformant(&conformance_params));
        assert!(proven_ct.is_empty());
        assert_eq!(
            proven_ct.verify(&crs, &pk, metadata),
            ZkVerificationOutcome::Valid
        );
        assert!(matches!(
            proven_ct.verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.
                    as_view()),
            ),
            Ok(vec) if vec.is_empty()
        ));

        // The info vec will still not be coherent (block number wise)
        // so conformance fails, we still test verify_and_expand to know its
        // behavior
        proven_ct.info = vec![DataKind::Signed(4.try_into().unwrap())];
        assert!(!proven_ct.is_conformant(&conformance_params));
        assert!(!proven_ct.is_empty());
        assert!(proven_ct.is_packed());
        assert_eq!(
            proven_ct.verify(&crs, &pk, metadata),
            ZkVerificationOutcome::Valid
        );
        assert!(proven_ct
            .verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view())
            )
            .is_err());

        // The info vec will be coherent (block number wise)
        // so conformance passes. However, the info metadata is different from
        // what it was originally
        proven_ct
            .info
            .push(DataKind::Unsigned(4.try_into().unwrap()));
        assert_ne!(proven_ct.info, saved_info);
        assert!(proven_ct.is_conformant(&conformance_params));
        assert!(!proven_ct.is_empty());
        assert!(proven_ct.is_packed());
        assert_eq!(
            proven_ct.verify(&crs, &pk, metadata),
            ZkVerificationOutcome::Valid
        );
        assert!(proven_ct
            .verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view())
            )
            .is_ok());

        // The info vec now has more entry than there are blocks
        // so conformance fails.
        proven_ct.info.push(DataKind::Boolean);
        assert!(!proven_ct.is_conformant(&conformance_params));
        assert!(!proven_ct.is_empty());
        assert!(proven_ct.is_packed());
        assert_eq!(
            proven_ct.verify(&crs, &pk, metadata),
            ZkVerificationOutcome::Valid
        );
        assert!(proven_ct
            .verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view())
            )
            .is_err());
    }

    #[test]
    fn test_attack_proven_list_metadata() {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let ksk_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let metadata = b"integer";

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(2)).unwrap();
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let conformance_params =
            IntegerProvenCompactCiphertextListConformanceParams::from_crs_and_parameters(
                pke_params, &crs,
            );

        let mut proven_ct = CompactCiphertextList::builder(&pk)
            .push_with_num_blocks(1u8, 4)
            .push_with_num_blocks(-1i8, 4)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        assert!(proven_ct.is_conformant(&conformance_params));
        assert_eq!(proven_ct.len(), 2);
        assert!(proven_ct.is_packed());
        assert_eq!(proven_ct.ct_list.proved_lists.len(), 2);
        assert!(proven_ct.ct_list.proved_lists[0].0.is_packed());
        assert!(proven_ct.ct_list.proved_lists[1].0.is_packed());

        proven_ct.ct_list.proved_lists[0].0.degree = Degree::new(0);
        assert!(!proven_ct.is_packed());
        assert_eq!(proven_ct.ct_list.proved_lists.len(), 2);
        assert!(!proven_ct.ct_list.proved_lists[0].0.is_packed());
        assert!(proven_ct.ct_list.proved_lists[1].0.is_packed());
        assert!(!proven_ct.is_conformant(&conformance_params));
        let expander = proven_ct.verify_and_expand(
            &crs,
            &pk,
            metadata,
            IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
        );
        assert!(expander.is_err());
    }

    /// Test a compact list encryption proven with the v1 zk scheme
    #[test]
    fn test_zkv1_compact_ciphertext_list_encryption() {
        let pke_params = TEST_PARAM_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1;
        let ksk_params =
            TEST_PARAM_KEYSWITCH_PKE_TO_BIG_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128_ZKV1;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let metadata = b"integer";

        let num_blocks = 4usize;
        let modulus = pke_params
            .message_modulus
            .0
            .checked_pow(num_blocks as u32)
            .unwrap();

        let crs = CompactPkeCrs::from_shortint_params(pke_params, LweCiphertextCount(512)).unwrap();
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let msgs = (0..512)
            .map(|_| random::<u64>() % modulus)
            .collect::<Vec<_>>();

        let proven_ct = CompactCiphertextList::builder(&pk)
            .extend_with_num_blocks(msgs.iter().copied(), num_blocks)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        let expander = proven_ct
            .verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();

        for (idx, msg) in msgs.iter().copied().enumerate() {
            let expanded = expander.get::<RadixCiphertext>(idx).unwrap().unwrap();
            let decrypted = cks.decrypt_radix::<u64>(&expanded);
            assert_eq!(msg, decrypted);
        }

        let unverified_expander = proven_ct
            .expand_without_verification(
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();

        for (idx, msg) in msgs.iter().copied().enumerate() {
            let expanded = unverified_expander
                .get::<RadixCiphertext>(idx)
                .unwrap()
                .unwrap();
            let decrypted = cks.decrypt_radix::<u64>(&expanded);
            assert_eq!(msg, decrypted);
        }
    }

    #[test]
    fn test_several_proven_lists() {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let ksk_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let metadata = b"integer";

        let crs_blocks_for_64_bits =
            64 / ((pke_params.message_modulus.0 * pke_params.carry_modulus.0).ilog2() as usize);
        let encryption_num_blocks = 64 / (pke_params.message_modulus.0.ilog2() as usize);

        let crs = CompactPkeCrs::from_shortint_params(
            pke_params,
            LweCiphertextCount(crs_blocks_for_64_bits),
        )
        .unwrap();
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let msgs = (0..2).map(|_| random::<u64>()).collect::<Vec<_>>();

        let proven_ct = CompactCiphertextList::builder(&pk)
            .extend_with_num_blocks(msgs.iter().copied(), encryption_num_blocks)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        let expander = proven_ct
            .verify_and_expand(
                &crs,
                &pk,
                metadata,
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();

        for (idx, msg) in msgs.iter().copied().enumerate() {
            let expanded = expander.get::<RadixCiphertext>(idx).unwrap().unwrap();
            let decrypted = cks.decrypt_radix::<u64>(&expanded);
            assert_eq!(msg, decrypted);
        }

        let unverified_expander = proven_ct
            .expand_without_verification(
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view()),
            )
            .unwrap();

        for (idx, msg) in msgs.iter().copied().enumerate() {
            let expanded = unverified_expander
                .get::<RadixCiphertext>(idx)
                .unwrap()
                .unwrap();
            let decrypted = cks.decrypt_radix::<u64>(&expanded);
            assert_eq!(msg, decrypted);
        }
    }

    /// A proven list can give the boolean kind to any of its blocks. For each block labelled
    /// boolean the expansion gives 1 if the message of the block is not 0, else 0. The blocks of
    /// the integers keep their messages.
    #[test]
    fn test_malicious_boolean_proven_lists() {
        let pke_params = PARAM_PKE_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let ksk_params = PARAM_KEYSWITCH_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
        let fhe_params = PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

        let metadata = b"integer";

        let crs_blocks_for_64_bits =
            64 / ((pke_params.message_modulus.0 * pke_params.carry_modulus.0).ilog2() as usize);
        let encryption_num_blocks = 64 / (pke_params.message_modulus.0.ilog2() as usize);

        let crs = CompactPkeCrs::from_shortint_params(
            pke_params,
            LweCiphertextCount(crs_blocks_for_64_bits),
        )
        .unwrap();
        let cks = ClientKey::new(fhe_params);
        let sk = ServerKey::new_radix_server_key(&cks);
        let compact_private_key = CompactPrivateKey::new(pke_params);
        let ksk = KeySwitchingKey::new((&compact_private_key, None), (&cks, &sk), ksk_params);
        let pk = CompactPublicKey::new(&compact_private_key);

        let (msgs, labellings) =
            DataKind::boolean_relabellings(encryption_num_blocks, pke_params.message_modulus);
        println!("msgs: {msgs:x?}");

        let proven_ct = CompactCiphertextList::builder(&pk)
            .extend_with_num_blocks(msgs.iter().copied(), encryption_num_blocks)
            .build_with_proof_packed(&crs, metadata, ZkComputeLoad::Proof)
            .unwrap();

        for (new_infos, expected_values) in labellings {
            println!("infos: {new_infos:?}");
            assert_eq!(
                DataKind::total_block_count(&new_infos, pke_params.message_modulus).unwrap(),
                DataKind::total_block_count(&proven_ct.info, pke_params.message_modulus).unwrap()
            );

            let mut proven_ct = proven_ct.clone();
            *proven_ct.infos_mut() = new_infos.clone();

            let expansion_mode =
                IntegerCompactCiphertextListExpansionMode::CastAndUnpackIfNecessary(ksk.as_view());
            let expanders = [
                proven_ct
                    .verify_and_expand(&crs, &pk, metadata, expansion_mode)
                    .unwrap(),
                proven_ct
                    .expand_without_verification(expansion_mode)
                    .unwrap(),
            ];

            for expander in &expanders {
                for (idx, (kind, expected)) in new_infos.iter().zip(&expected_values).enumerate() {
                    if *kind == DataKind::Boolean {
                        let expanded = expander.get::<BooleanBlock>(idx).unwrap().unwrap();
                        // Check that sanitization is applied even if the original data was not
                        // supposed to be boolean: the carry must be empty too, so this reads
                        // message and carry
                        let decrypted = u128::from(cks.key.decrypt_message_and_carry(&expanded.0));
                        assert_eq!(decrypted, *expected, "boolean {idx}");
                        assert_eq!(expanded.0.degree, Degree::new(1), "boolean {idx}");
                    } else {
                        let expanded = expander.get::<RadixCiphertext>(idx).unwrap().unwrap();
                        assert_eq!(
                            cks.decrypt_radix::<u128>(&expanded),
                            *expected,
                            "integer {idx}"
                        );
                        let max_degree = Degree::new(pke_params.message_modulus.0 - 1);
                        assert!(
                            expanded
                                .blocks
                                .iter()
                                .all(|block| block.degree == max_degree),
                            "integer {idx}"
                        );
                    }
                }
            }
        }
    }
}
