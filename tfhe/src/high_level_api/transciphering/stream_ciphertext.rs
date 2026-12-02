use serde::{Deserialize, Serialize};
use tfhe_versionable::Versionize;

use crate::conformance::ParameterSetConformant;
use crate::high_level_api::backward_compatibility::transciphering::StreamCiphertextVersions;
use crate::integer::transciphering::{
    IntegerStreamCiphertext, IntegerStreamCiphertextConformanceParams, IntegerStreamCiphertextKind,
};
use crate::named::Named;
use crate::transciphering::StreamCipherKind;

/// A symmetric-cipher ciphertext, produced by [`HlStreamCipher::try_encrypt`]
/// and consumed by [`HlTranscipherer::transcipher`].
///
/// Its bytes are stream-cipher output, which is plaintext from the FHE point of
/// view. It therefore holds no FHE ciphertext, does not depend on the choice of parameters, carries
/// no [`Tag`], and is not bound to a device.
///
/// [`HlStreamCipher::try_encrypt`]: super::HlStreamCipher::try_encrypt
/// [`HlTranscipherer::transcipher`]: super::HlTranscipherer::transcipher
/// [`Tag`]: crate::Tag
#[derive(Clone, Debug, Serialize, Deserialize, Versionize)]
#[versionize(StreamCiphertextVersions)]
pub struct StreamCiphertext {
    inner: IntegerStreamCiphertext,
}

impl StreamCiphertext {
    /// Builds a ciphertext of a value of shape `kind`, from `bytes` holding `n_bits` bits
    /// encrypted with a cipher of `cipher_kind` from the keystream bit position
    /// `encryption_counter`.
    ///
    /// This is useful to transcipher data that was encrypted by another implementation of the
    /// stream cipher. Bits of the last byte past `n_bits` are ignored.
    ///
    /// Returns an error if `bytes` does not hold exactly `n_bits.div_ceil(8)` bytes.
    pub fn try_new(
        kind: IntegerStreamCiphertextKind,
        cipher_kind: StreamCipherKind,
        encryption_counter: u64,
        n_bits: usize,
        bytes: Vec<u8>,
    ) -> crate::Result<Self> {
        let inner = crate::transciphering::StreamCiphertext::try_new(
            cipher_kind,
            encryption_counter,
            n_bits,
            bytes,
        )?;

        Ok(Self::from_raw_parts(
            IntegerStreamCiphertext::from_raw_parts(inner, kind),
        ))
    }

    /// Cipher family that produced this ciphertext. A [`TranscipherSession`]
    /// refuses inputs from another family.
    ///
    /// [`TranscipherSession`]: super::TranscipherSession
    pub fn cipher_kind(&self) -> StreamCipherKind {
        self.inner.inner().kind()
    }

    /// Shape of the value this ciphertext encrypts, which decides the type it
    /// can be transciphered into.
    pub fn kind(&self) -> IntegerStreamCiphertextKind {
        self.inner.kind()
    }

    /// Keystream bit position at which this ciphertext was encrypted.
    pub fn encryption_counter(&self) -> u64 {
        self.inner.inner().encryption_counter()
    }

    pub fn n_bits(&self) -> usize {
        self.inner.n_bits()
    }

    pub fn from_raw_parts(inner: IntegerStreamCiphertext) -> Self {
        Self { inner }
    }

    pub fn into_raw_parts(self) -> IntegerStreamCiphertext {
        self.inner
    }

    pub(super) fn integer(&self) -> &IntegerStreamCiphertext {
        &self.inner
    }
}

impl ParameterSetConformant for StreamCiphertext {
    type ParameterSet = IntegerStreamCiphertextConformanceParams;

    fn is_conformant(&self, params: &Self::ParameterSet) -> bool {
        self.inner.is_conformant(params)
    }
}

impl Named for StreamCiphertext {
    const NAME: &'static str = "high_level_api::StreamCiphertext";
}
