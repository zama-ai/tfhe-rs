mod comp;
mod contains;
mod find;
mod no_pattern;
mod replace;
mod strip;
mod trim;

use crate::high_level_api::errors::UninitializedServerKey;
use crate::high_level_api::global_state;
use crate::high_level_api::keys::InternalServerKey;
use crate::high_level_api::re_randomization::ReRandomizationMetadata;
use crate::integer::{BooleanBlock, RadixCiphertext};
use crate::prelude::{FheDecrypt, FheTryEncrypt, FheTryTrivialEncrypt, Tagged};
use crate::shortint::ciphertext::NotTrivialCiphertextError;
use crate::strings::ciphertext::FheString;
use crate::strings::ServerKeyRef;
use crate::{ClientKey, FheBool, FheUint32, FheUint32Id, Tag};
pub use no_pattern::{FheStringIsEmpty, FheStringLen};
use serde::{Deserialize, Serialize};

/// Calls `func` with the string key and the tag of the CPU server key set for the current
/// thread, strings only being supported on CPU
///
/// # Panics
///
/// Panics if no server key is set, or if it is not a CPU one, with a message naming the
/// operation `op_name`
fn with_string_key<T>(op_name: &str, func: impl FnOnce(&ServerKeyRef<'_>, &Tag) -> T) -> T {
    crate::try_with_cpu_server_key(|key| func(&ServerKeyRef::new(key.as_ref()), key.tag()))
        .unwrap_or_else(|err| panic!("FheAsciiString::{op_name}: {err}"))
}

// Results of string operations carry the tag of the server key that computed them, and no
// re-randomization metadata
fn new_string(inner: FheString, tag: &Tag) -> FheAsciiString {
    FheAsciiString::new(inner, tag.clone(), ReRandomizationMetadata::default())
}

fn new_bool(block: BooleanBlock, tag: &Tag) -> FheBool {
    FheBool::from_raw_parts(block, tag.clone(), ReRandomizationMetadata::default())
}

fn new_u32(inner: RadixCiphertext, tag: &Tag) -> FheUint32 {
    FheUint32::from_raw_parts(
        inner,
        FheUint32Id,
        tag.clone(),
        ReRandomizationMetadata::default(),
    )
}

fn compute_string(
    op_name: &str,
    op: impl FnOnce(&ServerKeyRef<'_>) -> FheString,
) -> FheAsciiString {
    with_string_key(op_name, |sk, tag| new_string(op(sk), tag))
}

fn compute_bool(op_name: &str, op: impl FnOnce(&ServerKeyRef<'_>) -> BooleanBlock) -> FheBool {
    with_string_key(op_name, |sk, tag| new_bool(op(sk), tag))
}

pub enum EncryptableString<'a> {
    NoPadding(&'a str),
    WithPadding { str: &'a str, padding: u32 },
}

impl EncryptableString<'_> {
    fn str_and_padding(&self) -> (&str, Option<u32>) {
        match self {
            EncryptableString::NoPadding(str) => (str, None),
            EncryptableString::WithPadding { str, padding } => (str, Some(*padding)),
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(from = "SerializableAsciiDevice", into = "SerializableAsciiDevice")]
pub(crate) enum AsciiDevice {
    Cpu(FheString),
}

impl From<FheString> for AsciiDevice {
    fn from(value: FheString) -> Self {
        Self::Cpu(value)
    }
}

/// Serialized form of [`AsciiDevice`], with the data always moved to the CPU
#[derive(Serialize, Deserialize)]
struct SerializableAsciiDevice(FheString);

impl From<SerializableAsciiDevice> for AsciiDevice {
    fn from(value: SerializableAsciiDevice) -> Self {
        Self::Cpu(value.0)
    }
}

impl From<AsciiDevice> for SerializableAsciiDevice {
    fn from(value: AsciiDevice) -> Self {
        Self(value.into_cpu())
    }
}

impl AsciiDevice {
    pub fn on_cpu(&self) -> &FheString {
        match self {
            Self::Cpu(cpu_string) => cpu_string,
        }
    }

    fn into_cpu(self) -> FheString {
        match self {
            Self::Cpu(cpu_string) => cpu_string,
        }
    }
}

impl Clone for AsciiDevice {
    fn clone(&self) -> Self {
        match self {
            Self::Cpu(s) => Self::Cpu(s.clone()),
        }
    }
}

#[derive(Serialize, Deserialize, Clone)]
pub struct FheAsciiString {
    pub(crate) inner: AsciiDevice,
    pub(crate) tag: Tag,
    pub(crate) re_randomization_metadata: ReRandomizationMetadata,
}

impl Tagged for FheAsciiString {
    fn tag(&self) -> &Tag {
        &self.tag
    }

    fn tag_mut(&mut self) -> &mut Tag {
        &mut self.tag
    }
}

impl FheAsciiString {
    pub(crate) fn new(
        inner: impl Into<AsciiDevice>,
        tag: Tag,
        re_randomization_metadata: ReRandomizationMetadata,
    ) -> Self {
        Self {
            inner: inner.into(),
            tag,
            re_randomization_metadata,
        }
    }

    /// Encrypts the string `str` and adds `padding` blocks of padding (encryption of zero)
    pub fn try_encrypt_with_padding(
        str: impl AsRef<str>,
        padding: u32,
        client_key: &ClientKey,
    ) -> crate::Result<Self> {
        Self::try_encrypt(
            EncryptableString::WithPadding {
                str: str.as_ref(),
                padding,
            },
            client_key,
        )
    }

    /// Encrypts the string `str` with a fixed size `size`
    ///
    /// * If the input str is shorter than size, it will be padded with encryptions of 0
    /// * If the input str is longer than size, it will be truncated
    ///
    /// # Example
    ///
    /// ```
    /// use tfhe::prelude::*;
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder, FheAsciiString, FheStringLen};
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// // The input string is shorter
    /// let string1 = FheAsciiString::try_encrypt_with_fixed_sized("tfhe", 5, &client_key).unwrap();
    /// match string1.len() {
    ///     FheStringLen::NoPadding(_) => {
    ///         panic!("Expected padding")
    ///     }
    ///     FheStringLen::Padding(len) => {
    ///         let len: u16 = len.decrypt(&client_key);
    ///         // The padding is not part of the len
    ///         assert_eq!(len, 4);
    ///     }
    /// }
    /// assert_eq!(string1.decrypt(&client_key), "tfhe".to_string());
    ///
    /// // The input string is longer
    /// let string2 = FheAsciiString::try_encrypt_with_fixed_sized("tfhe-rs", 5, &client_key).unwrap();
    /// match string2.len() {
    ///     FheStringLen::NoPadding(len) => {
    ///         assert_eq!(len, 5);
    ///     }
    ///     FheStringLen::Padding(len) => {
    ///         panic!("Unexpected padding");
    ///     }
    /// }
    /// assert_eq!(string2.decrypt(&client_key), "tfhe-".to_string());
    ///
    /// let buffer1 = bincode::serialize(&string1).unwrap();
    /// let buffer2 = bincode::serialize(&string2).unwrap();
    /// // But they have the same 'size'
    /// assert_eq!(buffer1.len(), buffer2.len())
    /// ```
    pub fn try_encrypt_with_fixed_sized(
        str: impl AsRef<str>,
        size: usize,
        client_key: &ClientKey,
    ) -> crate::Result<Self> {
        let str = str.as_ref();
        let (sliced, padding) = if str.len() >= size {
            (&str[..size], 0)
        } else {
            (str, (size - str.len()) as u32)
        };

        Self::try_encrypt(
            EncryptableString::WithPadding {
                str: sliced,
                padding,
            },
            client_key,
        )
    }

    /// Trivially encrypts the string `str` and adds `padding` blocks of padding (encryption of
    /// zero)
    /// # Example
    ///
    /// ```
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder, FheAsciiString};
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// // The input string is shorter
    /// let string1 = FheAsciiString::try_encrypt_trivial_with_padding("tfhe", 5).unwrap();
    /// assert!(string1.is_trivial());
    /// assert_eq!(string1.try_decrypt_trivial(), Ok("tfhe".to_string()));
    /// ```
    pub fn try_encrypt_trivial_with_padding(
        str: impl AsRef<str>,
        padding: u32,
    ) -> crate::Result<Self> {
        Self::try_encrypt_trivial(EncryptableString::WithPadding {
            str: str.as_ref(),
            padding,
        })
    }

    /// Trivially encrypts the string `str` with a fixed size `size`
    ///
    /// * If the input str is shorter than size, it will be padded with encryptions of 0
    /// * If the input str is longer than size, it will be truncated
    ///
    /// # Example
    ///
    /// ```
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder, FheAsciiString};
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// // The input string is shorter
    /// let string1 = FheAsciiString::try_encrypt_trivial_with_fixed_sized("tfhe", 5).unwrap();
    /// assert!(string1.is_trivial());
    /// assert_eq!(string1.try_decrypt_trivial(), Ok("tfhe".to_string()));
    ///
    /// // The input string is longer
    /// let string2 = FheAsciiString::try_encrypt_trivial_with_fixed_sized("tfhe-rs", 5).unwrap();
    /// assert!(string2.is_trivial());
    /// assert_eq!(string2.try_decrypt_trivial(), Ok("tfhe-".to_string()));
    /// ```
    pub fn try_encrypt_trivial_with_fixed_sized(
        str: impl AsRef<str>,
        size: usize,
    ) -> crate::Result<Self> {
        let str = str.as_ref();
        let (sliced, padding) = if str.len() >= size {
            (&str[..size], 0)
        } else {
            (str, (size - str.len()) as u32)
        };

        Self::try_encrypt_trivial(EncryptableString::WithPadding {
            str: sliced,
            padding,
        })
    }

    pub fn try_decrypt_trivial(&self) -> Result<String, NotTrivialCiphertextError> {
        self.inner.on_cpu().decrypt_trivial()
    }

    pub fn is_trivial(&self) -> bool {
        self.inner.on_cpu().is_trivial()
    }

    pub fn re_randomization_metadata(&self) -> &ReRandomizationMetadata {
        &self.re_randomization_metadata
    }

    pub fn re_randomization_metadata_mut(&mut self) -> &mut ReRandomizationMetadata {
        &mut self.re_randomization_metadata
    }
}

impl<'a> FheTryEncrypt<EncryptableString<'a>, ClientKey> for FheAsciiString {
    type Error = crate::Error;

    fn try_encrypt(value: EncryptableString<'a>, key: &ClientKey) -> Result<Self, Self::Error> {
        let (str, padding) = value.str_and_padding();
        if !str.is_ascii() || str.contains('\0') {
            return Err(crate::Error::new(
                "Input is not an ASCII string".to_string(),
            ));
        }

        let inner = crate::strings::ClientKey::new(&key.key.key).encrypt_ascii(str, padding);
        Ok(Self {
            inner: inner.into(),
            tag: key.tag.clone(),
            re_randomization_metadata: ReRandomizationMetadata::default(),
        })
    }
}

impl FheTryEncrypt<&str, ClientKey> for FheAsciiString {
    type Error = crate::Error;

    fn try_encrypt(value: &str, key: &ClientKey) -> Result<Self, Self::Error> {
        Self::try_encrypt(EncryptableString::NoPadding(value), key)
    }
}

impl FheTryEncrypt<&String, ClientKey> for FheAsciiString {
    type Error = crate::Error;

    fn try_encrypt(value: &String, key: &ClientKey) -> Result<Self, Self::Error> {
        Self::try_encrypt(EncryptableString::NoPadding(value), key)
    }
}

impl<'a> FheTryTrivialEncrypt<EncryptableString<'a>> for FheAsciiString {
    type Error = crate::Error;

    fn try_encrypt_trivial(value: EncryptableString<'a>) -> Result<Self, Self::Error> {
        let (str, padding) = value.str_and_padding();

        if !str.is_ascii() || str.contains('\0') {
            return Err(crate::Error::new(
                "Input is not an ASCII string".to_string(),
            ));
        }

        global_state::try_with_internal_keys(|keys| match keys {
            Some(InternalServerKey::Cpu(cpu_key)) => {
                let inner = cpu_key.string_key().trivial_encrypt_ascii(str, padding);
                Ok(Self::new(
                    inner,
                    cpu_key.tag.clone(),
                    ReRandomizationMetadata::default(),
                ))
            }
            #[cfg(feature = "gpu")]
            Some(InternalServerKey::Cuda(_)) => Err(crate::error!("CUDA does not support string")),
            #[cfg(feature = "hpu")]
            Some(InternalServerKey::Hpu(_)) => Err(crate::error!("Hpu does not support string")),
            None => Err(UninitializedServerKey.into()),
        })
    }
}

impl FheTryTrivialEncrypt<&str> for FheAsciiString {
    type Error = crate::Error;

    fn try_encrypt_trivial(value: &str) -> Result<Self, Self::Error> {
        Self::try_encrypt_trivial(EncryptableString::NoPadding(value))
    }
}

impl FheTryTrivialEncrypt<&String> for FheAsciiString {
    type Error = crate::Error;

    fn try_encrypt_trivial(value: &String) -> Result<Self, Self::Error> {
        Self::try_encrypt_trivial(EncryptableString::NoPadding(value.as_str()))
    }
}

impl FheDecrypt<String> for FheAsciiString {
    fn decrypt(&self, key: &ClientKey) -> String {
        crate::strings::ClientKey::new(&key.key.key).decrypt_ascii(self.inner.on_cpu())
    }
}
