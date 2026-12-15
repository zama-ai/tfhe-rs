use super::compute_bool;
use crate::high_level_api::strings::ascii::FheAsciiString;
use crate::high_level_api::strings::traits::FheStringMatching;
use crate::strings::ciphertext::ClearString;
use tfhe::FheBool;

impl FheStringMatching<&Self> for FheAsciiString {
    /// checks if the string contains the given substring
    ///
    /// Returns a [FheBool] that encrypts `true` if the substring was found.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::prelude::*;
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder};
    /// use tfhe_experimental::prelude::*;
    /// use tfhe_experimental::FheAsciiString;
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// let string = FheAsciiString::try_encrypt("tfhe is an fhe scheme", &client_key).unwrap();
    /// let pattern = FheAsciiString::try_encrypt("fhe", &client_key).unwrap();
    /// let found = string.contains(&pattern);
    ///
    /// assert!(found.decrypt(&client_key));
    /// ```
    fn contains(&self, other: &Self) -> FheBool {
        compute_bool("contains", |sk| {
            sk.contains(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }

    /// checks if the string starts with the given substring
    ///
    /// Returns a [FheBool] that encrypts `true` if the substring was found at the beginning.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::prelude::*;
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder};
    /// use tfhe_experimental::prelude::*;
    /// use tfhe_experimental::FheAsciiString;
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// let string = FheAsciiString::try_encrypt("tfhe is an fhe scheme", &client_key).unwrap();
    /// let pattern = FheAsciiString::try_encrypt("fhe", &client_key).unwrap();
    /// let found = string.starts_with(&pattern);
    ///
    /// assert!(!found.decrypt(&client_key));
    /// ```
    fn starts_with(&self, other: &Self) -> FheBool {
        compute_bool("starts_with", |sk| {
            sk.starts_with(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }

    /// checks if the string ends with the given substring
    ///
    /// Returns a [FheBool] that encrypts `true` if the substring was found at the end.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::prelude::*;
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder};
    /// use tfhe_experimental::prelude::*;
    /// use tfhe_experimental::FheAsciiString;
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// let string = FheAsciiString::try_encrypt("tfhe is an fhe scheme", &client_key).unwrap();
    /// let pattern = FheAsciiString::try_encrypt("scheme", &client_key).unwrap();
    /// let found = string.ends_with(&pattern);
    ///
    /// assert!(found.decrypt(&client_key));
    /// ```
    fn ends_with(&self, other: &Self) -> FheBool {
        compute_bool("ends_with", |sk| {
            sk.ends_with(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }
}

impl FheStringMatching<&ClearString> for FheAsciiString {
    fn contains(&self, other: &ClearString) -> FheBool {
        compute_bool("contains", |sk| {
            sk.contains(self.inner.on_cpu(), other.into())
        })
    }

    fn starts_with(&self, other: &ClearString) -> FheBool {
        compute_bool("starts_with", |sk| {
            sk.starts_with(self.inner.on_cpu(), other.into())
        })
    }

    fn ends_with(&self, other: &ClearString) -> FheBool {
        compute_bool("ends_with", |sk| {
            sk.ends_with(self.inner.on_cpu(), other.into())
        })
    }
}
