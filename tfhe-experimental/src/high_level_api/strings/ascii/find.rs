use super::{new_bool, new_u32, with_string_key};
use crate::high_level_api::strings::ascii::FheAsciiString;
use crate::high_level_api::strings::traits::FheStringFind;
use crate::strings::ciphertext::ClearString;
use tfhe::{FheBool, FheUint32};

impl FheStringFind<&Self> for FheAsciiString {
    /// find a substring inside a string
    ///
    /// Returns the index of the first character of this string that matches the pattern
    /// as well as a [FheBool] that encrypts `true` if the pattern was found.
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
    /// let (position, found) = string.find(&pattern);
    ///
    /// assert!(found.decrypt(&client_key));
    /// let pos: u32 = position.decrypt(&client_key);
    /// assert_eq!(pos, 1);
    /// ```
    fn find(&self, pat: &Self) -> (FheUint32, FheBool) {
        with_string_key("find", |sk, tag| {
            let (index, found) = sk.find(self.inner.on_cpu(), pat.inner.on_cpu().into());
            (new_u32(index, tag), new_bool(found, tag))
        })
    }

    /// find a substring inside a string
    ///
    /// Returns the index for the first character of the last match of the pattern in this string,
    /// as well as a [FheBool] that encrypts `true` if the pattern was found.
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
    /// let (position, found) = string.rfind(&pattern);
    ///
    /// assert!(found.decrypt(&client_key));
    /// let pos: u32 = position.decrypt(&client_key);
    /// assert_eq!(pos, 11);
    /// ```
    fn rfind(&self, pat: &Self) -> (FheUint32, FheBool) {
        with_string_key("rfind", |sk, tag| {
            let (index, found) = sk.rfind(self.inner.on_cpu(), pat.inner.on_cpu().into());
            (new_u32(index, tag), new_bool(found, tag))
        })
    }
}

impl FheStringFind<&ClearString> for FheAsciiString {
    /// find a substring inside a string
    ///
    /// Returns the index of the first character of this string that matches the pattern
    /// as well as a [FheBool] that encrypts `true` if the pattern was found.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::prelude::*;
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder};
    /// use tfhe_experimental::prelude::*;
    /// use tfhe_experimental::{ClearString, FheAsciiString};
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// let string = FheAsciiString::try_encrypt("tfhe is an fhe scheme", &client_key).unwrap();
    /// let pattern = ClearString::new("fhe".into());
    /// let (position, found) = string.find(&pattern);
    ///
    /// assert!(found.decrypt(&client_key));
    /// let pos: u32 = position.decrypt(&client_key);
    /// assert_eq!(pos, 1);
    /// ```
    fn find(&self, pat: &ClearString) -> (FheUint32, FheBool) {
        with_string_key("find", |sk, tag| {
            let (index, found) = sk.find(self.inner.on_cpu(), pat.into());
            (new_u32(index, tag), new_bool(found, tag))
        })
    }

    /// find a substring inside a string
    ///
    /// Returns the index for the first character of the last match of the pattern in this string,
    /// as well as a [FheBool] that encrypts `true` if the pattern was found.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::prelude::*;
    /// use tfhe::{generate_keys, set_server_key, ConfigBuilder};
    /// use tfhe_experimental::prelude::*;
    /// use tfhe_experimental::{ClearString, FheAsciiString};
    ///
    /// let (client_key, server_key) = generate_keys(ConfigBuilder::default());
    /// set_server_key(server_key);
    ///
    /// let string = FheAsciiString::try_encrypt("tfhe is an fhe scheme", &client_key).unwrap();
    /// let pattern = ClearString::new("fhe".into());
    /// let (position, found) = string.rfind(&pattern);
    ///
    /// assert!(found.decrypt(&client_key));
    /// let pos: u32 = position.decrypt(&client_key);
    /// assert_eq!(pos, 11);
    /// ```
    fn rfind(&self, pat: &ClearString) -> (FheUint32, FheBool) {
        with_string_key("rfind", |sk, tag| {
            let (index, found) = sk.rfind(self.inner.on_cpu(), pat.into());
            (new_u32(index, tag), new_bool(found, tag))
        })
    }
}
