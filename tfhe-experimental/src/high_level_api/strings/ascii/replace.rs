use super::compute_string;
use crate::high_level_api::strings::ascii::FheAsciiString;
use crate::high_level_api::strings::traits::{FheStringReplace, FheStringReplaceN};
use crate::strings::ciphertext::{ClearString, UIntArg};
use crate::strings::client_key::EncU16;
use tfhe::FheUint16;

impl FheStringReplace<&Self> for FheAsciiString {
    /// Returns a new encrypted string with all non-overlapping occurrences of a pattern
    /// replaced by another specified encrypted pattern.
    ///
    /// # Example
    ///
    /// ```rust,no_run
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
    /// let new_val = FheAsciiString::try_encrypt("cookie", &client_key).unwrap();
    /// let replaced = string.replace(&pattern, &new_val);
    ///
    /// let dec = replaced.decrypt(&client_key);
    /// assert_eq!(&dec, "tcookie is an cookie scheme");
    /// ```
    fn replace(&self, from: &Self, to: &Self) -> Self {
        compute_string("replace", |sk| {
            sk.replace(
                self.inner.on_cpu(),
                from.inner.on_cpu().into(),
                to.inner.on_cpu(),
            )
        })
    }
}

impl FheStringReplace<&ClearString> for FheAsciiString {
    /// Returns a new encrypted string with all non-overlapping occurrences of a pattern
    /// replaced by another specified encrypted pattern.
    ///
    /// # Example
    ///
    /// ```rust,no_run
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
    /// let new_val = FheAsciiString::try_encrypt("cookie", &client_key).unwrap();
    /// let replaced = string.replace(&pattern, &new_val);
    ///
    /// let dec = replaced.decrypt(&client_key);
    /// assert_eq!(&dec, "tcookie is an cookie scheme");
    /// ```
    fn replace(&self, from: &ClearString, to: &Self) -> Self {
        compute_string("replace", |sk| {
            sk.replace(self.inner.on_cpu(), from.into(), to.inner.on_cpu())
        })
    }
}

impl FheStringReplaceN<&Self, u16> for FheAsciiString {
    fn replacen(&self, from: &Self, to: &Self, count: u16) -> Self {
        compute_string("replacen", |sk| {
            sk.replacen(
                self.inner.on_cpu(),
                from.inner.on_cpu().into(),
                to.inner.on_cpu(),
                &UIntArg::Clear(count),
            )
        })
    }
}

impl FheStringReplaceN<&Self, (FheUint16, u16)> for FheAsciiString {
    fn replacen(&self, from: &Self, to: &Self, (count, max): (FheUint16, u16)) -> Self {
        compute_string("replacen", |sk| {
            sk.replacen(
                self.inner.on_cpu(),
                from.inner.on_cpu().into(),
                to.inner.on_cpu(),
                &UIntArg::Enc(EncU16::new(count.into_raw_parts().0, Some(max))),
            )
        })
    }
}

impl FheStringReplaceN<&ClearString, u16> for FheAsciiString {
    fn replacen(&self, from: &ClearString, to: &Self, count: u16) -> Self {
        compute_string("replacen", |sk| {
            sk.replacen(
                self.inner.on_cpu(),
                from.into(),
                to.inner.on_cpu(),
                &UIntArg::Clear(count),
            )
        })
    }
}

impl FheStringReplaceN<&ClearString, (FheUint16, u16)> for FheAsciiString {
    fn replacen(&self, from: &ClearString, to: &Self, (count, max): (FheUint16, u16)) -> Self {
        compute_string("replacen", |sk| {
            sk.replacen(
                self.inner.on_cpu(),
                from.into(),
                to.inner.on_cpu(),
                &UIntArg::Enc(EncU16::new(count.into_raw_parts().0, Some(max))),
            )
        })
    }
}
