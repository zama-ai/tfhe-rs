use super::compute_bool;
use crate::high_level_api::strings::ascii::FheAsciiString;
use crate::high_level_api::strings::traits::FheEqIgnoreCase;
use crate::strings::ciphertext::ClearString;
use tfhe::prelude::{FheEq, FheOrd};
use tfhe::FheBool;

impl FheEq<&Self> for FheAsciiString {
    fn eq(&self, other: &Self) -> FheBool {
        compute_bool("eq", |sk| {
            sk.eq(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }

    fn ne(&self, other: &Self) -> FheBool {
        compute_bool("ne", |sk| {
            sk.ne(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }
}

impl FheEq<&ClearString> for FheAsciiString {
    fn eq(&self, other: &ClearString) -> FheBool {
        compute_bool("eq", |sk| sk.eq(self.inner.on_cpu(), other.into()))
    }

    fn ne(&self, other: &ClearString) -> FheBool {
        compute_bool("ne", |sk| sk.ne(self.inner.on_cpu(), other.into()))
    }
}

impl FheOrd<&Self> for FheAsciiString {
    fn lt(&self, other: &Self) -> FheBool {
        compute_bool("lt", |sk| {
            sk.lt(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }

    fn le(&self, other: &Self) -> FheBool {
        compute_bool("le", |sk| {
            sk.le(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }

    fn gt(&self, other: &Self) -> FheBool {
        compute_bool("gt", |sk| {
            sk.gt(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }

    fn ge(&self, other: &Self) -> FheBool {
        compute_bool("ge", |sk| {
            sk.ge(self.inner.on_cpu(), other.inner.on_cpu().into())
        })
    }
}

impl FheOrd<&ClearString> for FheAsciiString {
    fn lt(&self, other: &ClearString) -> FheBool {
        compute_bool("lt", |sk| sk.lt(self.inner.on_cpu(), other.into()))
    }

    fn le(&self, other: &ClearString) -> FheBool {
        compute_bool("le", |sk| sk.le(self.inner.on_cpu(), other.into()))
    }

    fn gt(&self, other: &ClearString) -> FheBool {
        compute_bool("gt", |sk| sk.gt(self.inner.on_cpu(), other.into()))
    }

    fn ge(&self, other: &ClearString) -> FheBool {
        compute_bool("ge", |sk| sk.ge(self.inner.on_cpu(), other.into()))
    }
}

impl FheEqIgnoreCase for FheAsciiString {
    /// checks if the strings are equal, ignoring the case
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
    /// let string1 = FheAsciiString::try_encrypt("tfhe-RS", &client_key).unwrap();
    /// let string2 = FheAsciiString::try_encrypt("TFHE-rs", &client_key).unwrap();
    /// let is_eq = string1.eq_ignore_case(&string2);
    ///
    /// assert!(is_eq.decrypt(&client_key));
    /// ```
    fn eq_ignore_case(&self, rhs: &Self) -> FheBool {
        compute_bool("eq_ignore_case", |sk| {
            sk.eq_ignore_case(self.inner.on_cpu(), rhs.inner.on_cpu().into())
        })
    }
}

impl FheEqIgnoreCase<ClearString> for FheAsciiString {
    /// checks if the strings are equal, ignoring the case
    ///
    /// Returns a [FheBool] that encrypts `true` if the substring was found.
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
    /// let string1 = FheAsciiString::try_encrypt("tfhe-RS", &client_key).unwrap();
    /// let string2 = ClearString::new("TFHE-rs".into());
    /// let is_eq = string1.eq_ignore_case(&string2);
    ///
    /// assert!(is_eq.decrypt(&client_key));
    /// ```
    fn eq_ignore_case(&self, rhs: &ClearString) -> FheBool {
        compute_bool("eq_ignore_case", |sk| {
            sk.eq_ignore_case(self.inner.on_cpu(), rhs.into())
        })
    }
}
