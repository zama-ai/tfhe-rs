use super::compute_string;
use crate::high_level_api::strings::ascii::FheAsciiString;

impl FheAsciiString {
    /// Returns a new encrypted string with whitespace removed from the start.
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
    /// let string = FheAsciiString::try_encrypt("   tfhe-rs   ", &client_key).unwrap();
    /// let trimmed = string.trim_start();
    /// let dec = trimmed.decrypt(&client_key);
    /// assert_eq!(&dec, "tfhe-rs   ");
    /// ```
    pub fn trim_start(&self) -> Self {
        compute_string("trim_start", |sk| sk.trim_start(self.inner.on_cpu()))
    }

    /// Returns a new encrypted string with whitespace removed from the end.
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
    /// let string = FheAsciiString::try_encrypt("   tfhe-rs   ", &client_key).unwrap();
    /// let trimmed = string.trim_end();
    /// let dec = trimmed.decrypt(&client_key);
    /// assert_eq!(&dec, "   tfhe-rs");
    /// ```
    pub fn trim_end(&self) -> Self {
        compute_string("trim_end", |sk| sk.trim_end(self.inner.on_cpu()))
    }

    /// Returns a new encrypted string with whitespace removed from both the start and end.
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
    /// let string = FheAsciiString::try_encrypt("   tfhe-rs   ", &client_key).unwrap();
    /// let trimmed = string.trim();
    /// let dec = trimmed.decrypt(&client_key);
    /// assert_eq!(&dec, "tfhe-rs");
    /// ```
    pub fn trim(&self) -> Self {
        compute_string("trim", |sk| sk.trim(self.inner.on_cpu()))
    }
}
