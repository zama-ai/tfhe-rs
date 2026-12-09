use crate::seeders::{Seed, Seeder};

/// A seeder which draws entropy from the operating system random source, through the
/// [`getrandom`](https://docs.rs/getrandom) crate.
///
/// On wasm32 targets, the `getrandom/js` feature must be enabled so that entropy is drawn from
/// the Web Crypto API.
pub struct GetrandomSeeder;

impl Seeder for GetrandomSeeder {
    /// Draws entropy from the system source to seed a CSPRNG.
    ///
    /// It may block at system startup if the system entropy pool has not been initialized yet.
    ///
    /// # Panics
    ///
    /// Panics if the system random source fails.
    fn seed(&mut self) -> Seed {
        let mut buf = [0u8; 16];
        getrandom::getrandom(&mut buf).expect("Failed to read entropy from system");
        // For consistency between big and little endian, as Seed exposes the endianness via its
        // pub u128 field
        Seed(u128::from_le_bytes(buf))
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::seeders::generic_tests::check_seeder_fixed_sequences_different;

    #[test]
    fn check_bounded_sequence_difference() {
        check_seeder_fixed_sequences_different(|_| GetrandomSeeder);
    }
}
