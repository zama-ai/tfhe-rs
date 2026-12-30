//! A module implementing the random generator api with batched aes calls.
//!
//! This module provides a generic [`AesCtrGenerator`] structure which implements the
//! [`super::RandomGenerator`] api using the AES block cipher in counter mode. That is, the
//! generator holds a state (i.e. counter) which is incremented iteratively, to produce the stream
//! of random values:
//! ```ascii
//!        state=0        state=1        state=2
//!        ╔══↧══╗        ╔══↧══╗        ╔══↧══╗
//!    key ↦ AES ║    key ↦ AES ║    key ↦ AES ║ ...
//!        ╚══↧══╝        ╚══↧══╝        ╚══↧══╝
//!        output0        output1        output2
//!
//!          t=0            t=1            t=2
//! ```
//!
//! The [`AesCtrGenerator`] structure is generic over the AES block ciphers, which are
//! represented by the [`AesBlockCipher`] trait. Consequently, implementers only need to implement
//! the `AesBlockCipher` trait, to benefit from the whole api of the `AesCtrGenerator` structure.
//!
//! In the following section, we give details on the implementation of this generic generator.
//!
//! Coarse-grained pseudo-random lookup table
//! =========================================
//!
//! To generate random values, we use the AES block cipher in counter mode. If we denote f the aes
//! encryption function, we have:
//! ```ascii
//!     f: ⟦0;2¹²⁸ -1⟧ X ⟦0;2¹²⁸ -1⟧ ↦ ⟦0;2¹²⁸ -1⟧
//!     f(secret_key, input) ↦ output
//! ```

//! If we fix the secret key to a value k, we have a function fₖ from ⟦0;2¹²⁸ -1⟧ to ⟦0;2¹²⁸-1⟧,
//! transforming the state of the counter into a pseudo random value. Essentially, this fₖ
//! function can be considered as a the following lookup table, containing 2¹²⁸ pseudo-random
//! values:
//! ```ascii
//!     ╭──────────────┬──────────────┬─────┬──────────────╮
//!     │       0      │       1      │     │    2¹²⁸ -1   │
//!     ├──────────────┼──────────────┼─────┼──────────────┤
//!     │     fₖ(0)    │     fₖ(1)    │     │  fₖ(2¹²⁸ -1) │
//!     ╔═══════↧══════╦═══════↧══════╦═════╦═══════↧══════╗
//!     ║┏━━━━━━━━━━━━┓║┏━━━━━━━━━━━━┓║     ║┏━━━━━━━━━━━━┓║
//!     ║┃    u128    ┃║┃    u128    ┃║ ... ║┃    u128    ┃║
//!     ║┗━━━━━━━━━━━━┛║┗━━━━━━━━━━━━┛║     ║┗━━━━━━━━━━━━┛║
//!     ╚══════════════╩══════════════╩═════╩══════════════╝
//! ```
//!
//! An input to the fₖ function is called an _aes index_ (also called state or counter in the
//! standards) of the pseudo-random table. The [`AesIndex`] structure defined in this module
//! represents such an index in the code.
//!
//! Fine-grained pseudo-random table lookup
//! =======================================
//!
//! Since we want to deliver the pseudo-random bytes one by one, we have to come with a finer
//! grained indexing. Fortunately, each `u128` value outputted by fₖ can be seen as a table of 16
//! `u8`:
//! ```ascii
//!     ╭──────────────┬──────────────┬─────┬──────────────╮
//!     │       0      │       1      │     │    2¹²⁸ -1   │
//!     ├──────────────┼──────────────┼─────┼──────────────┤
//!     │     fₖ(0)    │     fₖ(1)    │     │  fₖ(2¹²⁸ -1) │
//!     ╔═══════↧══════╦═══════↧══════╦═════╦═══════↧══════╗
//!     ║┏━━━━━━━━━━━━┓║┏━━━━━━━━━━━━┓║     ║┏━━━━━━━━━━━━┓║
//!     ║┃    u128    ┃║┃    u128    ┃║     ║┃    u128    ┃║
//!     ║┣━━┯━━┯━━━┯━━┫║┣━━┯━━┯━━━┯━━┫║ ... ║┣━━┯━━┯━━━┯━━┫║
//!     ║┃u8│u8│...│u8┃║┃u8│u8│...│u8┃║     ║┃u8│u8│...│u8┃║
//!     ║┗━━┷━━┷━━━┷━━┛║┗━━┷━━┷━━━┷━━┛║     ║┗━━┷━━┷━━━┷━━┛║
//!     ╚══════════════╩══════════════╩═════╩══════════════╝
//! ```
//!
//! We introduce a second function to select a chunk of 8 bits:
//! ```ascii
//!     g: ⟦0;2¹²⁸ -1⟧ X ⟦0;15⟧ ↦ ⟦0;2⁸ -1⟧
//!     g(big_int, index) ↦ byte
//! ```
//!
//! If we fix the `u128` value to a value e, we have a function gₑ from ⟦0;15⟧ to ⟦0;2⁸ -1⟧
//! transforming an index into a pseudo-random byte:
//! ```ascii
//!     ┏━━━━━━━━┯━━━━━━━━┯━━━┯━━━━━━━━┓
//!     ┃   u8   │   u8   │...│   u8   ┃
//!     ┗━━━━━━━━┷━━━━━━━━┷━━━┷━━━━━━━━┛
//!     │  gₑ(0) │  gₑ(1) │   │ gₑ(15) │
//!     ╰────────┴─────-──┴───┴────────╯
//! ```
//!
//! We call this input to the gₑ function, a _byte index_ of the pseudo-random table. The
//! [`ByteIndex`] structure defined in this module represents such an index in the code.
//!
//! By using both the g and the fₖ functions, we can define a new function l which allows to index
//! any byte of the pseudo-random table:
//! ```ascii
//!     l: ⟦0;2¹²⁸ -1⟧ X ⟦0;15⟧ ↦ ⟦0;2⁸ -1⟧
//!     l(aes_index, byte_index) ↦ g(fₖ(aes_index), byte_index)
//! ```
//!
//! In this sense, any member of ⟦0;2¹²⁸ -1⟧ X ⟦0;15⟧ uniquely defines a byte in this pseudo-random
//! table:
//! ```ascii
//!                          e = fₖ(a)
//!     ╔══════════════╦═══════↧══════╦═════╦══════════════╗
//!     ║┏━━━━━━━━━━━━┓║┏━━━━━━━━━━━━┓║     ║┏━━━━━━━━━━━━┓║
//!     ║┃    u128    ┃║┃    u128    ┃║     ║┃    u128    ┃║
//!     ║┣━━┯━━┯━━━┯━━┫║┣━━┯━━┯━━━┯━━┫║ ... ║┣━━┯━━┯━━━┯━━┫║
//!     ║┃u8│u8│...│u8┃║┃u8│u8│...│u8┃║     ║┃u8│u8│...│u8┃║
//!     ║┗━━┷━━┷━━━┷━━┛║┗━━┷↥━┷━━━┷━━┛║     ║┗━━┷━━┷━━━┷━━┛║
//!     ║              ║│    gₑ(b)   │║     ║              ║
//!     ║              ║╰───-────────╯║     ║              ║
//!     ╚══════════════╩══════════════╩═════╩══════════════╝
//! ```
//!
//! We call this input to the l function, a _table index_ of the pseudo-random table. The
//! [`TableIndex`] structure defined in this module represents such an index in the code.
//!
//! Prngs current table index
//! =========================
//!
//! When created, a prng is given an initial _table index_, denoted (a₀, b₀), which identifies the
//! first byte of the table to be outputted by the prng. Then, each time the prng is queried for a
//! new value, the byte corresponding to the current _table index_ is returned, and the current
//! _table index_ is incremented:
//! ```ascii
//!       e = fₖ(a₀)                                                  e = fₖ(a₁)
//!     ╔═════↧═════╦═══════════╦═════╦═══════════╗     ╔═══════════╦═════↧═════╦═════╦═══════════╗
//!     ║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║ ... ║┏━┯━┯━━━┯━┓║     ║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║ ... ║┏━┯━┯━━━┯━┓║
//!     ║┃ │ │...│ ┃║┃ │ │...│ ┃║     ║┃ │ │...│ ┃║     ║┃ │ │...│ ┃║┃ │ │...│ ┃║     ║┃ │ │...│ ┃║
//!     ║┗━┷━┷━━━┷↥┛║┗━┷━┷━━━┷━┛║     ║┗━┷━┷━━━┷━┛║  →  ║┗━┷━┷━━━┷━┛║┗↥┷━┷━━━┷━┛║     ║┗━┷━┷━━━┷━┛║
//!     ║│  gₑ(b₀) │║           ║     ║           ║     ║           ║│  gₑ(b₁) │║     ║           ║
//!     ║╰─────────╯║           ║     ║           ║     ║           ║╰─────────╯║     ║           ║
//!     ╚═══════════╩═══════════╩═════╩═══════════╝     ╚═══════════╩═══════════╩═════╩═══════════╝
//! ```
//!
//! Prng bound
//! ==========
//!
//! When created, a prng is also given a _bound_ (aₘ, bₘ) , that is a table index which it is not
//! allowed to exceed:
//! ```ascii
//!       e = fₖ(a₀)
//!     ╔═════↧═════╦═══════════╦═════╦═══════════╗
//!     ║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║ ... ║┏━┯━┯━━━┯━┓║
//!     ║┃ │ │...│ ┃║┃ │╳│...│╳┃║     ║┃╳│╳│...│╳┃║
//!     ║┗━┷━┷━━━┷↥┛║┗━┷━┷━━━┷━┛║     ║┗━┷━┷━━━┷━┛║ The current byte can be returned.
//!     ║│  gₑ(b₀) │║           ║     ║           ║
//!     ║╰─────────╯║           ║     ║           ║
//!     ╚═══════════╩═══════════╩═════╩═══════════╝
//!
//!                   e = fₖ(aₘ)
//!     ╔═══════════╦═════↧═════╦═════╦═══════════╗
//!     ║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║ ... ║┏━┯━┯━━━┯━┓║
//!     ║┃ │ │...│ ┃║┃ │╳│...│╳┃║     ║┃╳│╳│...│╳┃║ The table index reached the bound,
//!     ║┗━┷━┷━━━┷━┛║┗━┷↥┷━━━┷━┛║     ║┗━┷━┷━━━┷━┛║ the current byte can not be
//!     ║           ║│  gₑ(bₘ) │║     ║           ║ returned.
//!     ║           ║╰─────────╯║     ║           ║
//!     ╚═══════════╩═══════════╩═════╩═══════════╝
//! ```
//!
//! Buffering
//! =========
//!
//! Calling the aes function every time we need to output a single byte would be a huge waste of
//! resources. In practice, we call aes 8 times in a row, for 8 successive values of aes index, and
//! store the results in a buffer. For platforms which have a dedicated aes chip, this allows to
//! fill the unit pipeline and reduces the amortized cost of the aes function.
//!
//! Together with the current table index of the prng, we also store a pointer p (initialized at
//! p₀=b₀) to the current byte in the buffer. If we denote v the lookup function we have :
//! ```ascii
//!                        e = fₖ(a₀)                         Buffer(length=128)
//!     ╔═════╦═══════════╦═════↧═════╦═══════════╦═════╗  ┏━┯━┯━┯━┯━┯━┯━┯━┯━━━┯━┓
//!     ║ ... ║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║ ... ║  ┃▓│▓│▓│▓│▓│▓│▓│▓│...│▓┃
//!     ║     ║┃ │ │...│ ┃║┃▓│▓│...│▓┃║┃▓│▓│...│▓┃║     ║  ┗━┷↥┷━┷━┷━┷━┷━┷━┷━━━┷━┛
//!     ║     ║┗━┷━┷━━━┷━┛║┗━┷↥┷━━━┷━┛║┗━┷━┷━━━┷━┛║     ║  │ v(p₀)               │
//!     ║     ║           ║│  gₑ(b₀) │║           ║     ║  ╰─────────────────────╯
//!     ║     ║           ║╰─────────╯║           ║     ║
//!     ╚═════╩═══════════╩═══════════╩═══════════╩═════╝
//! ```
//!
//! We call this input to the v function, a _buffer pointer_. The `BufferPointer`
//! structure defined in this module represents such a pointer in the code.
//!
//! When the table index is incremented, the buffer pointer is incremented alongside:
//! ```ascii
//!                        e = fₖ(a)                          Buffer(length=128)
//!     ╔═════╦═══════════╦═════↧═════╦═══════════╦═════╗  ┏━┯━┯━┯━┯━┯━┯━┯━┯━━━┯━┓
//!     ║ ... ║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║┏━┯━┯━━━┯━┓║ ... ║  ┃▓│▓│▓│▓│▓│▓│▓│▓│...│▓┃
//!     ║     ║┃ │ │...│ ┃║┃▓│▓│...│▓┃║┃▓│▓│...│▓┃║     ║  ┗━┷━┷↥┷━┷━┷━┷━┷━┷━━━┷━┛
//!     ║     ║┗━┷━┷━━━┷━┛║┗━┷━┷↥━━┷━┛║┗━┷━┷━━━┷━┛║     ║  │   v(p)              │
//!     ║     ║           ║│  gₑ(b)  │║           ║     ║  ╰─────────────────────╯
//!     ║     ║           ║╰─────────╯║           ║     ║
//!     ╚═════╩═══════════╩═══════════╩═══════════╩═════╝
//! ```
//!
//! When the buffer pointer is incremented it is checked against the size of the buffer, and if
//! necessary, a new batch of aes index values is generated.

pub const AES_CALLS_PER_BATCH: usize = 8;
pub const BYTES_PER_AES_CALL: usize = 128 / 8;
pub const BYTES_PER_BATCH: usize = BYTES_PER_AES_CALL * AES_CALLS_PER_BATCH;

/// The number of rounds and round keys of the AES variants.
///
/// A round key is consumed by the initial AddRoundKey step on top of one per round, hence the
/// `+ 1`.
pub(crate) const AES_128_NUM_ROUNDS: usize = 10;
pub(crate) const AES_128_NUM_ROUND_KEYS: usize = AES_128_NUM_ROUNDS + 1;

pub(crate) const AES_256_NUM_ROUNDS: usize = 14;
pub(crate) const AES_256_NUM_ROUND_KEYS: usize = AES_256_NUM_ROUNDS + 1;

#[derive(
    Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize, tfhe_versionable::Versionize,
)]
#[versionize(AesCtrParamsVersions)]
pub struct AesCtrParams {
    pub seed: SeedKind,
    pub first_index: TableIndex,
}

impl From<SeedKind> for AesCtrParams {
    fn from(seed: SeedKind) -> Self {
        Self {
            seed,
            first_index: TableIndex::FIRST,
        }
    }
}

impl From<Seed> for AesCtrParams {
    fn from(seed: Seed) -> Self {
        Self::from(SeedKind::Ctr(seed))
    }
}

impl AesCtrParams {
    /// Returns the bound of the bytes that a generator built from these params can output.
    pub(crate) fn end_bound(&self) -> Bound<TableIndex> {
        match &self.seed {
            SeedKind::Ctr(_)
            | SeedKind::Xof {
                aes: AesVariant::Aes128,
                ..
            } => Bound::Unbounded,
            SeedKind::Xof {
                aes: AesVariant::Aes256,
                ..
            } => Bound::Excluded(XOF_AES256_END),
        }
    }

    /// Returns the number of bytes that a generator built from these params can output.
    ///
    /// Returns `None` if `first_index` is not a valid table index, which can happen for params
    /// that were deserialized from untrusted data.
    ///
    /// Note that `ByteCount` uses the `u128` datatype to store the byte count, so the result
    /// saturates at 2¹²⁸ - 1.
    pub fn remaining_bytes(&self) -> Option<ByteCount> {
        if self.first_index.byte_index.0 >= BYTES_PER_AES_CALL {
            return None;
        }

        let state = states::State::new(self.first_index, self.end_bound(), AesIndex(0));
        Some(state.remaining_bytes())
    }
}

/// A module containing structures to manage table indices.
mod index;

pub use index::*;

/// A module containing structures to manage table indices and buffer pointers together properly.
mod states;

/// A module containing an abstraction for aes block ciphers.
mod block_cipher;
pub use block_cipher::*;

/// A module containing a generic implementation of a random generator.
mod generic;
pub use generic::*;

/// A module extending `generic` to the `rayon` paradigm.
#[cfg(feature = "parallel")]
mod parallel;

use crate::generators::backward_compatibility::AesCtrParamsVersions;
use crate::generators::ByteCount;
use crate::seeders::{AesVariant, Seed, SeedKind, XofSeed};
#[cfg(feature = "parallel")]
pub use parallel::*;
use std::ops::Bound;

pub(crate) fn xof_init_128(seed: XofSeed) -> (Aes128Key, AesIndex) {
    let init_key = Aes128Key(0);
    let mut aes = crate::generators::default::DefaultAes128BlockCipher::new(init_key);

    let blocks = seed
        .iter_u128_blocks()
        .chain(std::iter::once(seed.bit_len().to_le()));

    let mut prev_c = 0;
    let mut c = 0;
    for mi in blocks {
        prev_c = c;
        c = u128::from_ne_bytes(aes.generate_next(prev_c ^ mi));
    }

    let init = AesIndex(prev_c.to_le());
    let key = Aes128Key(c);

    (key, init)
}

/// Exclusive end of the stream of a generator initialized by [`xof_init_256`].
///
/// XOF.Next of the Threshold FHE specification aborts once IV_XOF reaches 2⁶⁴, so at most 2⁶⁴
/// AES blocks are produced.
///
/// As [`xof_init_256`] starts the counter at 0,
/// this is the table index of the first byte of the AES block 2⁶⁴.
pub(crate) const XOF_AES256_END: TableIndex = TableIndex {
    aes_index: AesIndex(1 << 64),
    byte_index: ByteIndex(0),
};

/// Implements the AES branch of XOF.Init from the Threshold FHE specification.
///
/// Returns the derived key k_XOF and the starting value of the counter IV_XOF.
pub(crate) fn xof_init_256(seed: XofSeed) -> (Aes256Key, AesIndex) {
    use crate::generators::default::DefaultAes256BlockCipher;

    let k0 = Aes256Key::new([0; 32]);
    let mut aes_k0 = DefaultAes256BlockCipher::new(k0);
    let k1 = Aes256Key::new([0x55; 32]); // alternating bits: 01010101..
    let mut aes_k1 = DefaultAes256BlockCipher::new(k1);

    let blocks = seed
        .iter_u128_blocks()
        .chain(std::iter::once(seed.bit_len().to_le()));

    let mut c = 0u128;
    let mut cprime = u128::from_ne_bytes({
        let mut bytes = [0u8; BYTES_PER_AES_CALL];
        bytes[0] = 0xFF;
        bytes
    });
    for m in blocks {
        c = u128::from_ne_bytes(aes_k0.generate_next(c ^ m));
        cprime = u128::from_ne_bytes(aes_k1.generate_next(cprime ^ m));
    }

    let mut key_bytes = [0u8; 32];
    key_bytes[0..16].copy_from_slice(&c.to_ne_bytes());
    key_bytes[16..32].copy_from_slice(&cprime.to_ne_bytes());

    // Unlike the Aes-128 derivation, the spec sets IV_XOF to 0
    (Aes256Key(key_bytes), AesIndex(0))
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::seeders::XofSeed;

    fn test_seed() -> XofSeed {
        let seed = vec![
            0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23,
            24, 25, 26, 27, 28, 29, 30, 31,
        ];
        XofSeed::new(seed, *b"abcdefgh")
    }

    /// Test to check derivation for xof 128
    ///
    /// Used to make sure we don't break in the future, and test endianness
    #[test]
    fn test_xof_init_128_derivation() {
        const EXPECTED_KEY_128: [u8; 16] = [
            31, 43, 4, 245, 108, 168, 132, 230, 49, 45, 236, 153, 71, 99, 212, 58,
        ];
        const EXPECTED_INDEX_128: AesIndex = AesIndex(305232202111659158002259122110945421086);

        let (key, index) = xof_init_128(test_seed());

        assert_eq!(key.0.to_ne_bytes(), EXPECTED_KEY_128);
        assert_eq!(index, EXPECTED_INDEX_128);
    }

    /// Test to check derivation for xof 256
    ///
    /// Used to make sure we don't break in the future, and test endianness
    #[test]
    fn test_xof_init_256_derivation() {
        const EXPECTED_KEY_256: [u8; 32] = [
            25, 215, 155, 238, 176, 206, 173, 38, 49, 36, 31, 188, 219, 58, 218, 17, 41, 137, 73,
            55, 169, 179, 217, 81, 181, 211, 104, 38, 22, 247, 17, 16,
        ];

        let (key, index) = xof_init_256(test_seed());
        assert_eq!(key.0, EXPECTED_KEY_256);
        // Fixed at 0 by the spec, see the comment in `xof_init_256`.
        assert_eq!(index.0, 0);
        // The two halves come from differently keyed and differently seeded chains, so they must
        // not coincide. Guards against both chains accidentally sharing a cipher or an init value.
        assert_ne!(key.0[..16], key.0[16..]);
    }

    /// The spec's XOF.Next aborts once IV_XOF reaches 2⁶⁴, the Aes-256 xof generator must stop
    #[test]
    fn test_xof_aes256_generator_is_bounded() {
        use crate::generators::{DefaultRandomGenerator, RandomGenerator};

        let seed = SeedKind::xof_aes256(test_seed());

        let rng = DefaultRandomGenerator::new(seed.clone());
        assert_eq!(
            rng.remaining_bytes().0,
            (1u128 << 64) * BYTES_PER_AES_CALL as u128
        );

        // Start on the last byte of the last allowed block: one byte, then nothing.
        let mut rng = DefaultRandomGenerator::new(AesCtrParams {
            seed,
            first_index: XOF_AES256_END.decremented(),
        });
        assert_eq!(rng.remaining_bytes().0, 1);
        assert!(rng.next().is_some());
        assert!(rng.next().is_none());
    }

    /// The remaining bytes computed from the params must match the ones of a generator built from
    /// them, and invalid table indices must be rejected
    #[test]
    fn test_params_remaining_bytes() {
        use crate::generators::{DefaultRandomGenerator, RandomGenerator};

        let seeds = [
            SeedKind::Ctr(Seed(0)),
            SeedKind::xof_aes128(test_seed()),
            SeedKind::xof_aes256(test_seed()),
        ];

        for seed in seeds {
            let last = match seed {
                SeedKind::Xof {
                    aes: AesVariant::Aes256,
                    ..
                } => {
                    // Starting after the bound leaves nothing to generate
                    let params = AesCtrParams {
                        seed: seed.clone(),
                        first_index: XOF_AES256_END,
                    };
                    assert_eq!(params.remaining_bytes(), Some(ByteCount(0)));

                    XOF_AES256_END.decremented()
                }
                _ => TableIndex::LAST,
            };

            for first_index in [TableIndex::FIRST, TableIndex::SECOND, last] {
                let params = AesCtrParams {
                    seed: seed.clone(),
                    first_index,
                };
                let rng = DefaultRandomGenerator::new(params.clone());
                assert_eq!(params.remaining_bytes(), Some(rng.remaining_bytes()));
            }

            let params = AesCtrParams {
                seed,
                first_index: TableIndex {
                    aes_index: AesIndex(0),
                    byte_index: ByteIndex(BYTES_PER_AES_CALL),
                },
            };
            assert_eq!(params.remaining_bytes(), None);
        }
    }
}
