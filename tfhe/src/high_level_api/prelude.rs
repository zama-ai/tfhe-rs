//! The purpose of this module is to make it easier to have the most commonly needed
//! traits of this crate.
//!
//! It is meant to be glob imported:
//! ```
//! # #[allow(unused_imports)]
//! use tfhe::prelude::*;
//! ```
pub use crate::high_level_api::traits::{
    BitSlice, CiphertextList, DivRem, FheDecrypt, FheEncrypt, FheEq, FheKeyswitch, FheMax, FheMin,
    FheOrd, FheSliceDotProduct, FheTrivialEncrypt, FheTryEncrypt, FheTryTrivialEncrypt, FheWait,
    Flip, FusedMulScalarDiv, FusedScalarMulScalarDiv, IfThenElse, IfThenZero, LegacyShift,
    OverflowingAdd, OverflowingMul, OverflowingNeg, OverflowingSub, ReRandomize, RotateLeft,
    RotateLeftAssign, RotateRight, RotateRightAssign, ScalarIfThenElse, SquashNoise, Tagged,
};
#[cfg(feature = "hpu")]
pub use crate::high_level_api::traits::{FheHpu, HpuHandle};

pub use crate::core_crypto::prelude::{CastFrom, CastInto};
pub use tfhe_safe_serialize::ParameterSetConformant;

#[cfg(feature = "gpu")]
pub use crate::high_level_api::gpu_utils::*;
#[cfg(feature = "strings")]
pub use crate::high_level_api::strings::traits::*;
#[cfg(feature = "gpu")]
pub use crate::high_level_api::traits::{
    AddSizeOnGpu, BitAndSizeOnGpu, BitNotSizeOnGpu, BitOrSizeOnGpu, BitXorSizeOnGpu,
    CastIntoSizeOnGpu, DivRemSizeOnGpu, DivSizeOnGpu, FheEqSizeOnGpu, FheMaxSizeOnGpu,
    FheMinSizeOnGpu, FheOrdSizeOnGpu, IfThenElseSizeOnGpu, LegacyLeftShiftSizeOnGpu,
    LegacyRightShiftSizeOnGpu, MulSizeOnGpu, NegSizeOnGpu, RemSizeOnGpu, RerandSizeOnGpu,
    RotateLeftSizeOnGpu, RotateRightSizeOnGpu, ShlSizeOnGpu, ShrSizeOnGpu, SizeOnGpu,
    SquashNoiseSizeOnGpu, SubSizeOnGpu,
};
