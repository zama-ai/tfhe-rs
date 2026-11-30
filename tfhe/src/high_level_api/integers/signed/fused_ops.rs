use crate::high_level_api::integers::unsigned::fused_ops::impl_fused_mul_divs;
use crate::integer::bigint::{I1024, I2048, I256, I512};

// Standard types (always available)
//
// (NarrowFhe, WideFhe, NarrowScalar, WideScalar)
//
// Types without at least double-width FheInt (FheInt2048) are not supported.
impl_fused_mul_divs!(
    (super::FheInt2, super::FheInt16, i8, i16),
    (super::FheInt4, super::FheInt16, i8, i16),
    (super::FheInt6, super::FheInt16, i8, i16),
    (super::FheInt8, super::FheInt16, i8, i16),
    (super::FheInt10, super::FheInt32, i16, i32),
    (super::FheInt12, super::FheInt32, i16, i32),
    (super::FheInt14, super::FheInt32, i16, i32),
    (super::FheInt16, super::FheInt32, i16, i32),
    (super::FheInt32, super::FheInt64, i32, i64),
    (super::FheInt64, super::FheInt128, i64, i128),
    (super::FheInt128, super::FheInt256, i128, I256),
    (super::FheInt160, super::FheInt512, I256, I512),
    (super::FheInt256, super::FheInt512, I256, I512),
    (super::FheInt512, super::FheInt1024, I512, I1024),
    (super::FheInt1024, super::FheInt2048, I1024, I2048),
);
