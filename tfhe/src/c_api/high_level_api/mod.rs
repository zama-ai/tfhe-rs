pub mod booleans;
mod compact_list;
pub mod compressed_ciphertext_list;
pub mod config;
pub mod i1024;
pub mod i128;
pub mod i2048;
pub mod i256;
pub mod i512;
pub mod integers;
pub mod keys;
mod threading;
pub mod u1024;
pub mod u128;
pub mod u2048;
pub mod u256;
pub mod u512;
mod utils;
#[cfg(feature = "zk-pok")]
mod zk;

#[derive(Copy, Clone, PartialEq, Eq, Debug)]
#[repr(C)]
#[allow(non_camel_case_types)]
#[cfg_attr(test, derive(strum::EnumIter))]
pub enum FheTypes {
    Type_FheBool = 0,

    Type_FheUint4 = 1,
    Type_FheUint8 = 2,
    Type_FheUint16 = 3,
    Type_FheUint32 = 4,
    Type_FheUint64 = 5,
    Type_FheUint128 = 6,
    Type_FheUint160 = 7,
    Type_FheUint256 = 8,
    Type_FheUint512 = 9,
    Type_FheUint1024 = 10,
    Type_FheUint2048 = 11,

    Type_FheInt4 = 18,
    Type_FheInt8 = 20,
    Type_FheInt16 = 24,
    Type_FheInt32 = 25,
    Type_FheInt64 = 26,
    Type_FheInt128 = 27,
    Type_FheInt160 = 28,
    Type_FheInt256 = 29,

    Type_FheAsciiString = 30,

    Type_FheInt512 = 31,
    Type_FheInt1024 = 32,
    Type_FheInt2048 = 33,
    // Discriminants must match the ones of `crate::FheTypes`
}

impl From<crate::FheTypes> for FheTypes {
    fn from(value: crate::FheTypes) -> Self {
        match value {
            crate::FheTypes::Bool => Self::Type_FheBool,
            crate::FheTypes::Uint4 => Self::Type_FheUint4,
            crate::FheTypes::Uint8 => Self::Type_FheUint8,
            crate::FheTypes::Uint16 => Self::Type_FheUint16,
            crate::FheTypes::Uint32 => Self::Type_FheUint32,
            crate::FheTypes::Uint64 => Self::Type_FheUint64,
            crate::FheTypes::Uint128 => Self::Type_FheUint128,
            crate::FheTypes::Uint160 => Self::Type_FheUint160,
            crate::FheTypes::Uint256 => Self::Type_FheUint256,
            crate::FheTypes::Uint512 => Self::Type_FheUint512,
            crate::FheTypes::Uint1024 => Self::Type_FheUint1024,
            crate::FheTypes::Uint2048 => Self::Type_FheUint2048,
            crate::FheTypes::Int4 => Self::Type_FheInt4,
            crate::FheTypes::Int8 => Self::Type_FheInt8,
            crate::FheTypes::Int16 => Self::Type_FheInt16,
            crate::FheTypes::Int32 => Self::Type_FheInt32,
            crate::FheTypes::Int64 => Self::Type_FheInt64,
            crate::FheTypes::Int128 => Self::Type_FheInt128,
            crate::FheTypes::Int160 => Self::Type_FheInt160,
            crate::FheTypes::Int256 => Self::Type_FheInt256,
            crate::FheTypes::AsciiString => Self::Type_FheAsciiString,
            crate::FheTypes::Int512 => Self::Type_FheInt512,
            crate::FheTypes::Int1024 => Self::Type_FheInt1024,
            crate::FheTypes::Int2048 => Self::Type_FheInt2048,
        }
    }
}

#[test]
fn fhe_types_enum_to_int_compatible() {
    use strum::IntoEnumIterator;

    for rust_value in crate::FheTypes::iter() {
        let c_value = FheTypes::from(rust_value);

        assert_eq!(rust_value as i32, c_value as i32)
    }

    for c_value in FheTypes::iter() {
        let rust_value = crate::FheTypes::from_repr(c_value as i32)
            .unwrap_or_else(|| panic!("{c_value:?} has no hlapi counterpart"));

        assert_eq!(FheTypes::from(rust_value), c_value);
    }
}
