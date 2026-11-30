pub use base::{FheUint, FheUintId};

expand_pub_use_fhe_type!(
    pub use static_{
        FheUint2, FheUint4, FheUint6, FheUint8, FheUint10, FheUint12, FheUint14, FheUint16,
        FheUint32, FheUint64, FheUint128, FheUint160, FheUint256, FheUint512, FheUint1024,
        FheUint2048,
    };
);

pub use compressed::CompressedFheUint;
pub use squashed_noise::SquashedNoiseFheUint;

pub(in crate::high_level_api) use compressed::CompressedRadixCiphertext;
pub(in crate::high_level_api) use inner::{RadixCiphertext, SerializableRadixCiphertext};
pub(in crate::high_level_api) use squashed_noise::{
    InnerSquashedNoiseRadixCiphertext, SerializableInnerSquashedNoiseRadixCiphertext,
};

mod base;
mod compressed;
mod squashed_noise;
mod static_;

mod encrypt;
pub(in crate::high_level_api) mod fused_ops;
mod inner;
mod ops;
mod overflowing_ops;
pub(crate) mod scalar_ops;
#[cfg(test)]
pub(crate) mod tests;
