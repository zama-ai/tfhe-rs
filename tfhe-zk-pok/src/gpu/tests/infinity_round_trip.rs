//! Tests of the conversion of the point at infinity O to and from the zk-cuda-backend types.
//!
//! The GPU MSM with O in the bases is tested by the CPU MSM tests in `curve_api/msm.rs`.

use crate::curve_api::bls12_446::{G1Affine, G2Affine, G1, G2};
use crate::curve_api::CurveGroupOps;
use crate::gpu::{g1_affine_from_cuda, g1_affine_to_cuda, g2_affine_from_cuda, g2_affine_to_cuda};

#[test]
fn test_g1_gpu_infinity_round_trip() {
    let infinity = G1::ZERO.normalize();
    let cuda_infinity = g1_affine_to_cuda(&infinity);
    assert!(cuda_infinity.is_infinity());
    let infinity_again: G1Affine = g1_affine_from_cuda(&cuda_infinity);
    assert_eq!(infinity_again, infinity);
    assert_eq!(G1::projective(infinity_again), G1::ZERO);
}

#[test]
fn test_g2_gpu_infinity_round_trip() {
    let infinity = G2::ZERO.normalize();
    let cuda_infinity = g2_affine_to_cuda(&infinity);
    assert!(cuda_infinity.is_infinity());
    let infinity_again: G2Affine = g2_affine_from_cuda(&cuda_infinity);
    assert_eq!(infinity_again, infinity);
    assert_eq!(G2::projective(infinity_again), G2::ZERO);
}
