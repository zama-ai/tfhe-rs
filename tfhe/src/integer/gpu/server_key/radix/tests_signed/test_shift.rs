use crate::core_crypto::gpu::CudaStreams;
use crate::integer::gpu::ciphertext::{CudaSignedRadixCiphertext, CudaUnsignedRadixCiphertext};
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_signed::test_shift::{
    signed_default_left_shift_test, signed_default_right_shift_test,
    signed_legacy_overshift_amount_reduction_test, signed_unchecked_left_shift_test,
    signed_unchecked_right_shift_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

// 2_2 goes through the block-level barrel shifter, 3_3 through the bit-level
// one, so both paths of the CUDA backend are covered.
create_gpu_parameterized_test!(integer_signed_unchecked_left_shift {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
    TEST_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});
create_gpu_parameterized_test!(integer_signed_unchecked_right_shift {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
    TEST_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});
create_gpu_parameterized_test!(integer_signed_default_left_shift {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
    TEST_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});
create_gpu_parameterized_test!(integer_signed_default_right_shift {
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_3_CARRY_3_KS_PBS_GAUSSIAN_2M128,
    TEST_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
});
create_gpu_parameterized_test!(integer_signed_default_legacy_shift);

fn integer_signed_unchecked_right_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_right_shift);
    signed_unchecked_right_shift_test(param, executor);
}

fn integer_signed_default_right_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::right_shift);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_right_shift_test(&ctx, executor);
}

fn integer_signed_unchecked_left_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_left_shift);
    signed_unchecked_left_shift_test(param, executor);
}

fn integer_signed_default_left_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::left_shift);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_left_shift_test(&ctx, executor);
}

fn integer_signed_default_legacy_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let left_shift =
        GpuFunctionExecutor::new(&|sks: &CudaServerKey,
                                   ct: &CudaSignedRadixCiphertext,
                                   amount: &CudaUnsignedRadixCiphertext,
                                   streams: &CudaStreams| {
            sks.legacy_shift().left_shift(ct, amount, streams)
        });
    let right_shift =
        GpuFunctionExecutor::new(&|sks: &CudaServerKey,
                                   ct: &CudaSignedRadixCiphertext,
                                   amount: &CudaUnsignedRadixCiphertext,
                                   streams: &CudaStreams| {
            sks.legacy_shift().right_shift(ct, amount, streams)
        });
    signed_legacy_overshift_amount_reduction_test(param, left_shift, right_shift);
}
