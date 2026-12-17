use crate::core_crypto::gpu::CudaStreams;
use crate::integer::gpu::ciphertext::CudaSignedRadixCiphertext;
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_signed::test_scalar_shift::{
    signed_default_scalar_left_shift_test, signed_default_scalar_right_shift_test,
    signed_legacy_scalar_overshift_amount_reduction_test, signed_unchecked_scalar_left_shift_test,
    signed_unchecked_scalar_right_shift_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_signed_unchecked_scalar_left_shift);
create_gpu_parameterized_test!(integer_signed_scalar_left_shift);
create_gpu_parameterized_test!(integer_signed_unchecked_scalar_right_shift);
create_gpu_parameterized_test!(integer_signed_scalar_right_shift);
create_gpu_parameterized_test!(integer_signed_legacy_scalar_shift);

fn integer_signed_unchecked_scalar_left_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_left_shift);
    signed_unchecked_scalar_left_shift_test(param, executor);
}

fn integer_signed_scalar_left_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_left_shift);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_scalar_left_shift_test(&ctx, executor);
}

fn integer_signed_unchecked_scalar_right_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_right_shift);
    signed_unchecked_scalar_right_shift_test(param, executor);
}

fn integer_signed_scalar_right_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_right_shift);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_scalar_right_shift_test(&ctx, executor);
}

fn integer_signed_legacy_scalar_shift<P>(param: P)
where
    P: Into<TestParameters>,
{
    let left_shift =
        GpuFunctionExecutor::new(&|sks: &CudaServerKey,
                                   ct: &CudaSignedRadixCiphertext,
                                   amount: u128,
                                   streams: &CudaStreams| {
            sks.legacy_shift().scalar_left_shift(ct, amount, streams)
        });
    let right_shift =
        GpuFunctionExecutor::new(&|sks: &CudaServerKey,
                                   ct: &CudaSignedRadixCiphertext,
                                   amount: u128,
                                   streams: &CudaStreams| {
            sks.legacy_shift().scalar_right_shift(ct, amount, streams)
        });
    signed_legacy_scalar_overshift_amount_reduction_test(param, left_shift, right_shift);
}
