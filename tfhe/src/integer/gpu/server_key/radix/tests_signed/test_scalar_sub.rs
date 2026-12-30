use crate::integer::gpu::ciphertext::CudaSignedRadixCiphertext;
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_signed::test_scalar_sub::{
    default_overflowing_scalar_sub_test, narrow_scalar_left_scalar_sub_test,
    narrow_scalar_overflowing_scalar_sub_test, narrow_scalar_scalar_sub_test,
    signed_default_left_scalar_sub_test, signed_default_scalar_sub_test,
    signed_unchecked_scalar_sub_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_signed_unchecked_scalar_sub);
create_gpu_parameterized_test!(integer_signed_default_scalar_sub);
create_gpu_parameterized_test!(integer_signed_default_scalar_sub_i8);
create_gpu_parameterized_test!(integer_signed_overflowing_scalar_sub);
create_gpu_parameterized_test!(integer_signed_overflowing_scalar_sub_i8);
create_gpu_parameterized_test!(integer_signed_default_left_scalar_sub);
create_gpu_parameterized_test!(integer_signed_default_left_scalar_sub_i8);

fn integer_signed_unchecked_scalar_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_sub);
    signed_unchecked_scalar_sub_test(param, executor);
}

fn integer_signed_default_scalar_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_sub);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_scalar_sub_test(&ctx, executor);
}

fn integer_signed_default_scalar_sub_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::scalar_sub::<i8, CudaSignedRadixCiphertext>);
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_scalar_sub_test(&ctx, executor);
}

fn integer_signed_overflowing_scalar_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::signed_overflowing_scalar_sub);
    executor.setup_with_client_key(ctx.client_key());
    default_overflowing_scalar_sub_test(&ctx, executor);
}

fn integer_signed_overflowing_scalar_sub_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::signed_overflowing_scalar_sub::<i8>);
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_overflowing_scalar_sub_test(&ctx, executor);
}

fn integer_signed_default_left_scalar_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::left_scalar_sub::<i64, CudaSignedRadixCiphertext>);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_left_scalar_sub_test(&ctx, executor);
}

fn integer_signed_default_left_scalar_sub_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::left_scalar_sub::<i8, CudaSignedRadixCiphertext>);
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_left_scalar_sub_test(&ctx, executor);
}
