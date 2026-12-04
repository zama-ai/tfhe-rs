use crate::integer::gpu::ciphertext::CudaSignedRadixCiphertext;
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_signed::test_scalar_bitwise_op::{
    narrow_scalar_bitand_test, narrow_scalar_bitor_test, narrow_scalar_bitxor_test,
    signed_default_scalar_bitand_test, signed_default_scalar_bitor_test,
    signed_default_scalar_bitxor_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_signed_default_scalar_bitand);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitor);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitxor);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitand_narrow_i8);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitor_narrow_i8);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitxor_narrow_i8);

fn integer_signed_default_scalar_bitand<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitand);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_scalar_bitand_test(&ctx, executor);
}

fn integer_signed_default_scalar_bitor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitor);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_scalar_bitor_test(&ctx, executor);
}

fn integer_signed_default_scalar_bitxor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitxor);
    executor.setup_with_client_key(ctx.client_key());
    signed_default_scalar_bitxor_test(&ctx, executor);
}

fn integer_signed_default_scalar_bitand_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::scalar_bitand::<i8, CudaSignedRadixCiphertext>);
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_bitand_test(&ctx, executor);
}

fn integer_signed_default_scalar_bitor_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::scalar_bitor::<i8, CudaSignedRadixCiphertext>);
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_bitor_test(&ctx, executor);
}

fn integer_signed_default_scalar_bitxor_narrow_i8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::scalar_bitxor::<i8, CudaSignedRadixCiphertext>);
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_bitxor_test(&ctx, executor);
}
