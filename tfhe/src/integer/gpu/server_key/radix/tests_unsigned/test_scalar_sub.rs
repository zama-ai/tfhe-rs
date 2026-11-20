use crate::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::unchecked_scalar_sub_test;
use crate::integer::server_key::radix_parallel::tests_unsigned::test_scalar_sub::{
    default_left_scalar_sub_test, default_scalar_sub_test, narrow_scalar_left_scalar_sub_test,
    narrow_scalar_scalar_sub_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_unchecked_scalar_sub);
create_gpu_parameterized_test!(integer_scalar_sub);
create_gpu_parameterized_test!(integer_scalar_sub_u8);
create_gpu_parameterized_test!(integer_default_left_scalar_sub);
create_gpu_parameterized_test!(integer_default_left_scalar_sub_u8);

fn integer_unchecked_scalar_sub<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_sub);
    unchecked_scalar_sub_test(param, executor);
}

fn integer_scalar_sub<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_sub);
    executor.setup_with_client_key(ctx.client_key());
    default_scalar_sub_test(&ctx, executor);
}

fn integer_scalar_sub_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor =
        GpuFunctionExecutor::new(&CudaServerKey::scalar_sub::<u8, CudaUnsignedRadixCiphertext>);
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_scalar_sub_test(&ctx, executor);
}

fn integer_default_left_scalar_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(
        &CudaServerKey::left_scalar_sub::<u64, CudaUnsignedRadixCiphertext>,
    );
    executor.setup_with_client_key(ctx.client_key());
    default_left_scalar_sub_test(&ctx, executor);
}

fn integer_default_left_scalar_sub_u8<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(
        &CudaServerKey::left_scalar_sub::<u8, CudaUnsignedRadixCiphertext>,
    );
    executor.setup_with_client_key(ctx.client_key());
    narrow_scalar_left_scalar_sub_test(&ctx, executor);
}
