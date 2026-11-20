use crate::core_crypto::gpu::get_number_of_gpus;
use crate::integer::gpu::server_key::radix::tests_signed::GpuMultiDeviceFunctionExecutor;
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::unchecked_sub_test;
use crate::integer::server_key::radix_parallel::tests_unsigned::test_sub::{
    default_overflowing_sub_test, default_sub_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_unchecked_sub);
create_gpu_parameterized_test!(integer_sub);
create_gpu_parameterized_test!(multi_device_integer_sub);
create_gpu_parameterized_test!(integer_default_overflowing_sub);
create_gpu_parameterized_test!(multi_device_integer_default_overflowing_sub);

fn integer_unchecked_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_sub);
    unchecked_sub_test(param, executor);
}

fn integer_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::sub);
    executor.setup_with_client_key(ctx.client_key());
    default_sub_test(&ctx, executor);
}

fn multi_device_integer_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    if get_number_of_gpus() > 1 {
        let ctx = TestContext::from_env(param);
        let mut executor = GpuMultiDeviceFunctionExecutor::new(&CudaServerKey::sub);
        executor.setup_with_client_key(ctx.client_key());
        default_sub_test(&ctx, executor);
    }
}

fn integer_default_overflowing_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::unsigned_overflowing_sub);
    executor.setup_with_client_key(ctx.client_key());
    default_overflowing_sub_test(&ctx, executor);
}

fn multi_device_integer_default_overflowing_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    if get_number_of_gpus() > 1 {
        let ctx = TestContext::from_env(param);
        let mut executor =
            GpuMultiDeviceFunctionExecutor::new(&CudaServerKey::unsigned_overflowing_sub);
        executor.setup_with_client_key(ctx.client_key());
        default_overflowing_sub_test(&ctx, executor);
    }
}
