use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_cases_unsigned::{
    unchecked_scalar_left_shift_test, unchecked_scalar_right_shift_test,
};
use crate::integer::server_key::radix_parallel::tests_unsigned::test_scalar_shift::{
    default_scalar_left_shift_test, default_scalar_right_shift_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_unchecked_scalar_left_shift);
create_gpu_parameterized_test!(integer_unchecked_scalar_right_shift);
create_gpu_parameterized_test!(integer_scalar_left_shift);
create_gpu_parameterized_test!(integer_scalar_right_shift);

fn integer_unchecked_scalar_right_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_right_shift);
    unchecked_scalar_right_shift_test(param, executor);
}

fn integer_scalar_right_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_right_shift);
    executor.setup_with_client_key(ctx.client_key());
    default_scalar_right_shift_test(&ctx, executor);
}

fn integer_unchecked_scalar_left_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_left_shift);
    unchecked_scalar_left_shift_test(param, executor);
}

fn integer_scalar_left_shift<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_left_shift);
    executor.setup_with_client_key(ctx.client_key());
    default_scalar_left_shift_test(&ctx, executor);
}
