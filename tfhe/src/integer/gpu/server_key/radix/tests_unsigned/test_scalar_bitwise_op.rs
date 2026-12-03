use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::test_harness::TestContext;
use crate::integer::server_key::radix_parallel::tests_unsigned::test_scalar_bitwise_op::{
    default_scalar_bitand_test, default_scalar_bitor_test, default_scalar_bitxor_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_default_scalar_bitand);
create_gpu_parameterized_test!(integer_default_scalar_bitor);
create_gpu_parameterized_test!(integer_default_scalar_bitxor);

fn integer_default_scalar_bitand<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitand);
    executor.setup_with_client_key(ctx.client_key());
    default_scalar_bitand_test(&ctx, executor);
}

fn integer_default_scalar_bitor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitor);
    executor.setup_with_client_key(ctx.client_key());
    default_scalar_bitor_test(&ctx, executor);
}

fn integer_default_scalar_bitxor<P>(param: P)
where
    P: Into<TestParameters> + Copy,
{
    let ctx = TestContext::from_env(param);
    let mut executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitxor);
    executor.setup_with_client_key(ctx.client_key());
    default_scalar_bitxor_test(&ctx, executor);
}
