use super::legacy_default_tests::{
    legacy_signed_default_overflowing_scalar_add_test,
    legacy_signed_default_scalar_op_narrow_scalar_test,
};
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::tests_signed::signed_add_under_modulus;
use crate::integer::server_key::radix_parallel::tests_signed::test_scalar_add::{
    signed_default_scalar_add_test, signed_unchecked_scalar_add_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_signed_unchecked_scalar_add);
create_gpu_parameterized_test!(integer_signed_scalar_add);
create_gpu_parameterized_test!(integer_signed_overflowing_scalar_add);
create_gpu_parameterized_test!(integer_signed_default_scalar_add_narrow_scalar);

fn integer_signed_unchecked_scalar_add<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_add);
    signed_unchecked_scalar_add_test(param, executor);
}

fn integer_signed_scalar_add<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_add);
    signed_default_scalar_add_test(param, executor);
}

fn integer_signed_overflowing_scalar_add<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::signed_overflowing_scalar_add);
    legacy_signed_default_overflowing_scalar_add_test(param, executor);
}

fn integer_signed_default_scalar_add_narrow_scalar<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_add);
    legacy_signed_default_scalar_op_narrow_scalar_test(param, executor, signed_add_under_modulus);
}
