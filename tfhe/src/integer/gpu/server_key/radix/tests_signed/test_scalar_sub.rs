use super::legacy_default_tests::{
    legacy_signed_default_overflowing_scalar_sub_test,
    legacy_signed_default_scalar_op_narrow_scalar_test,
};
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::tests_signed::signed_sub_under_modulus;
use crate::integer::server_key::radix_parallel::tests_signed::test_scalar_sub::signed_unchecked_scalar_sub_test;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_signed_unchecked_scalar_sub);
create_gpu_parameterized_test!(integer_signed_overflowing_scalar_sub);
create_gpu_parameterized_test!(integer_signed_default_scalar_sub_narrow_scalar);

fn integer_signed_unchecked_scalar_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::unchecked_scalar_sub);
    signed_unchecked_scalar_sub_test(param, executor);
}

fn integer_signed_overflowing_scalar_sub<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::signed_overflowing_scalar_sub);
    legacy_signed_default_overflowing_scalar_sub_test(param, executor);
}

fn integer_signed_default_scalar_sub_narrow_scalar<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_sub);
    legacy_signed_default_scalar_op_narrow_scalar_test(param, executor, signed_sub_under_modulus);
}
