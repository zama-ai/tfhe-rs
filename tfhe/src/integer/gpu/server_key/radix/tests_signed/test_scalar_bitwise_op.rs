use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::server_key::radix_parallel::tests_signed::signed_default_scalar_op_narrow_scalar_test;
use crate::integer::server_key::radix_parallel::tests_signed::test_scalar_bitwise_op::{
    signed_default_scalar_bitand_test, signed_default_scalar_bitor_test,
    signed_default_scalar_bitxor_test,
};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_signed_default_scalar_bitand);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitor);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitxor);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitand_narrow_scalar);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitor_narrow_scalar);
create_gpu_parameterized_test!(integer_signed_default_scalar_bitxor_narrow_scalar);

fn integer_signed_default_scalar_bitand<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitand);
    signed_default_scalar_bitand_test(param, executor);
}

fn integer_signed_default_scalar_bitor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitor);
    signed_default_scalar_bitor_test(param, executor);
}

fn integer_signed_default_scalar_bitxor<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitxor);
    signed_default_scalar_bitxor_test(param, executor);
}

fn integer_signed_default_scalar_bitand_narrow_scalar<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitand);
    signed_default_scalar_op_narrow_scalar_test(param, executor, |lhs, rhs, _| lhs & rhs);
}

fn integer_signed_default_scalar_bitor_narrow_scalar<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitor);
    signed_default_scalar_op_narrow_scalar_test(param, executor, |lhs, rhs, _| lhs | rhs);
}

fn integer_signed_default_scalar_bitxor_narrow_scalar<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::scalar_bitxor);
    signed_default_scalar_op_narrow_scalar_test(param, executor, |lhs, rhs, _| lhs ^ rhs);
}
