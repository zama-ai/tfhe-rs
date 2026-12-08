use super::legacy_default_tests::{
    legacy_signed_default_checked_ilog2_test, legacy_signed_default_ilog2_test,
    legacy_signed_default_leading_ones_test, legacy_signed_default_leading_zeros_test,
    legacy_signed_default_trailing_ones_test, legacy_signed_default_trailing_zeros_test,
};
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;

create_gpu_parameterized_test!(integer_signed_default_trailing_zeros);
create_gpu_parameterized_test!(integer_signed_default_trailing_ones);
create_gpu_parameterized_test!(integer_signed_default_leading_zeros);
create_gpu_parameterized_test!(integer_signed_default_leading_ones);
create_gpu_parameterized_test!(integer_signed_default_ilog2);
create_gpu_parameterized_test!(integer_signed_default_checked_ilog2);

fn integer_signed_default_trailing_zeros<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::trailing_zeros);
    legacy_signed_default_trailing_zeros_test(param, executor);
}

fn integer_signed_default_trailing_ones<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::trailing_ones);
    legacy_signed_default_trailing_ones_test(param, executor);
}

fn integer_signed_default_leading_zeros<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::leading_zeros);
    legacy_signed_default_leading_zeros_test(param, executor);
}

fn integer_signed_default_leading_ones<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::leading_ones);
    legacy_signed_default_leading_ones_test(param, executor);
}

fn integer_signed_default_ilog2<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::ilog2);
    legacy_signed_default_ilog2_test(param, executor);
}

fn integer_signed_default_checked_ilog2<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::checked_ilog2);
    legacy_signed_default_checked_ilog2_test(param, executor);
}
