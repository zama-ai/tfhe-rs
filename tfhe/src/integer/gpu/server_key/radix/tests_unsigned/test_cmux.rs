use crate::core_crypto::gpu::vec::GpuIndex;
use crate::core_crypto::gpu::{get_number_of_gpus, CudaStreams};
use crate::integer::gpu::ciphertext::boolean_value::CudaBooleanBlock;
use crate::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
use crate::integer::gpu::server_key::radix::tests_signed::GpuMultiDeviceFunctionExecutor;
use crate::integer::gpu::server_key::radix::tests_unsigned::{
    create_gpu_parameterized_test, GpuFunctionExecutor,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::keycache::KEY_CACHE;
use crate::integer::server_key::radix_parallel::tests_unsigned::test_cmux::default_if_then_else_test;
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use rand::Rng;

create_gpu_parameterized_test!(integer_if_then_else);
create_gpu_parameterized_test!(multi_device_integer_if_then_else);

fn integer_if_then_else<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuFunctionExecutor::new(&CudaServerKey::if_then_else);
    default_if_then_else_test(param, executor);
}
fn multi_device_integer_if_then_else<P>(param: P)
where
    P: Into<TestParameters>,
{
    let executor = GpuMultiDeviceFunctionExecutor::new(&CudaServerKey::if_then_else);
    let num_gpus = get_number_of_gpus();
    if num_gpus > 1 {
        default_if_then_else_test(param, executor);
    }
}

/// if_then_else on 64-bit values (32 blocks): edge and random pairs, each with both conditions,
/// against the clear selection.
#[test]
fn test_gpu_integer_if_then_else_64_bits() {
    let (cks, _) = KEY_CACHE.get_from_params(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
    let streams = CudaStreams::new_single_gpu(GpuIndex::new(0));
    let sks = CudaServerKey::new(&cks, &streams);
    let mut rng = rand::thread_rng();
    let encrypt = |clear: u64| {
        CudaUnsignedRadixCiphertext::from_radix_ciphertext(&cks.encrypt_radix(clear, 32), &streams)
    };

    let mut cases = vec![(0, 0), (u64::MAX, 0), (0, u64::MAX), (u64::MAX, u64::MAX)];
    cases.extend((0..20).map(|_| (rng.gen::<u64>(), rng.gen::<u64>())));
    for (clear_true, clear_false) in cases {
        let d_true = encrypt(clear_true);
        let d_false = encrypt(clear_false);
        for condition in [false, true] {
            let d_condition =
                CudaBooleanBlock::from_boolean_block(&cks.encrypt_bool(condition), &streams);
            let d_res = sks.if_then_else(&d_condition, &d_true, &d_false, &streams);
            let res: u64 = cks.decrypt_radix(&d_res.to_radix_ciphertext(&streams));
            assert_eq!(
                res,
                if condition { clear_true } else { clear_false },
                "{condition} ? {clear_true} : {clear_false}"
            );
        }
    }
}
