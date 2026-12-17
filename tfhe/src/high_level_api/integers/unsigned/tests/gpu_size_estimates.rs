//! GPU-only checks that the `get_*_size_on_gpu` estimates cover the GPU memory actually used.
//!
//! fhevm reserves exactly the estimate before running an operation: an estimate below the real
//! peak can make the CUDA allocation fail (abort) when the GPU is nearly full.
//!
//! The peak is read from the high-water mark of the CUDA default memory pool of GPU 0, so each
//! check must run alone in its process (nextest, as the Makefile does, or `--test-threads=1`),
//! with a server key that runs on GPU 0 only ([`setup_on_gpu_0`]).

use crate::core_crypto::gpu::CudaStreams;
use crate::high_level_api::global_state;
use crate::high_level_api::keys::InternalServerKey;
use crate::integer::gpu::ciphertext::{
    CudaIntegerRadixCiphertext, CudaSignedRadixCiphertext, CudaUnsignedRadixCiphertext,
};
use crate::integer::gpu::CudaServerKey;
use crate::integer::U256;
use crate::prelude::*;
#[cfg(feature = "gpu-experimental-pbs")]
use crate::shortint::parameters::{
    COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    NOISE_SQUASHING_COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    NOISE_SQUASHING_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use crate::shortint::parameters::{
    COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use crate::{
    set_server_key, ClientKey, CompressedCiphertextList, CompressedCiphertextListBuilder,
    CompressedServerKey, Config, ConfigBuilder, FheBool, FheInt128, FheInt32, FheInt8, FheUint128,
    FheUint16, FheUint160, FheUint256, FheUint32, FheUint64, FheUint8, GpuIndex, Seed,
};
use std::ffi::c_void;

extern "C" {
    fn cudaDeviceGetDefaultMemPool(pool: *mut *mut c_void, device: i32) -> i32;
    fn cudaMemPoolGetAttribute(pool: *mut c_void, attr: i32, value: *mut c_void) -> i32;
    fn cudaMemPoolSetAttribute(pool: *mut c_void, attr: i32, value: *mut c_void) -> i32;
    fn cudaDeviceSynchronize() -> i32;
}

// cudaMemPoolAttrUsedMemCurrent / cudaMemPoolAttrUsedMemHigh
const USED_MEM_CURRENT: i32 = 7;
const USED_MEM_HIGH: i32 = 8;

fn pool_attr(attr: i32) -> u64 {
    let mut pool: *mut c_void = std::ptr::null_mut();
    let mut value = 0u64;
    unsafe {
        assert_eq!(cudaDeviceGetDefaultMemPool(&raw mut pool, 0), 0);
        assert_eq!(
            cudaMemPoolGetAttribute(pool, attr, (&raw mut value).cast::<c_void>()),
            0
        );
    }
    value
}

fn reset_pool_high_water_mark() {
    let mut pool: *mut c_void = std::ptr::null_mut();
    let mut value = 0u64;
    unsafe {
        assert_eq!(cudaDeviceGetDefaultMemPool(&raw mut pool, 0), 0);
        assert_eq!(
            cudaMemPoolSetAttribute(pool, USED_MEM_HIGH, (&raw mut value).cast::<c_void>()),
            0
        );
    }
}

/// Runs `f` and returns the GPU memory it used at its peak, on top of what was already used
fn gpu_peak_of<R>(f: impl FnOnce() -> R) -> u64 {
    unsafe { assert_eq!(cudaDeviceSynchronize(), 0) };
    let before = pool_attr(USED_MEM_CURRENT);
    reset_pool_high_water_mark();
    let result = f();
    unsafe { assert_eq!(cudaDeviceSynchronize(), 0) };
    let peak = pool_attr(USED_MEM_HIGH).saturating_sub(before);
    drop(result);
    peak
}

static FAILURES: std::sync::Mutex<Vec<String>> = std::sync::Mutex::new(Vec::new());

/// Checks that `estimate` covers the GPU memory used by `f` and that it does not allocate on
/// the GPU; failures are collected and reported at the end of the test
fn check<R>(label: &str, estimate: impl FnOnce() -> u64, f: impl FnOnce() -> R) {
    let mut value = 0;
    let allocated_by_estimate = gpu_peak_of(|| value = estimate());
    let peak = gpu_peak_of(f);
    println!(
        "{label}: estimate {value} peak {peak} peak/estimate {:.4} allocated_by_estimate {allocated_by_estimate}",
        peak as f64 / value.max(1) as f64
    );
    let mut failures = FAILURES.lock().unwrap();
    // Every checked operation returns a new GPU ciphertext, so a zero peak means the memory pool
    // did not see the allocations (e.g. no memory pool support, cudaMalloc fallback) and the
    // peak <= estimate check below would pass without measuring anything
    if peak == 0 {
        failures.push(format!(
            "{label}: no GPU allocation was measured, the memory pool does not track the allocations"
        ));
    }
    if peak > value {
        failures.push(format!(
            "{label}: GPU peak {peak} B is above the estimate {value} B"
        ));
    }
    if allocated_by_estimate != 0 {
        failures.push(format!(
            "{label}: the estimate allocated {allocated_by_estimate} B on the GPU"
        ));
    }
}

/// Generates the keys of `config`, sets the server key on GPU 0 and returns the client key.
///
/// The estimates count the memory of one GPU, and the peak is measured on GPU 0: a server key
/// spread over several GPUs splits its buffers between them.
fn setup_on_gpu_0(config: Config) -> ClientKey {
    let ck = ClientKey::generate(config);
    set_server_key(CompressedServerKey::new(&ck).decompress_to_specific_gpu(GpuIndex::new(0)));
    ck
}

fn with_cuda_key<R>(f: impl FnOnce(&CudaServerKey, &CudaStreams) -> R) -> R {
    global_state::with_internal_keys(|key| match key {
        InternalServerKey::Cuda(cuda_key) => f(cuda_key.pbs_key(), &cuda_key.streams),
        InternalServerKey::Cpu(_) => panic!("expected a GPU server key"),
        #[cfg(feature = "hpu")]
        InternalServerKey::Hpu(_) => panic!("expected a GPU server key"),
    })
}

macro_rules! check_unsigned {
    ($ck:expr, $ty:ty, $clear:ty, $max:expr, $bits:expr, $with_rem:expr) => {{
        let ck: &ClientKey = $ck;
        let name = stringify!($ty);
        let max: $clear = $max;
        let one: $clear = <$clear>::from(1u8);
        let three: $clear = <$clear>::from(3u8);
        let zero: $clear = <$clear>::from(0u8);
        let mut a = <$ty>::encrypt(max - three, ck);
        let mut b = <$ty>::encrypt(three, ck);
        a.move_to_current_device();
        b.move_to_current_device();

        for n in [1usize, 3] {
            let mut set: Vec<$ty> = (0..n).map(|_| <$ty>::encrypt(one, ck)).collect();
            for e in set.iter_mut() {
                e.move_to_current_device();
            }
            check(
                &format!("{name} contains n={n}"),
                || <$ty>::get_contains_size_on_gpu(&set, &a),
                || <$ty>::contains(&set, &a),
            );
        }

        check(
            &format!("{name} eq"),
            || a.get_eq_size_on_gpu(&b),
            || a.eq(&b),
        );
        check(
            &format!("{name} ne"),
            || a.get_ne_size_on_gpu(&b),
            || a.ne(&b),
        );
        check(
            &format!("{name} gt"),
            || a.get_gt_size_on_gpu(&b),
            || a.gt(&b),
        );
        check(
            &format!("{name} ge"),
            || a.get_ge_size_on_gpu(&b),
            || a.ge(&b),
        );
        check(
            &format!("{name} lt"),
            || a.get_lt_size_on_gpu(&b),
            || a.lt(&b),
        );
        check(
            &format!("{name} le"),
            || a.get_le_size_on_gpu(&b),
            || a.le(&b),
        );
        check(
            &format!("{name} max"),
            || a.get_max_size_on_gpu(&b),
            || a.max(&b),
        );
        check(
            &format!("{name} min"),
            || a.get_min_size_on_gpu(&b),
            || a.min(&b),
        );
        check(
            &format!("{name} and"),
            || a.get_bitand_size_on_gpu(&b),
            || &a & &b,
        );
        check(
            &format!("{name} or"),
            || a.get_bitor_size_on_gpu(&b),
            || &a | &b,
        );
        check(
            &format!("{name} xor"),
            || a.get_bitxor_size_on_gpu(&b),
            || &a ^ &b,
        );
        check(
            &format!("{name} shl"),
            || a.get_left_shift_size_on_gpu(&b),
            || &a << &b,
        );
        check(
            &format!("{name} shr"),
            || a.get_right_shift_size_on_gpu(&b),
            || &a >> &b,
        );
        check(
            &format!("{name} rotl"),
            || a.get_rotate_left_size_on_gpu(&b),
            || (&a).rotate_left(&b),
        );
        check(
            &format!("{name} rotr"),
            || a.get_rotate_right_size_on_gpu(&b),
            || (&a).rotate_right(&b),
        );
        // Amounts with fewer, as many or more blocks than the value
        let mut amount_8 = FheUint8::encrypt(3u8, ck);
        let mut amount_64 = FheUint64::encrypt(3u8, ck);
        amount_8.move_to_current_device();
        amount_64.move_to_current_device();
        check(
            &format!("{name} legacy shl"),
            || a.get_legacy_left_shift_size_on_gpu(&b),
            || a.legacy_left_shift(&b),
        );
        check(
            &format!("{name} legacy shr"),
            || a.get_legacy_right_shift_size_on_gpu(&b),
            || a.legacy_right_shift(&b),
        );
        check(
            &format!("{name} legacy shl by an 8-bit amount"),
            || a.get_legacy_left_shift_size_on_gpu(&amount_8),
            || a.legacy_left_shift(&amount_8),
        );
        check(
            &format!("{name} legacy shl by a 64-bit amount"),
            || a.get_legacy_left_shift_size_on_gpu(&amount_64),
            || a.legacy_left_shift(&amount_64),
        );
        check(
            &format!("{name} legacy shr by an 8-bit amount"),
            || a.get_legacy_right_shift_size_on_gpu(&amount_8),
            || a.legacy_right_shift(&amount_8),
        );
        check(
            &format!("{name} legacy shr by a 64-bit amount"),
            || a.get_legacy_right_shift_size_on_gpu(&amount_64),
            || a.legacy_right_shift(&amount_64),
        );
        check(
            &format!("{name} sub"),
            || a.get_sub_size_on_gpu(&b),
            || &a - &b,
        );
        check(
            &format!("{name} not"),
            || a.get_bitnot_size_on_gpu(),
            || !&a,
        );

        for s in [zero, one, three, max] {
            check(
                &format!("{name} scalar eq {s:?}"),
                || a.get_eq_size_on_gpu(s),
                || a.eq(s),
            );
            check(
                &format!("{name} scalar ne {s:?}"),
                || a.get_ne_size_on_gpu(s),
                || a.ne(s),
            );
            check(
                &format!("{name} scalar gt {s:?}"),
                || a.get_gt_size_on_gpu(s),
                || a.gt(s),
            );
            check(
                &format!("{name} scalar ge {s:?}"),
                || a.get_ge_size_on_gpu(s),
                || a.ge(s),
            );
            check(
                &format!("{name} scalar lt {s:?}"),
                || a.get_lt_size_on_gpu(s),
                || a.lt(s),
            );
            check(
                &format!("{name} scalar le {s:?}"),
                || a.get_le_size_on_gpu(s),
                || a.le(s),
            );
            check(
                &format!("{name} scalar max {s:?}"),
                || a.get_max_size_on_gpu(s),
                || a.max(s),
            );
            check(
                &format!("{name} scalar min {s:?}"),
                || a.get_min_size_on_gpu(s),
                || a.min(s),
            );
            check(
                &format!("{name} scalar and {s:?}"),
                || a.get_bitand_size_on_gpu(s),
                || &a & s,
            );
            check(
                &format!("{name} scalar or {s:?}"),
                || a.get_bitor_size_on_gpu(s),
                || &a | s,
            );
            check(
                &format!("{name} scalar xor {s:?}"),
                || a.get_bitxor_size_on_gpu(s),
                || &a ^ s,
            );
            check(
                &format!("{name} scalar sub {s:?}"),
                || a.get_sub_size_on_gpu(s),
                || &a - s,
            );
            check(
                &format!("{name} scalar-left sub {s:?}"),
                || s.get_sub_size_on_gpu(&a),
                || s - &a,
            );
        }
        for s in [0u32, 1, $bits - 1, $bits + 1] {
            check(
                &format!("{name} scalar shl {s:?}"),
                || a.get_left_shift_size_on_gpu(s),
                || &a << s,
            );
            check(
                &format!("{name} scalar shr {s:?}"),
                || a.get_right_shift_size_on_gpu(s),
                || &a >> s,
            );
            check(
                &format!("{name} scalar rotl {s:?}"),
                || a.get_rotate_left_size_on_gpu(s),
                || (&a).rotate_left(s),
            );
            check(
                &format!("{name} scalar rotr {s:?}"),
                || a.get_rotate_right_size_on_gpu(s),
                || (&a).rotate_right(s),
            );
            check(
                &format!("{name} scalar legacy shl {s:?}"),
                || a.get_legacy_left_shift_size_on_gpu(s),
                || a.legacy_left_shift(s),
            );
            check(
                &format!("{name} scalar legacy shr {s:?}"),
                || a.get_legacy_right_shift_size_on_gpu(s),
                || a.legacy_right_shift(s),
            );
        }
        if $with_rem {
            let top: $clear = one << ($bits - 1);
            for d in [one, <$clear>::from(2u8), top, three] {
                check(
                    &format!("{name} scalar rem {d:?}"),
                    || a.get_rem_size_on_gpu(d),
                    || &a % d,
                );
            }
        }
    }};
}

macro_rules! check_signed {
    ($ck:expr, $ty:ty, $clear:ty, $uty:ty) => {{
        let ck: &ClientKey = $ck;
        let name = stringify!($ty);
        let mut a = <$ty>::encrypt(<$clear>::MIN + 3, ck);
        let mut b = <$ty>::encrypt(-3 as $clear, ck);
        a.move_to_current_device();
        b.move_to_current_device();

        check(
            &format!("{name} ne"),
            || a.get_ne_size_on_gpu(&b),
            || a.ne(&b),
        );
        check(
            &format!("{name} gt"),
            || a.get_gt_size_on_gpu(&b),
            || a.gt(&b),
        );
        check(
            &format!("{name} max"),
            || a.get_max_size_on_gpu(&b),
            || a.max(&b),
        );
        check(
            &format!("{name} sub"),
            || a.get_sub_size_on_gpu(&b),
            || &a - &b,
        );
        let mut amount = <$uty>::encrypt(3u8, ck);
        amount.move_to_current_device();
        check(
            &format!("{name} shr"),
            || a.get_right_shift_size_on_gpu(&amount),
            || &a >> &amount,
        );
        check(
            &format!("{name} scalar shr"),
            || a.get_right_shift_size_on_gpu(3u32),
            || &a >> 3u32,
        );
        check(
            &format!("{name} legacy shr"),
            || a.get_legacy_right_shift_size_on_gpu(&amount),
            || a.legacy_right_shift(&amount),
        );
        check(
            &format!("{name} scalar legacy shr"),
            || a.get_legacy_right_shift_size_on_gpu(3u32),
            || a.legacy_right_shift(3u32),
        );
        check(
            &format!("{name} not"),
            || a.get_bitnot_size_on_gpu(),
            || !&a,
        );
        for s in [0 as $clear, 1, -1, <$clear>::MIN, <$clear>::MAX] {
            check(
                &format!("{name} scalar eq {s:?}"),
                || a.get_eq_size_on_gpu(s),
                || a.eq(s),
            );
            check(
                &format!("{name} scalar ne {s:?}"),
                || a.get_ne_size_on_gpu(s),
                || a.ne(s),
            );
            check(
                &format!("{name} scalar gt {s:?}"),
                || a.get_gt_size_on_gpu(s),
                || a.gt(s),
            );
            check(
                &format!("{name} scalar le {s:?}"),
                || a.get_le_size_on_gpu(s),
                || a.le(s),
            );
            check(
                &format!("{name} scalar max {s:?}"),
                || a.get_max_size_on_gpu(s),
                || a.max(s),
            );
            check(
                &format!("{name} scalar min {s:?}"),
                || a.get_min_size_on_gpu(s),
                || a.min(s),
            );
            check(
                &format!("{name} scalar or {s:?}"),
                || a.get_bitor_size_on_gpu(s),
                || &a | s,
            );
            check(
                &format!("{name} scalar sub {s:?}"),
                || a.get_sub_size_on_gpu(s),
                || &a - s,
            );
            check(
                &format!("{name} scalar-left sub {s:?}"),
                || s.get_sub_size_on_gpu(&a),
                || s - &a,
            );
        }
        let set = vec![a.clone(), b.clone()];
        check(
            &format!("{name} contains n=2"),
            || <$ty>::get_contains_size_on_gpu(&set, &b),
            || <$ty>::contains(&set, &b),
        );
    }};
}

/// Ciphertexts of every exposed unsigned type, on the GPU: fhevm estimates trivial encryption
/// from a ciphertext size; reading it from these does not allocate.
struct Templates {
    u8: FheUint8,
    u16: FheUint16,
    u32: FheUint32,
    u64: FheUint64,
    u128: FheUint128,
    u160: FheUint160,
    u256: FheUint256,
}

impl Templates {
    fn new(ck: &ClientKey) -> Self {
        let mut t = Self {
            u8: FheUint8::encrypt(1u8, ck),
            u16: FheUint16::encrypt(1u16, ck),
            u32: FheUint32::encrypt(1u32, ck),
            u64: FheUint64::encrypt(1u64, ck),
            u128: FheUint128::encrypt(1u128, ck),
            u160: FheUint160::encrypt(U256::from(1u8), ck),
            u256: FheUint256::encrypt(U256::from(1u8), ck),
        };
        t.u8.move_to_current_device();
        t.u16.move_to_current_device();
        t.u32.move_to_current_device();
        t.u64.move_to_current_device();
        t.u128.move_to_current_device();
        t.u160.move_to_current_device();
        t.u256.move_to_current_device();
        t
    }
}

/// `cast_into` (fhevm `FheCast`) from `$src` to `$dst`. fhevm runs `inp.clone().cast_into()`:
/// the copy is fhevm's (it must reserve the input size on top of the estimate) and is made
/// before the measurement, which covers the cast only.
macro_rules! check_cast {
    ($src_name:expr, $src:expr, $dst:ty) => {
        if $src_name != stringify!($dst) {
            let input = $src.clone();
            check(
                &format!("{} cast to {}", $src_name, stringify!($dst)),
                || CastIntoSizeOnGpu::<$dst>::get_cast_into_size_on_gpu(&$src),
                move || {
                    let out: $dst = input.cast_into();
                    out
                },
            );
        }
    };
}

/// `cast_into` from `$src` to every exposed unsigned type but its own
macro_rules! check_casts {
    ($src_name:expr, $src:expr) => {{
        check_cast!($src_name, $src, FheUint8);
        check_cast!($src_name, $src, FheUint16);
        check_cast!($src_name, $src, FheUint32);
        check_cast!($src_name, $src, FheUint64);
        check_cast!($src_name, $src, FheUint128);
        check_cast!($src_name, $src, FheUint256);
    }};
}

/// The coprocessor operations not covered by `check_unsigned`, in their production scope (fhevm
/// host executor): add, mul and scalar div (and sum) on the arithmetic types, neg, select, rand,
/// bounded rand, cast and trivial encryption on every exposed unsigned type. Each check pairs the
/// estimate fhevm reserves with the operation fhevm runs.
macro_rules! check_coprocessor_unsigned {
    ($ck:expr, $ty:ty, $clear:ty, $max:expr, $bits:expr, $arith:expr, $sum_max:expr, $isin_max:expr, $tmpl:expr) => {{
        let ck: &ClientKey = $ck;
        let name = stringify!($ty);
        let max: $clear = $max;
        let one: $clear = <$clear>::from(1u8);
        let three: $clear = <$clear>::from(3u8);
        let zero: $clear = <$clear>::from(0u8);
        let top: $clear = one << ($bits - 1);
        let mut a = <$ty>::encrypt(max - three, ck);
        let mut b = <$ty>::encrypt(three, ck);
        let mut cond = FheBool::encrypt(true, ck);
        a.move_to_current_device();
        b.move_to_current_device();
        cond.move_to_current_device();

        if $arith {
            check(
                &format!("{name} add"),
                || a.get_add_size_on_gpu(&b),
                || &a + &b,
            );
            check(
                &format!("{name} mul"),
                || a.get_mul_size_on_gpu(&b),
                || &a * &b,
            );
            for s in [zero, one, three, top, max] {
                check(
                    &format!("{name} scalar add {s:?}"),
                    || a.get_add_size_on_gpu(s),
                    || &a + s,
                );
                check(
                    &format!("{name} scalar mul {s:?}"),
                    || a.get_mul_size_on_gpu(s),
                    || &a * s,
                );
            }
            // Division takes a nonzero clear divisor only
            for d in [one, <$clear>::from(2u8), three, top, max] {
                check(
                    &format!("{name} scalar div {d:?}"),
                    || a.get_div_size_on_gpu(d),
                    || &a / d,
                );
            }
            // fhevm FheSum: refs.into_iter().sum(); 0 to the largest accepted n
            for n in [0usize, 1, 2, 3, $sum_max] {
                let mut set: Vec<$ty> = (0..n).map(|_| <$ty>::encrypt(one, ck)).collect();
                for e in set.iter_mut() {
                    e.move_to_current_device();
                }
                let refs: Vec<&$ty> = set.iter().collect();
                check(
                    &format!("{name} sum n={n}"),
                    || <$ty>::get_sum_size_on_gpu(&refs),
                    || refs.iter().copied().sum::<$ty>(),
                );
            }
        }

        // fhevm FheIsIn at its largest set (100 elements up to 32 bits, 60 above)
        {
            let n: usize = $isin_max;
            let mut set: Vec<$ty> = (0..n).map(|_| <$ty>::encrypt(one, ck)).collect();
            for e in set.iter_mut() {
                e.move_to_current_device();
            }
            check(
                &format!("{name} contains n={n}"),
                || <$ty>::get_contains_size_on_gpu(&set, &a),
                || <$ty>::contains(&set, &a),
            );
        }
        check(&format!("{name} neg"), || a.get_neg_size_on_gpu(), || -&a);
        // fhevm FheIfThenElse: reserves get_if_then_else_size_on_gpu, runs select
        check(
            &format!("{name} select"),
            || cond.get_if_then_else_size_on_gpu(&a, &b),
            || cond.select(&a, &b),
        );
        // fhevm FheRand: reserves the unbounded estimate, runs the bounded generation with all
        // the bits of the type
        check(
            &format!("{name} rand (fhevm)"),
            || <$ty>::get_generate_oblivious_pseudo_random_size_on_gpu(),
            || <$ty>::generate_oblivious_pseudo_random_bounded(Seed(1), $bits as u64),
        );
        check(
            &format!("{name} rand"),
            || <$ty>::get_generate_oblivious_pseudo_random_size_on_gpu(),
            || <$ty>::generate_oblivious_pseudo_random(Seed(1)),
        );
        // fhevm FheRandBounded: power-of-two bound 2^k, k in 0..=bits
        for k in [0u64, 1, $bits as u64 / 2, $bits as u64] {
            check(
                &format!("{name} rand bounded 2^{k}"),
                || <$ty>::get_generate_oblivious_pseudo_random_bounded_size_on_gpu(),
                || <$ty>::generate_oblivious_pseudo_random_bounded(Seed(1), k),
            );
        }
        check_casts!(name, a);
        // fhevm FheTrivialEncrypt: reserves the size of the output ciphertext
        check(
            &format!("{name} trivial encrypt (fhevm estimate)"),
            || $tmpl.get_size_on_gpu(),
            || <$ty>::try_encrypt_trivial(three).unwrap(),
        );
    }};
}

/// Coprocessor operations on FheBool and FheUint160 (eaddress) not covered elsewhere
fn check_coprocessor_bool_and_u160(ck: &ClientKey, t: &Templates) {
    let mut x = FheBool::encrypt(true, ck);
    let mut y = FheBool::encrypt(false, ck);
    x.move_to_current_device();
    y.move_to_current_device();
    check("FheBool xor", || x.get_bitxor_size_on_gpu(&y), || &x ^ &y);
    check("FheBool eq", || x.get_eq_size_on_gpu(&y), || x.eq(&y));
    for s in [false, true] {
        check(
            &format!("FheBool scalar and {s}"),
            || x.get_bitand_size_on_gpu(s),
            || &x & s,
        );
        check(
            &format!("FheBool scalar or {s}"),
            || x.get_bitor_size_on_gpu(s),
            || &x | s,
        );
        check(
            &format!("FheBool scalar xor {s}"),
            || x.get_bitxor_size_on_gpu(s),
            || &x ^ s,
        );
        check(
            &format!("FheBool scalar eq {s}"),
            || x.get_eq_size_on_gpu(s),
            || x.eq(s),
        );
    }
    check(
        "FheBool select",
        || x.get_if_then_else_size_on_gpu(&x, &y),
        || x.select(&x, &y),
    );
    check(
        "FheBool rand",
        FheBool::get_generate_oblivious_pseudo_random_size_on_gpu,
        || FheBool::generate_oblivious_pseudo_random(Seed(1)),
    );
    check_casts!("FheBool", x);
    // fhevm FheTrivialEncrypt: reserves the size of the output ciphertext
    check(
        "FheBool trivial encrypt (fhevm estimate)",
        || x.get_size_on_gpu(),
        || FheBool::try_encrypt_trivial(true).unwrap(),
    );

    // FheUint160 (eaddress): eq, ne, select, membership and trivial encryption only
    let mut a = FheUint160::encrypt(U256::from(0xA5u8), ck);
    let mut b = FheUint160::encrypt(U256::from(3u8), ck);
    let mut cond = FheBool::encrypt(true, ck);
    a.move_to_current_device();
    b.move_to_current_device();
    cond.move_to_current_device();
    check("FheUint160 eq", || a.get_eq_size_on_gpu(&b), || a.eq(&b));
    check("FheUint160 ne", || a.get_ne_size_on_gpu(&b), || a.ne(&b));
    let max160 = (U256::from(1u8) << 160u32) - U256::from(1u8);
    for s in [U256::from(0u8), U256::from(1u8), max160] {
        check(
            &format!("FheUint160 scalar eq {s:?}"),
            || a.get_eq_size_on_gpu(s),
            || a.eq(s),
        );
        check(
            &format!("FheUint160 scalar ne {s:?}"),
            || a.get_ne_size_on_gpu(s),
            || a.ne(s),
        );
    }
    check(
        "FheUint160 select",
        || cond.get_if_then_else_size_on_gpu(&a, &b),
        || cond.select(&a, &b),
    );
    for n in [1usize, 3, 60] {
        let mut set: Vec<FheUint160> = (0..n)
            .map(|_| FheUint160::encrypt(U256::from(1u8), ck))
            .collect();
        for e in set.iter_mut() {
            e.move_to_current_device();
        }
        check(
            &format!("FheUint160 contains n={n}"),
            || FheUint160::get_contains_size_on_gpu(&set, &a),
            || FheUint160::contains(&set, &a),
        );
    }
    check(
        "FheUint160 trivial encrypt (fhevm estimate)",
        || t.u160.get_size_on_gpu(),
        || FheUint160::try_encrypt_trivial(U256::from(3u8)).unwrap(),
    );
}

/// Integer API with dirty operands (carries not empty): the estimates must count the copies
fn check_dirty_integer(ck: &ClientKey) {
    let clean_8 = FheUint8::encrypt(5u8, ck);
    let clean_64 = FheUint64::encrypt(5u64, ck);
    for clean_hl in [&clean_8.ciphertext, &clean_64.ciphertext] {
        with_cuda_key(|sks, streams| {
            let clean: CudaUnsignedRadixCiphertext = clean_hl.on_gpu(streams).duplicate(streams);
            let num_blocks = clean.as_ref().d_blocks.lwe_ciphertext_count().0;
            let mut dirty = clean.duplicate(streams);
            sks.unchecked_add_assign(&mut dirty, &clean, streams);
            assert!(!dirty.block_carries_are_empty());

            for (label, l, r) in [
                ("clean/dirty", &clean, &dirty),
                ("dirty/clean", &dirty, &clean),
                ("dirty/dirty", &dirty, &dirty),
            ] {
                let label = format!("integer nb={num_blocks} {label}");
                check(
                    &format!("{label} or"),
                    || sks.get_bitor_size_on_gpu(l, r, streams),
                    || sks.bitor(l, r, streams),
                );
                check(
                    &format!("{label} sub"),
                    || sks.get_sub_size_on_gpu(l, r, streams),
                    || sks.sub(l, r, streams),
                );
                check(
                    &format!("{label} gt"),
                    || sks.get_gt_size_on_gpu(l, r, streams),
                    || sks.gt(l, r, streams),
                );
                check(
                    &format!("{label} ne"),
                    || sks.get_ne_size_on_gpu(l, r, streams),
                    || sks.ne(l, r, streams),
                );
                check(
                    &format!("{label} max"),
                    || sks.get_max_size_on_gpu(l, r, streams),
                    || sks.max(l, r, streams),
                );
                check(
                    &format!("{label} shr"),
                    || sks.get_right_shift_size_on_gpu(l, r, streams),
                    || sks.right_shift(l, r, streams),
                );
                check(
                    &format!("{label} rotl"),
                    || sks.get_rotate_left_size_on_gpu(l, r, streams),
                    || sks.rotate_left(l, r, streams),
                );
                check(
                    &format!("{label} legacy shl"),
                    || sks.legacy_shift().get_left_shift_size_on_gpu(l, r, streams),
                    || sks.legacy_shift().left_shift(l, r, streams),
                );
                check(
                    &format!("{label} legacy shr"),
                    || {
                        sks.legacy_shift()
                            .get_right_shift_size_on_gpu(l, r, streams)
                    },
                    || sks.legacy_shift().right_shift(l, r, streams),
                );
                let set = [l.duplicate(streams), clean.duplicate(streams)];
                check(
                    &format!("{label} contains"),
                    || sks.get_contains_size_on_gpu(&set, r, streams),
                    || sks.contains(&set, r, streams),
                );
            }

            let label = format!("integer nb={num_blocks} dirty");
            let d = &dirty;
            check(
                &format!("{label} scalar or"),
                || sks.get_scalar_bitor_size_on_gpu(d, streams),
                || sks.scalar_bitor(d, 3u64, streams),
            );
            check(
                &format!("{label} scalar sub"),
                || sks.get_scalar_sub_size_on_gpu(d, streams),
                || sks.scalar_sub(d, 3u64, streams),
            );
            check(
                &format!("{label} scalar gt"),
                || sks.get_scalar_gt_size_on_gpu(d, streams),
                || sks.scalar_gt(d, 3u64, streams),
            );
            check(
                &format!("{label} scalar ne"),
                || sks.get_scalar_ne_size_on_gpu(d, streams),
                || sks.scalar_ne(d, 3u64, streams),
            );
            check(
                &format!("{label} scalar max"),
                || sks.get_scalar_max_size_on_gpu(d, streams),
                || sks.scalar_max(d, 3u64, streams),
            );
            check(
                &format!("{label} scalar shr"),
                || sks.get_scalar_right_shift_size_on_gpu(d, streams),
                || sks.scalar_right_shift(d, 3u32, streams),
            );
            check(
                &format!("{label} scalar legacy shl"),
                || {
                    sks.legacy_shift()
                        .get_scalar_left_shift_size_on_gpu(d, streams)
                },
                || sks.legacy_shift().scalar_left_shift(d, 3u32, streams),
            );
            check(
                &format!("{label} scalar legacy shr"),
                || {
                    sks.legacy_shift()
                        .get_scalar_right_shift_size_on_gpu(d, streams)
                },
                || sks.legacy_shift().scalar_right_shift(d, 3u32, streams),
            );
            check(
                &format!("{label} not"),
                || sks.get_bitnot_size_on_gpu(d, streams),
                || sks.bitnot(d, streams),
            );
            for divisor in [1u64, 4, 3] {
                check(
                    &format!("{label} scalar rem {divisor}"),
                    || sks.get_scalar_rem_size_on_gpu(d, divisor, streams),
                    || sks.scalar_rem(d, divisor, streams),
                );
            }
            for (state, numerator) in [("clean", &clean), ("dirty", &dirty)] {
                for divisor in [1u64, 4, 3] {
                    check(
                        &format!("integer nb={num_blocks} {state} scalar div_rem {divisor}"),
                        || sks.get_scalar_div_rem_size_on_gpu(numerator, divisor, streams),
                        || sks.scalar_div_rem(numerator, divisor, streams),
                    );
                }
            }
        });
    }
}

/// Integer API scalar max / min, on clean and dirty operands, with a scalar for each path: in
/// range, negative in range (signed only, used as a trivial radix with the encrypted max / min)
/// and out of range of the ciphertext (selects an operand without computation)
fn check_scalar_minmax_integer(ck: &ClientKey) {
    let unsigned_8 = FheUint8::encrypt(5u8, ck);
    let unsigned_64 = FheUint64::encrypt(5u64, ck);
    for clean_hl in [&unsigned_8.ciphertext, &unsigned_64.ciphertext] {
        with_cuda_key(|sks, streams| {
            let clean: CudaUnsignedRadixCiphertext = clean_hl.on_gpu(streams).duplicate(streams);
            let num_blocks = clean.as_ref().d_blocks.lwe_ciphertext_count().0;
            let mut dirty = clean.duplicate(streams);
            sks.unchecked_add_assign(&mut dirty, &clean, streams);
            assert!(!dirty.block_carries_are_empty());

            for (state, ct) in [("clean", &clean), ("dirty", &dirty)] {
                // u128, so that the scalar is also out of range of a 64-bit ciphertext
                for s in [3u128, 1u128 << 100] {
                    let label = format!("integer unsigned nb={num_blocks} {state}");
                    check(
                        &format!("{label} scalar max {s}"),
                        || sks.get_scalar_max_size_on_gpu(ct, streams),
                        || sks.scalar_max(ct, s, streams),
                    );
                    check(
                        &format!("{label} scalar min {s}"),
                        || sks.get_scalar_min_size_on_gpu(ct, streams),
                        || sks.scalar_min(ct, s, streams),
                    );
                }
            }
        });
    }

    let signed_8 = FheInt8::encrypt(5i8, ck);
    let signed_32 = FheInt32::encrypt(5i32, ck);
    for clean_hl in [&signed_8.ciphertext, &signed_32.ciphertext] {
        with_cuda_key(|sks, streams| {
            let clean: CudaSignedRadixCiphertext = clean_hl.on_gpu(streams).duplicate(streams);
            let num_blocks = clean.as_ref().d_blocks.lwe_ciphertext_count().0;
            let mut dirty = clean.duplicate(streams);
            sks.unchecked_add_assign(&mut dirty, &clean, streams);
            assert!(!dirty.block_carries_are_empty());

            for (state, ct) in [("clean", &clean), ("dirty", &dirty)] {
                for s in [3i128, -3, 1i128 << 100, -(1i128 << 100)] {
                    let label = format!("integer signed nb={num_blocks} {state}");
                    check(
                        &format!("{label} scalar max {s}"),
                        || sks.get_scalar_max_size_on_gpu(ct, streams),
                        || sks.scalar_max(ct, s, streams),
                    );
                    check(
                        &format!("{label} scalar min {s}"),
                        || sks.get_scalar_min_size_on_gpu(ct, streams),
                        || sks.scalar_min(ct, s, streams),
                    );
                }
            }
        });
    }
}

/// Returns `ct` with its ciphertext on the CPU
fn on_cpu(ct: &FheUint32) -> FheUint32 {
    let inner = ct.ciphertext.on_cpu().into_owned();
    FheUint32::new(
        inner,
        ct.tag().clone(),
        ct.re_randomization_metadata().clone(),
    )
}

/// Inputs that are still on the CPU: the estimate must not move them to the GPU, and must count
/// the copies the operation makes to bring them there
fn check_cpu_resident_inputs(ck: &ClientKey) {
    for n in [1usize, 3] {
        let set: Vec<FheUint32> = (0..n)
            .map(|i| on_cpu(&FheUint32::encrypt(i as u32, ck)))
            .collect();
        let cpu_value = on_cpu(&FheUint32::encrypt(2u32, ck));
        let mut gpu_value = cpu_value.clone();
        gpu_value.move_to_current_device();
        assert!(set
            .iter()
            .chain([&cpu_value])
            .all(|ct| ct.current_device() == crate::Device::Cpu));

        check(
            &format!("FheUint32 cpu set n={n} cpu value contains"),
            || FheUint32::get_contains_size_on_gpu(&set, &cpu_value),
            || FheUint32::contains(&set, &cpu_value),
        );
        check(
            &format!("FheUint32 cpu set n={n} gpu value contains"),
            || FheUint32::get_contains_size_on_gpu(&set, &gpu_value),
            || FheUint32::contains(&set, &gpu_value),
        );
    }

    let mut a = FheUint64::encrypt(1234u64, ck);
    a.move_to_current_device();
    for divisor in [1u64, 4, 3] {
        check(
            &format!("FheUint64 scalar div_rem {divisor}"),
            || a.get_div_rem_size_on_gpu(divisor),
            || (&a).div_rem(divisor),
        );
    }
}

#[test]
fn test_gpu_size_estimates_cover_peak() {
    #[cfg_attr(
        not(feature = "gpu-experimental-pbs"),
        allow(clippy::single_element_loop)
    )]
    for config_builder in [
        ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128),
        #[cfg(feature = "gpu-experimental-pbs")]
        ConfigBuilder::with_custom_parameters(
            PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ),
    ] {
        let ck = setup_on_gpu_0(config_builder.use_dedicated_oprf_key(true).build());

        check_unsigned!(&ck, FheUint8, u8, u8::MAX, 8u32, true);
        check_unsigned!(&ck, FheUint16, u16, u16::MAX, 16u32, true);
        check_unsigned!(&ck, FheUint32, u32, u32::MAX, 32u32, true);
        check_unsigned!(&ck, FheUint64, u64, u64::MAX, 64u32, true);
        check_unsigned!(&ck, FheUint128, u128, u128::MAX, 128u32, false);
        check_unsigned!(&ck, FheUint256, U256, U256::MAX, 256u32, false);

        check_signed!(&ck, FheInt8, i8, FheUint8);
        check_signed!(&ck, FheInt32, i32, FheUint32);
        check_signed!(&ck, FheInt128, i128, FheUint128);

        let mut t = FheBool::encrypt(true, &ck);
        let mut f = FheBool::encrypt(false, &ck);
        t.move_to_current_device();
        f.move_to_current_device();
        check("FheBool not", || t.get_bitnot_size_on_gpu(), || !&t);
        check("FheBool or", || t.get_bitor_size_on_gpu(&f), || &t | &f);
        check("FheBool and", || t.get_bitand_size_on_gpu(&f), || &t & &f);
        check("FheBool ne", || t.get_ne_size_on_gpu(&f), || t.ne(&f));
        check(
            "FheBool scalar ne",
            || t.get_ne_size_on_gpu(false),
            || t.ne(false),
        );

        check_dirty_integer(&ck);
        check_scalar_minmax_integer(&ck);
        check_cpu_resident_inputs(&ck);

        // Coprocessor operations, production scope of the fhevm host executor
        let t = Templates::new(&ck);
        check_coprocessor_unsigned!(&ck, FheUint8, u8, u8::MAX, 8u32, true, 100, 100, t.u8);
        check_coprocessor_unsigned!(&ck, FheUint16, u16, u16::MAX, 16u32, true, 100, 100, t.u16);
        check_coprocessor_unsigned!(&ck, FheUint32, u32, u32::MAX, 32u32, true, 100, 100, t.u32);
        check_coprocessor_unsigned!(&ck, FheUint64, u64, u64::MAX, 64u32, true, 60, 60, t.u64);
        check_coprocessor_unsigned!(
            &ck,
            FheUint128,
            u128,
            u128::MAX,
            128u32,
            true,
            60,
            60,
            t.u128
        );
        check_coprocessor_unsigned!(
            &ck,
            FheUint256,
            U256,
            U256::MAX,
            256u32,
            false,
            0,
            60,
            t.u256
        );
        check_coprocessor_bool_and_u160(&ck, &t);
    }
    let failures = FAILURES.lock().unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// Noise squashing, compression and decompression, with the inputs on the GPU and on the CPU
#[test]
fn test_gpu_squash_noise_and_compression_size_estimates_cover_peak() {
    let config =
        ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_compression(COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_noise_squashing(NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .build();
    let ck = setup_on_gpu_0(config);

    let cpu_u256 = FheUint256::encrypt(U256::MAX, &ck);
    let cpu_i32 = FheInt32::encrypt(-3i32, &ck);
    let cpu_bool = FheBool::encrypt(true, &ck);
    let (mut u256, mut i32, mut bool) = (cpu_u256.clone(), cpu_i32.clone(), cpu_bool.clone());
    u256.move_to_current_device();
    i32.move_to_current_device();
    bool.move_to_current_device();

    for (device, u256, i32, bool) in [
        ("gpu", &u256, &i32, &bool),
        ("cpu", &cpu_u256, &cpu_i32, &cpu_bool),
    ] {
        check(
            &format!("FheUint256 {device} squash_noise"),
            || u256.get_squash_noise_size_on_gpu().unwrap(),
            || u256.squash_noise().unwrap(),
        );
        check(
            &format!("FheInt32 {device} squash_noise"),
            || i32.get_squash_noise_size_on_gpu().unwrap(),
            || i32.squash_noise().unwrap(),
        );
        check(
            &format!("FheBool {device} squash_noise"),
            || bool.get_squash_noise_size_on_gpu().unwrap(),
            || bool.squash_noise().unwrap(),
        );

        let mut builder = CompressedCiphertextListBuilder::new();
        builder
            .push(u256.clone())
            .push(i32.clone())
            .push(bool.clone());
        check(
            &format!("{device} inputs compression"),
            || builder.get_size_on_gpu().unwrap(),
            || builder.build().unwrap(),
        );
    }

    let mut builder = CompressedCiphertextListBuilder::new();
    builder.push(u256).push(i32).push(bool);
    let gpu_list = builder.build().unwrap();
    let cpu_list: CompressedCiphertextList =
        bincode::deserialize(&bincode::serialize(&gpu_list).unwrap()).unwrap();
    assert_eq!(gpu_list.current_device(), crate::Device::CudaGpu);
    assert_eq!(cpu_list.current_device(), crate::Device::Cpu);
    for (device, list) in [("gpu", &gpu_list), ("cpu", &cpu_list)] {
        check(
            &format!("{device} list decompression of FheUint256"),
            || list.get_decompression_size_on_gpu(0).unwrap().unwrap(),
            || list.get::<FheUint256>(0).unwrap().unwrap(),
        );
        check(
            &format!("{device} list decompression of FheBool"),
            || list.get_decompression_size_on_gpu(2).unwrap().unwrap(),
            || list.get::<FheBool>(2).unwrap().unwrap(),
        );
    }

    let failures = FAILURES.lock().unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}

/// One time pad: the generation of the mask for each layout, its noise squashing and its
/// compression, then a transciphering with it, and the decompression
#[test]
fn test_gpu_one_time_pad_size_estimates_cover_peak() {
    use crate::high_level_api::transciphering::OneTimePadFheSecretMask;
    use crate::integer::gpu::transciphering::ciphers::one_time_pad::{
        CudaOneTimePadFheSecretMask, CudaOneTimePadState,
    };
    use crate::integer::gpu::transciphering::CudaIntegerTranscipherer;
    use crate::shortint::parameters::TranscipheringParameters;
    use crate::transciphering::{
        KeyStreamLayout, OneTimePadPlainSecretMask, OneTimePadPlainState, StreamCipher,
        TranscipheringOutputLayout,
    };
    use crate::{Device, HlStreamCipher};
    use std::cell::RefCell;

    const MASK_BITS: u64 = 256;

    #[allow(unused_mut)]
    let mut cases: Vec<(&str, _)> = vec![(
        "classic",
        ConfigBuilder::with_custom_parameters(PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_compression(COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_noise_squashing(NOISE_SQUASHING_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
            .enable_noise_squashing_compression(
                NOISE_SQUASHING_COMP_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            ),
    )];
    #[cfg(feature = "gpu-experimental-pbs")]
    cases.push((
        "multi bit",
        ConfigBuilder::with_custom_parameters(
            PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .enable_compression(COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128)
        .enable_noise_squashing(
            NOISE_SQUASHING_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        )
        .enable_noise_squashing_compression(
            NOISE_SQUASHING_COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        ),
    ));
    for (params, config_builder) in cases {
        let config = config_builder
            .enable_transciphering(TranscipheringParameters::SameAsCompute)
            .build();
        let ck = setup_on_gpu_0(config);

        global_state::with_internal_keys(|key| {
            let InternalServerKey::Cuda(cuda_key) = key else {
                panic!("expected a GPU server key")
            };
            let (sks, streams) = (cuda_key.pbs_key(), &cuda_key.streams);
            let transciphering_key = cuda_key.transciphering_key().unwrap();
            let comp_key = cuda_key.key.compression_key.as_ref().unwrap();
            let decomp_key = cuda_key.key.decompression_key.as_ref().unwrap();
            let nsk = cuda_key.key.noise_squashing_key.as_ref().unwrap();
            let squashed_comp_key = cuda_key
                .key
                .noise_squashing_compression_key
                .as_ref()
                .unwrap();
            let (msg_mod, carry_mod) = (sks.message_modulus, sks.carry_modulus);
            let message_space = KeyStreamLayout::message_space(msg_mod).unwrap();

            for layout in [
                KeyStreamLayout::single_bit(),
                message_space.clone(),
                KeyStreamLayout::full_space(msg_mod, carry_mod).unwrap(),
            ] {
                let label = format!(
                    "{params}, {} bits per mask ciphertext",
                    layout.bits_per_ct()
                );
                let new_mask = || {
                    CudaOneTimePadFheSecretMask::new_random_with_layout(
                        Seed(1),
                        transciphering_key,
                        sks,
                        MASK_BITS,
                        layout.clone(),
                        streams,
                    )
                    .unwrap()
                };

                check(
                    &format!("one time pad new_random ({label})"),
                    || {
                        CudaOneTimePadFheSecretMask::get_new_random_with_layout_size_on_gpu(
                            transciphering_key,
                            sks,
                            MASK_BITS,
                            &layout,
                            streams,
                        )
                        .unwrap()
                    },
                    new_mask,
                );

                let mask = new_mask();

                check(
                    &format!("one time pad squash_noise ({label})"),
                    || mask.get_squash_noise_size_on_gpu(nsk, sks, streams),
                    || mask.squash_noise(nsk, sks, streams).unwrap(),
                );
                let squashed = mask.squash_noise(nsk, sks, streams).unwrap();
                check(
                    &format!("one time pad squashed mask compress ({label})"),
                    || squashed.get_compress_size_on_gpu(squashed_comp_key, streams),
                    || squashed.compress(squashed_comp_key, streams).unwrap(),
                );

                // Only a mask that uses the message space can be compressed for storage
                if layout == message_space {
                    check(
                        &format!("one time pad compress ({label})"),
                        || mask.get_compress_size_on_gpu(comp_key, streams),
                        || mask.compress(comp_key, streams).unwrap(),
                    );
                    let stored = mask.compress(comp_key, streams).unwrap();
                    check(
                        &format!("one time pad decompress ({label})"),
                        || {
                            CudaOneTimePadFheSecretMask::get_decompress_size_on_gpu(
                                &stored, decomp_key, streams,
                            )
                        },
                        || {
                            CudaOneTimePadFheSecretMask::decompress(&stored, decomp_key, streams)
                                .unwrap()
                        },
                    );
                }

                let plain_mask = mask.to_cpu(streams).decrypt(&ck.key.key.key);
                let input = OneTimePadPlainState::new(plain_mask)
                    .encrypt_bits(&[0xa5; (MASK_BITS / 8) as usize], MASK_BITS as usize)
                    .unwrap();
                let output_layout =
                    TranscipheringOutputLayout::radix(input.n_bits(), msg_mod).unwrap();

                // The estimate reads the session that the transciphering then advances
                let session = RefCell::new(CudaOneTimePadState::new(mask));
                check(
                    &format!("one time pad transcipher ({label})"),
                    || {
                        session
                            .borrow()
                            .get_transcipher_size_on_gpu(sks, &input, &output_layout, streams)
                            .unwrap()
                    },
                    || {
                        session
                            .borrow_mut()
                            .transcipher(sks, &input, &output_layout, streams)
                            .unwrap()
                    },
                );
            }
        });

        // The stateless transcipher of the high level API, which brings to the GPU of the server
        // key only the ciphertexts that encrypt the input, wherever the pad is held
        let plain_mask = OneTimePadPlainSecretMask::new(
            vec![0x5a; (MASK_BITS / 8) as usize],
            MASK_BITS as usize,
        );
        let mut plain_state = OneTimePadPlainState::new(plain_mask.clone());
        let input = plain_state.try_encrypt(0x1234_5678u32).unwrap();
        let gpu_mask = OneTimePadFheSecretMask::try_encrypt(plain_mask, &ck).unwrap();
        // Deserialized data stays on the CPU
        let cpu_mask: OneTimePadFheSecretMask =
            bincode::deserialize(&bincode::serialize(&gpu_mask).unwrap()).unwrap();
        assert_eq!(gpu_mask.current_device(), Device::CudaGpu);
        assert_eq!(cpu_mask.current_device(), Device::Cpu);
        for (pad_location, mask) in [("pad on the GPU", &gpu_mask), ("pad on the CPU", &cpu_mask)] {
            check(
                &format!("one time pad stateless transcipher ({params}, {pad_location})"),
                || mask.get_transcipher_size_on_gpu(&input).unwrap(),
                || mask.transcipher::<FheUint32>(&input).unwrap(),
            );
            check(
                &format!("one time pad high level compress ({params}, {pad_location})"),
                || mask.get_compress_size_on_gpu().unwrap(),
                || mask.compress().unwrap(),
            );
            check(
                &format!("one time pad high level squash_noise ({params}, {pad_location})"),
                || mask.get_squash_noise_size_on_gpu().unwrap(),
                || mask.squash_noise().unwrap(),
            );
        }

        // The steps of the pad worker of fhevm: the generation, the compression of the pad, and
        // the compression of its squashed version
        check(
            &format!("one time pad high level new_random ({params})"),
            || OneTimePadFheSecretMask::get_new_random_size_on_gpu(MASK_BITS).unwrap(),
            || OneTimePadFheSecretMask::new_random(Seed(2), MASK_BITS).unwrap(),
        );
        let generated = OneTimePadFheSecretMask::new_random(Seed(2), MASK_BITS).unwrap();
        let squashed = generated.squash_noise().unwrap();
        check(
            &format!("one time pad high level squashed mask compress ({params})"),
            || squashed.get_compress_size_on_gpu().unwrap(),
            || squashed.compress().unwrap(),
        );

        let stored = gpu_mask.compress().unwrap();
        check(
            &format!("one time pad high level decompress ({params})"),
            || stored.get_decompress_size_on_gpu().unwrap(),
            || stored.decompress().unwrap(),
        );
    }

    let failures = FAILURES.lock().unwrap();
    assert!(failures.is_empty(), "{}", failures.join("\n"));
}
