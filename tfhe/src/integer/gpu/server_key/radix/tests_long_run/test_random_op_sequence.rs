#[cfg(feature = "gpu-experimental-ops")]
use crate::core_crypto::gpu::CudaStreams;
use crate::integer::gpu::ciphertext::CudaUnsignedRadixCiphertext;
use crate::integer::gpu::server_key::radix::tests_long_run::{
    clear_shared_gpu_context_for_setup, install_shared_gpu_context_for_setup,
    OpSequenceGpuMultiDeviceFunctionExecutor, OpSequenceGpuOprfReRandExecutor,
};
use crate::integer::gpu::server_key::radix::tests_unsigned::create_gpu_parameterized_test;
use crate::integer::gpu::{CudaOprfServerKey, CudaServerKey};
use crate::integer::keycache::KEY_CACHE;
use crate::integer::oprf::OprfPrivateKey;
use crate::integer::server_key::radix_parallel::tests_long_run::test_random_op_sequence::{
    random_op_sequence_test, BinaryOpExecutor, ComparisonOpExecutor, DivRemOpExecutor,
    Log2OpExecutor, MatchValueExecutor, MatchValueOrExecutor, OprfBoundedExecutor,
    OprfCustomRangeExecutor, OprfExecutor, OverflowingOpExecutor, ScalarBinaryOpExecutor,
    ScalarComparisonOpExecutor, ScalarDivRemOpExecutor, ScalarOverflowingOpExecutor,
    SelectOpExecutor, UnaryOpExecutor,
};
use crate::integer::server_key::radix_parallel::tests_long_run::{
    get_user_defined_seed, RandomOpSequenceDataGenerator, NB_CTXT_LONG_RUN,
};
use crate::integer::{RadixCiphertext, RadixClientKey, ServerKey};
use crate::shortint::parameters::test_params::*;
use crate::shortint::parameters::*;
use crate::{ClientKey, CompressedServerKey, Tag};
use std::sync::Arc;

create_gpu_parameterized_test!(random_op_sequence);

#[cfg(feature = "gpu-debug-fake-multi-gpu")]
create_gpu_parameterized_test!(short_random_op_sequence);

#[allow(clippy::too_many_arguments)]
pub(crate) fn random_op_sequence_test_init_gpu<P>(
    param: P,
    binary_ops: &mut [(BinaryOpExecutor, impl Fn(u64, u64) -> u64, String)],
    unary_ops: &mut [(UnaryOpExecutor, impl Fn(u64) -> u64, String)],
    scalar_binary_ops: &mut [(ScalarBinaryOpExecutor, impl Fn(u64, u64) -> u64, String)],
    overflowing_ops: &mut [(
        OverflowingOpExecutor,
        impl Fn(u64, u64) -> (u64, bool),
        String,
    )],
    scalar_overflowing_ops: &mut [(
        ScalarOverflowingOpExecutor,
        impl Fn(u64, u64) -> (u64, bool),
        String,
    )],
    comparison_ops: &mut [(ComparisonOpExecutor, impl Fn(u64, u64) -> bool, String)],
    scalar_comparison_ops: &mut [(
        ScalarComparisonOpExecutor,
        impl Fn(u64, u64) -> bool,
        String,
    )],
    select_op: &mut [(SelectOpExecutor, impl Fn(bool, u64, u64) -> u64, String)],
    div_rem_op: &mut [(DivRemOpExecutor, impl Fn(u64, u64) -> (u64, u64), String)],
    scalar_div_rem_op: &mut [(
        ScalarDivRemOpExecutor,
        impl Fn(u64, u64) -> (u64, u64),
        String,
    )],
    log2_ops: &mut [(Log2OpExecutor, impl Fn(u64) -> u64, String)],
    match_value_ops: &mut [(MatchValueExecutor, String)],
    match_value_or_ops: &mut [(MatchValueOrExecutor, String)],
    oprf_ops: &mut [(OprfExecutor, String)],
    oprf_bounded_ops: &mut [(OprfBoundedExecutor, String)],
    oprf_custom_range_ops: &mut [(OprfCustomRangeExecutor, String)],
) -> (
    RadixClientKey,
    Arc<ServerKey>,
    RandomOpSequenceDataGenerator<u64, RadixCiphertext>,
)
where
    P: Into<TestParameters>,
{
    let param = param.into();
    let (cks0, mut sks) = KEY_CACHE.get_from_params(param);
    let oprf_private_key = OprfPrivateKey::new(&cks0);

    let cks = ClientKey::from_raw_parts(
        cks0.clone(),
        None,
        None,
        None,
        None,
        None,
        Some(oprf_private_key),
        None,
        Tag::default(),
    );
    let comp_sks = CompressedServerKey::new(&cks);
    sks.set_deterministic_pbs_execution(true);
    let sks = Arc::new(sks);

    println!("Setting up operations");
    let cks = RadixClientKey::from((cks0, NB_CTXT_LONG_RUN));

    let total_num_ops = binary_ops.len()
        + unary_ops.len()
        + scalar_binary_ops.len()
        + overflowing_ops.len()
        + scalar_overflowing_ops.len()
        + comparison_ops.len()
        + scalar_comparison_ops.len()
        + select_op.len()
        + div_rem_op.len()
        + scalar_div_rem_op.len()
        + log2_ops.len()
        + match_value_ops.len()
        + match_value_or_ops.len()
        + oprf_ops.len()
        + oprf_bounded_ops.len()
        + oprf_custom_range_ops.len();
    println!("Total num ops {total_num_ops}");

    let mut datagen = get_user_defined_seed().map_or_else(
        || RandomOpSequenceDataGenerator::<u64, RadixCiphertext>::new(total_num_ops, &cks),
        |seed| {
            RandomOpSequenceDataGenerator::<u64, RadixCiphertext>::new_with_seed(
                total_num_ops,
                seed,
                &cks,
            )
        },
    );

    println!("random_op_sequence_test::seed = {}", datagen.get_seed().0);

    install_shared_gpu_context_for_setup(&comp_sks, &mut datagen.deterministic_seeder);

    for x in binary_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in unary_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in scalar_binary_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in overflowing_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in scalar_overflowing_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in comparison_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in scalar_comparison_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in select_op.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in div_rem_op.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in scalar_div_rem_op.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in log2_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in match_value_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in match_value_or_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in oprf_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in oprf_bounded_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }
    for x in oprf_custom_range_ops.iter_mut() {
        x.0.setup(&cks, &comp_sks, &mut datagen.deterministic_seeder);
    }

    clear_shared_gpu_context_for_setup();

    (cks, sks, datagen)
}

/// Blocks kept from the right operand of the fused multiply-add. It has to be
/// narrower than the left one, which is what makes the operation asymmetric.
#[cfg(feature = "gpu-experimental-ops")]
const MUL_ADD_RHS_BLOCKS: usize = 4;
/// Message bits per block for the parameters these tests run on.
#[cfg(feature = "gpu-experimental-ops")]
const MUL_ADD_BITS_PER_BLOCK: u32 = 2;
#[cfg(feature = "gpu-experimental-ops")]
const MUL_ADD_RHS_BITS: u32 = MUL_ADD_RHS_BLOCKS as u32 * MUL_ADD_BITS_PER_BLOCK;
/// No extra rescaling, so the product drops exactly its low R blocks.
#[cfg(feature = "gpu-experimental-ops")]
const MUL_ADD_RESCALING: u32 = 0;
/// One output ulp is worth 2^0, so no column may be skipped. That costs some
/// bootstraps, but it makes the result the exact truncated product rather than
/// "exact or one ulp below", which this harness needs: it compares against the
/// clear model exactly and feeds every result back into the operand pool, so a
/// one-ulp drift would compound rather than being caught here.
#[cfg(feature = "gpu-experimental-ops")]
const MUL_ADD_PRECISION: u32 = 0;
#[cfg(feature = "gpu-experimental-ops")]
const MUL_ADD_SHIFT_BITS: u32 =
    (MUL_ADD_RHS_BLOCKS as u32 + MUL_ADD_RESCALING) * MUL_ADD_BITS_PER_BLOCK;

mod clear_functions {
    #![allow(non_upper_case_globals)]

    // Overflowing Ops Clear functions
    pub(crate) const clear_add: fn(u64, u64) -> u64 = |x, y| x.wrapping_add(y);
    pub(crate) const clear_sub: fn(u64, u64) -> u64 = |x, y| x.wrapping_sub(y);
    pub(crate) const clear_bitwise_and: fn(u64, u64) -> u64 = |x, y| x & y;
    pub(crate) const clear_bitwise_or: fn(u64, u64) -> u64 = |x, y| x | y;
    pub(crate) const clear_bitwise_xor: fn(u64, u64) -> u64 = |x, y| x ^ y;
    pub(crate) const clear_mul: fn(u64, u64) -> u64 = |x, y| x.wrapping_mul(y);
    // `mul_low_partial_sum` with no extra terms is the low half of the product,
    // which for a 64-bit radix is exactly a wrapping multiply.
    #[cfg(feature = "gpu-experimental-ops")]
    pub(crate) const clear_mul_low_partial_sum: fn(u64, u64) -> u64 = |x, y| x.wrapping_mul(y);
    // The fused multiply-add takes a right operand narrower than the left one,
    // so the executor keeps only its low MUL_ADD_RHS_BLOCKS blocks and this
    // masks the clear value the same way. `s = R + rescaling` low blocks are
    // then dropped from the product. The intermediate needs u128: the product
    // overflows u64 before the shift brings it back into range.
    #[cfg(feature = "gpu-experimental-ops")]
    pub(crate) const clear_mul_add_fixed_point: fn(u64, u64) -> u64 = |x, y| {
        let rhs = y & ((1u64 << super::MUL_ADD_RHS_BITS) - 1);
        (((x as u128) * (rhs as u128)) >> super::MUL_ADD_SHIFT_BITS) as u64
    };
    // Warning this rotate definition only works with 64-bit ciphertexts
    pub(crate) const clear_rotate_left: fn(u64, u64) -> u64 =
        |x: u64, y: u64| x.rotate_left(y as u32);
    // An overshift (amount >= number of bits) pushes every bit out, so a
    // logical shift returns 0.
    pub(crate) const clear_left_shift: fn(u64, u64) -> u64 =
        |x, y| if y >= 64 { 0 } else { x << y };
    // Warning this rotate definition only works with 64-bit ciphertexts
    pub(crate) const clear_rotate_right: fn(u64, u64) -> u64 =
        |x: u64, y: u64| x.rotate_right(y as u32);
    pub(crate) const clear_right_shift: fn(u64, u64) -> u64 =
        |x, y| if y >= 64 { 0 } else { x >> y };
    pub(crate) const clear_max: fn(u64, u64) -> u64 = |x: u64, y: u64| std::cmp::max(x, y);
    pub(crate) const clear_min: fn(u64, u64) -> u64 = |x: u64, y: u64| std::cmp::min(x, y);
    pub(crate) const clear_neg: fn(u64) -> u64 = |x: u64| x.wrapping_neg();
    pub(crate) const clear_bitnot: fn(u64) -> u64 = |x: u64| !x;
    //pub(crate) const clear_reverse_bits = |x: u64| x.reverse_bits();
    pub(crate) const clear_overflowing_add: fn(u64, u64) -> (u64, bool) =
        |x: u64, y: u64| -> (u64, bool) { x.overflowing_add(y) };
    pub(crate) const clear_overflowing_sub: fn(u64, u64) -> (u64, bool) =
        |x: u64, y: u64| -> (u64, bool) { x.overflowing_sub(y) };
    //pub(crate) const clear_overflowing_mul: fn(u64, u64) -> u64 = |x: u64, y: u64| -> (u64, bool)
    // { x.overflowing_mul(y) }; Comparison Ops Clear functions
    pub(crate) const clear_gt: fn(u64, u64) -> bool = |x: u64, y: u64| -> bool { x > y };
    pub(crate) const clear_ge: fn(u64, u64) -> bool = |x: u64, y: u64| -> bool { x >= y };
    pub(crate) const clear_lt: fn(u64, u64) -> bool = |x: u64, y: u64| -> bool { x < y };
    pub(crate) const clear_le: fn(u64, u64) -> bool = |x: u64, y: u64| -> bool { x <= y };
    pub(crate) const clear_eq: fn(u64, u64) -> bool = |x: u64, y: u64| -> bool { x == y };
    pub(crate) const clear_ne: fn(u64, u64) -> bool = |x: u64, y: u64| -> bool { x != y };
    // Select
    pub(crate) const clear_select: fn(bool, u64, u64) -> u64 =
        |b: bool, x: u64, y: u64| if b { x } else { y };
    // Div Rem Clear functions
    pub(crate) const clear_div_rem: fn(u64, u64) -> (u64, u64) =
        |x: u64, y: u64| -> (u64, u64) { (x.wrapping_div(y), x.wrapping_rem(y)) };
    pub(crate) const clear_ilog2: fn(u64) -> u64 = |x: u64| x.ilog2() as u64;
}

#[cfg(feature = "gpu-debug-fake-multi-gpu")]
fn short_random_op_sequence<P>(param: P)
where
    P: Into<TestParameters> + Clone,
{
    use clear_functions;
    println!("Running short random op sequence test");

    // Binary Ops Executors
    let add_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::add);
    let sub_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::sub);
    let bitwise_and_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::bitand);
    let bitwise_or_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::bitor);
    let bitwise_xor_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::bitxor);
    let mul_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::mul);
    #[cfg(feature = "gpu-experimental-ops")]
    let mul_low_partial_sum_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        |sks: &CudaServerKey,
         lhs: &CudaUnsignedRadixCiphertext,
         rhs: &CudaUnsignedRadixCiphertext,
         streams: &CudaStreams| { sks.mul_low_partial_sum(lhs, rhs, &[], true, streams) },
    );
    #[cfg(feature = "gpu-experimental-ops")]
    let mul_add_fixed_point_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        |sks: &CudaServerKey,
         lhs: &CudaUnsignedRadixCiphertext,
         rhs: &CudaUnsignedRadixCiphertext,
         streams: &CudaStreams| {
            // Narrow the right operand to the asymmetric shape the operation
            // needs. The output keeps the left operand's width, so nothing has
            // to be cast back.
            let rhs_narrow: CudaUnsignedRadixCiphertext =
                sks.trim_radix_blocks_msb(rhs, NB_CTXT_LONG_RUN - MUL_ADD_RHS_BLOCKS, streams);
            sks.mul_add_fixed_point_with_rescaling(
                lhs,
                &rhs_narrow,
                None,
                MUL_ADD_RESCALING,
                MUL_ADD_PRECISION,
                streams,
            )
        },
    );

    // Binary Ops Clear functions
    #[allow(clippy::type_complexity)]
    let mut binary_ops: Vec<(BinaryOpExecutor, &dyn Fn(u64, u64) -> u64, String)> = vec![
        (
            Box::new(add_executor),
            &clear_functions::clear_add,
            "add".to_string(),
        ),
        (
            Box::new(sub_executor),
            &clear_functions::clear_sub,
            "sub".to_string(),
        ),
        (
            Box::new(bitwise_and_executor),
            &clear_functions::clear_bitwise_and,
            "bitand".to_string(),
        ),
        (
            Box::new(bitwise_or_executor),
            &clear_functions::clear_bitwise_or,
            "bitor".to_string(),
        ),
        (
            Box::new(bitwise_xor_executor),
            &clear_functions::clear_bitwise_xor,
            "bitxor".to_string(),
        ),
        (
            Box::new(mul_executor),
            &clear_functions::clear_mul,
            "mul".to_string(),
        ),
    ];
    #[cfg(feature = "gpu-experimental-ops")]
    binary_ops.extend([
        (
            Box::new(mul_low_partial_sum_executor) as BinaryOpExecutor,
            &clear_functions::clear_mul_low_partial_sum as &dyn Fn(u64, u64) -> u64,
            "mul low partial sum".to_string(),
        ),
        (
            Box::new(mul_add_fixed_point_executor) as BinaryOpExecutor,
            &clear_functions::clear_mul_add_fixed_point,
            "mul add fixed point".to_string(),
        ),
    ]);

    let mut unary_ops: Vec<(UnaryOpExecutor, &dyn Fn(u64) -> u64, String)> = vec![];
    let mut scalar_binary_ops: Vec<(ScalarBinaryOpExecutor, &dyn Fn(u64, u64) -> u64, String)> =
        vec![];
    let mut overflowing_ops: Vec<(
        OverflowingOpExecutor,
        &dyn Fn(u64, u64) -> (u64, bool),
        String,
    )> = vec![];
    let mut scalar_overflowing_ops: Vec<(
        ScalarOverflowingOpExecutor,
        &dyn Fn(u64, u64) -> (u64, bool),
        String,
    )> = vec![];
    let mut comparison_ops: Vec<(ComparisonOpExecutor, &dyn Fn(u64, u64) -> bool, String)> = vec![];
    let mut scalar_comparison_ops: Vec<(
        ScalarComparisonOpExecutor,
        &dyn Fn(u64, u64) -> bool,
        String,
    )> = vec![];

    // Select Executor
    let select_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::if_then_else);

    #[allow(clippy::type_complexity)]
    let mut select_op: Vec<(SelectOpExecutor, &dyn Fn(bool, u64, u64) -> u64, String)> = vec![(
        Box::new(select_executor),
        &clear_functions::clear_select,
        "select".to_string(),
    )];

    // Div executors. Goldschmidt division returns the same (quotient, remainder)
    // pair as div rem, so it shares the clear function.
    let div_rem_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::div_rem);
    #[cfg(feature = "gpu-experimental-ops")]
    let goldschmidt_division_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::goldschmidt_division);
    #[allow(clippy::type_complexity)]
    let mut div_rem_op: Vec<(DivRemOpExecutor, &dyn Fn(u64, u64) -> (u64, u64), String)> = vec![(
        Box::new(div_rem_executor),
        &clear_functions::clear_div_rem,
        "div rem".to_string(),
    )];
    #[cfg(feature = "gpu-experimental-ops")]
    div_rem_op.push((
        Box::new(goldschmidt_division_executor) as DivRemOpExecutor,
        &clear_functions::clear_div_rem,
        "goldschmidt division".to_string(),
    ));

    // Scalar Div executor
    let scalar_div_rem_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_div_rem);
    #[allow(clippy::type_complexity)]
    let mut scalar_div_rem_op: Vec<(
        ScalarDivRemOpExecutor,
        &dyn Fn(u64, u64) -> (u64, u64),
        String,
    )> = vec![(
        Box::new(scalar_div_rem_executor),
        &clear_functions::clear_div_rem,
        "scalar div rem".to_string(),
    )];

    // Log2/Hamming weight ops
    let ilog2_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::ilog2);

    #[allow(clippy::type_complexity)]
    let mut log2_ops: Vec<(Log2OpExecutor, &dyn Fn(u64) -> u64, String)> = vec![(
        Box::new(ilog2_executor),
        &clear_functions::clear_ilog2,
        "ilog2".to_string(),
    )];

    let mut match_value_ops: Vec<(MatchValueExecutor, String)> = vec![];
    let mut match_value_or_ops: Vec<(MatchValueOrExecutor, String)> = vec![];

    let mut oprf_ops: Vec<(OprfExecutor, String)> = vec![];
    let mut oprf_bounded_ops: Vec<(OprfBoundedExecutor, String)> = vec![];
    let mut oprf_custom_range_ops: Vec<(OprfCustomRangeExecutor, String)> = vec![];

    let (cks, sks, mut datagen) = random_op_sequence_test_init_gpu(
        param,
        &mut binary_ops,
        &mut unary_ops,
        &mut scalar_binary_ops,
        &mut overflowing_ops,
        &mut scalar_overflowing_ops,
        &mut comparison_ops,
        &mut scalar_comparison_ops,
        &mut select_op,
        &mut div_rem_op,
        &mut scalar_div_rem_op,
        &mut log2_ops,
        &mut match_value_ops,
        &mut match_value_or_ops,
        &mut oprf_ops,
        &mut oprf_bounded_ops,
        &mut oprf_custom_range_ops,
    );

    random_op_sequence_test(
        &mut datagen,
        &cks,
        &sks,
        &mut binary_ops,
        &mut unary_ops,
        &mut scalar_binary_ops,
        &mut overflowing_ops,
        &mut scalar_overflowing_ops,
        &mut comparison_ops,
        &mut scalar_comparison_ops,
        &mut select_op,
        &mut div_rem_op,
        &mut scalar_div_rem_op,
        &mut log2_ops,
        &mut match_value_ops,
        &mut match_value_or_ops,
        &mut oprf_ops,
        &mut oprf_bounded_ops,
        &mut oprf_custom_range_ops,
    );
}

fn random_op_sequence<P>(param: P)
where
    P: Into<TestParameters> + Clone,
{
    use clear_functions;

    println!("Running random op sequence test");

    // Binary Ops Executors
    let add_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::add);
    let sub_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::sub);
    let bitwise_and_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::bitand);
    let bitwise_or_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::bitor);
    let bitwise_xor_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::bitxor);
    let mul_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::mul);
    #[cfg(feature = "gpu-experimental-ops")]
    let mul_low_partial_sum_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        |sks: &CudaServerKey,
         lhs: &CudaUnsignedRadixCiphertext,
         rhs: &CudaUnsignedRadixCiphertext,
         streams: &CudaStreams| { sks.mul_low_partial_sum(lhs, rhs, &[], true, streams) },
    );
    #[cfg(feature = "gpu-experimental-ops")]
    let mul_add_fixed_point_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        |sks: &CudaServerKey,
         lhs: &CudaUnsignedRadixCiphertext,
         rhs: &CudaUnsignedRadixCiphertext,
         streams: &CudaStreams| {
            // Narrow the right operand to the asymmetric shape the operation
            // needs. The output keeps the left operand's width, so nothing has
            // to be cast back.
            let rhs_narrow: CudaUnsignedRadixCiphertext =
                sks.trim_radix_blocks_msb(rhs, NB_CTXT_LONG_RUN - MUL_ADD_RHS_BLOCKS, streams);
            sks.mul_add_fixed_point_with_rescaling(
                lhs,
                &rhs_narrow,
                None,
                MUL_ADD_RESCALING,
                MUL_ADD_PRECISION,
                streams,
            )
        },
    );
    let rotate_left_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::rotate_left);
    let left_shift_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::left_shift);
    let rotate_right_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::rotate_right);
    let right_shift_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::right_shift);
    let max_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::max);
    let min_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::min);

    // Binary Ops Clear functions
    #[allow(clippy::type_complexity)]
    let mut binary_ops: Vec<(BinaryOpExecutor, &dyn Fn(u64, u64) -> u64, String)> = vec![
        (
            Box::new(add_executor),
            &clear_functions::clear_add,
            "add".to_string(),
        ),
        (
            Box::new(sub_executor),
            &clear_functions::clear_sub,
            "sub".to_string(),
        ),
        (
            Box::new(bitwise_and_executor),
            &clear_functions::clear_bitwise_and,
            "bitand".to_string(),
        ),
        (
            Box::new(bitwise_or_executor),
            &clear_functions::clear_bitwise_or,
            "bitor".to_string(),
        ),
        (
            Box::new(bitwise_xor_executor),
            &clear_functions::clear_bitwise_xor,
            "bitxor".to_string(),
        ),
        (
            Box::new(mul_executor),
            &clear_functions::clear_mul,
            "mul".to_string(),
        ),
        (
            Box::new(rotate_left_executor),
            &clear_functions::clear_rotate_left,
            "rotate left".to_string(),
        ),
        (
            Box::new(left_shift_executor),
            &clear_functions::clear_left_shift,
            "left shift".to_string(),
        ),
        (
            Box::new(rotate_right_executor),
            &clear_functions::clear_rotate_right,
            "rotate right".to_string(),
        ),
        (
            Box::new(right_shift_executor),
            &clear_functions::clear_right_shift,
            "right shift".to_string(),
        ),
        (
            Box::new(max_executor),
            &clear_functions::clear_max,
            "max".to_string(),
        ),
        (
            Box::new(min_executor),
            &clear_functions::clear_min,
            "min".to_string(),
        ),
    ];
    #[cfg(feature = "gpu-experimental-ops")]
    binary_ops.extend([
        (
            Box::new(mul_low_partial_sum_executor) as BinaryOpExecutor,
            &clear_functions::clear_mul_low_partial_sum as &dyn Fn(u64, u64) -> u64,
            "mul low partial sum".to_string(),
        ),
        (
            Box::new(mul_add_fixed_point_executor) as BinaryOpExecutor,
            &clear_functions::clear_mul_add_fixed_point,
            "mul add fixed point".to_string(),
        ),
    ]);

    // Unary Ops Executors
    let neg_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaServerKey::neg::<CudaUnsignedRadixCiphertext>,
    );
    let bitnot_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaServerKey::bitnot::<CudaUnsignedRadixCiphertext>,
    );
    //let reverse_bits_executor =
    // OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::reverse_bits); Unary Ops Clear
    // functions

    #[allow(clippy::type_complexity)]
    let mut unary_ops: Vec<(UnaryOpExecutor, &dyn Fn(u64) -> u64, String)> = vec![
        (
            Box::new(neg_executor),
            &clear_functions::clear_neg,
            "neg".to_string(),
        ),
        (
            Box::new(bitnot_executor),
            &clear_functions::clear_bitnot,
            "bitnot".to_string(),
        ),
        //(
        //    Box::new(reverse_bits_executor),
        //    &clear_reverse_bits,
        //    "reverse bits".to_string(),
        //),
    ];

    // Scalar binary Ops Executors
    let scalar_add_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_add);
    let scalar_sub_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_sub);
    let scalar_bitwise_and_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_bitand);
    let scalar_bitwise_or_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_bitor);
    let scalar_bitwise_xor_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_bitxor);
    let scalar_mul_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_mul);
    let scalar_rotate_left_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_rotate_left);
    let scalar_left_shift_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_left_shift);
    let scalar_rotate_right_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_rotate_right);
    let scalar_right_shift_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_right_shift);

    #[allow(clippy::type_complexity)]
    let mut scalar_binary_ops: Vec<(ScalarBinaryOpExecutor, &dyn Fn(u64, u64) -> u64, String)> = vec![
        (
            Box::new(scalar_add_executor),
            &clear_functions::clear_add,
            "scalar add".to_string(),
        ),
        (
            Box::new(scalar_sub_executor),
            &clear_functions::clear_sub,
            "scalar sub".to_string(),
        ),
        (
            Box::new(scalar_bitwise_and_executor),
            &clear_functions::clear_bitwise_and,
            "scalar bitand".to_string(),
        ),
        (
            Box::new(scalar_bitwise_or_executor),
            &clear_functions::clear_bitwise_or,
            "scalar bitor".to_string(),
        ),
        (
            Box::new(scalar_bitwise_xor_executor),
            &clear_functions::clear_bitwise_xor,
            "scalar bitxor".to_string(),
        ),
        (
            Box::new(scalar_mul_executor),
            &clear_functions::clear_mul,
            "scalar mul".to_string(),
        ),
        (
            Box::new(scalar_rotate_left_executor),
            &clear_functions::clear_rotate_left,
            "scalar rotate left".to_string(),
        ),
        (
            Box::new(scalar_left_shift_executor),
            &clear_functions::clear_left_shift,
            "scalar left shift".to_string(),
        ),
        (
            Box::new(scalar_rotate_right_executor),
            &clear_functions::clear_rotate_right,
            "scalar rotate right".to_string(),
        ),
        (
            Box::new(scalar_right_shift_executor),
            &clear_functions::clear_right_shift,
            "scalar right shift".to_string(),
        ),
    ];

    // Overflowing Ops Executors
    let overflowing_add_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::unsigned_overflowing_add);
    let overflowing_sub_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::unsigned_overflowing_sub);
    //let overflowing_mul_executor =
    //    OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::unsigned_overflowing_mul);

    #[allow(clippy::type_complexity)]
    let mut overflowing_ops: Vec<(
        OverflowingOpExecutor,
        &dyn Fn(u64, u64) -> (u64, bool),
        String,
    )> = vec![
        (
            Box::new(overflowing_add_executor),
            &clear_functions::clear_overflowing_add,
            "overflowing add".to_string(),
        ),
        (
            Box::new(overflowing_sub_executor),
            &clear_functions::clear_overflowing_sub,
            "overflowing sub".to_string(),
        ),
        //(
        //    Box::new(overflowing_mul_executor),
        //    &clear_overflowing_mul,
        //    "overflowing mul".to_string(),
        //),
    ];

    // Scalar Overflowing Ops Executors
    let overflowing_scalar_add_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaServerKey::unsigned_overflowing_scalar_add,
    );
    //    let overflowing_scalar_sub_executor =
    //        OpSequenceGpuMultiDeviceFunctionExecutor::new(&
    // CudaServerKey::unsigned_overflowing_scalar_sub);

    #[allow(clippy::type_complexity)]
    let mut scalar_overflowing_ops: Vec<(
        ScalarOverflowingOpExecutor,
        &dyn Fn(u64, u64) -> (u64, bool),
        String,
    )> = vec![
        (
            Box::new(overflowing_scalar_add_executor),
            &clear_functions::clear_overflowing_add,
            "overflowing scalar add".to_string(),
        ),
        //(
        //    Box::new(overflowing_scalar_sub_executor),
        //    &clear_overflowing_sub,
        //    "overflowing scalar sub".to_string(),
        //),
    ];

    // Comparison Ops Executors
    let gt_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::gt);
    let ge_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::ge);
    let lt_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::lt);
    let le_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::le);
    let eq_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::eq);
    let ne_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::ne);

    #[allow(clippy::type_complexity)]
    let mut comparison_ops: Vec<(ComparisonOpExecutor, &dyn Fn(u64, u64) -> bool, String)> = vec![
        (
            Box::new(gt_executor),
            &clear_functions::clear_gt,
            "gt".to_string(),
        ),
        (
            Box::new(ge_executor),
            &clear_functions::clear_ge,
            "ge".to_string(),
        ),
        (
            Box::new(lt_executor),
            &clear_functions::clear_lt,
            "lt".to_string(),
        ),
        (
            Box::new(le_executor),
            &clear_functions::clear_le,
            "le".to_string(),
        ),
        (
            Box::new(eq_executor),
            &clear_functions::clear_eq,
            "eq".to_string(),
        ),
        (
            Box::new(ne_executor),
            &clear_functions::clear_ne,
            "ne".to_string(),
        ),
    ];

    // Scalar Comparison Ops Executors
    let scalar_gt_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_gt);
    let scalar_ge_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_ge);
    let scalar_lt_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_lt);
    let scalar_le_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_le);
    let scalar_eq_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_eq);
    let scalar_ne_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_ne);

    #[allow(clippy::type_complexity)]
    let mut scalar_comparison_ops: Vec<(
        ScalarComparisonOpExecutor,
        &dyn Fn(u64, u64) -> bool,
        String,
    )> = vec![
        (
            Box::new(scalar_gt_executor),
            &clear_functions::clear_gt,
            "scalar gt".to_string(),
        ),
        (
            Box::new(scalar_ge_executor),
            &clear_functions::clear_ge,
            "scalar ge".to_string(),
        ),
        (
            Box::new(scalar_lt_executor),
            &clear_functions::clear_lt,
            "scalar lt".to_string(),
        ),
        (
            Box::new(scalar_le_executor),
            &clear_functions::clear_le,
            "scalar le".to_string(),
        ),
        (
            Box::new(scalar_eq_executor),
            &clear_functions::clear_eq,
            "scalar eq".to_string(),
        ),
        (
            Box::new(scalar_ne_executor),
            &clear_functions::clear_ne,
            "scalar ne".to_string(),
        ),
    ];

    // Select Executor
    let select_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::if_then_else);

    #[allow(clippy::type_complexity)]
    let mut select_op: Vec<(SelectOpExecutor, &dyn Fn(bool, u64, u64) -> u64, String)> = vec![(
        Box::new(select_executor),
        &clear_functions::clear_select,
        "select".to_string(),
    )];

    // Div executors. Goldschmidt division returns the same (quotient, remainder)
    // pair as div rem, so it shares the clear function.
    let div_rem_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::div_rem);
    #[cfg(feature = "gpu-experimental-ops")]
    let goldschmidt_division_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::goldschmidt_division);
    #[allow(clippy::type_complexity)]
    let mut div_rem_op: Vec<(DivRemOpExecutor, &dyn Fn(u64, u64) -> (u64, u64), String)> = vec![(
        Box::new(div_rem_executor),
        &clear_functions::clear_div_rem,
        "div rem".to_string(),
    )];
    #[cfg(feature = "gpu-experimental-ops")]
    div_rem_op.push((
        Box::new(goldschmidt_division_executor) as DivRemOpExecutor,
        &clear_functions::clear_div_rem,
        "goldschmidt division".to_string(),
    ));

    // Scalar Div executor
    let scalar_div_rem_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::scalar_div_rem);
    #[allow(clippy::type_complexity)]
    let mut scalar_div_rem_op: Vec<(
        ScalarDivRemOpExecutor,
        &dyn Fn(u64, u64) -> (u64, u64),
        String,
    )> = vec![(
        Box::new(scalar_div_rem_executor),
        &clear_functions::clear_div_rem,
        "scalar div rem".to_string(),
    )];

    // Log2/Hamming weight ops
    let ilog2_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::ilog2);
    let count_zeros_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::count_zeros);
    let count_ones_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::count_ones);
    let clear_count_zeros = |x: u64| x.count_zeros() as u64;
    let clear_count_ones = |x: u64| x.count_ones() as u64;

    #[allow(clippy::type_complexity)]
    let mut log2_ops: Vec<(Log2OpExecutor, &dyn Fn(u64) -> u64, String)> = vec![
        (
            Box::new(ilog2_executor),
            &clear_functions::clear_ilog2,
            "ilog2".to_string(),
        ),
        (
            Box::new(count_zeros_executor),
            &clear_count_zeros,
            "count zeros".to_string(),
        ),
        (
            Box::new(count_ones_executor),
            &clear_count_ones,
            "count ones".to_string(),
        ),
    ];

    // Match Value Executor
    let match_value_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::match_value);
    let mut match_value_ops: Vec<(MatchValueExecutor, String)> =
        vec![(Box::new(match_value_executor), "match_value".to_string())];

    // Match Value Or Executor
    let match_value_or_executor =
        OpSequenceGpuMultiDeviceFunctionExecutor::new(&CudaServerKey::match_value_or);
    let mut match_value_or_ops: Vec<(MatchValueOrExecutor, String)> = vec![(
        Box::new(match_value_or_executor),
        "match_value_or".to_string(),
    )];

    // OPRF Executors
    let oprf_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_integer,
    );
    let oprf_bounded_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_integer_bounded,
    );
    let oprf_custom_range_executor = OpSequenceGpuMultiDeviceFunctionExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_custom_range,
    );

    // OPRF + re-randomization Executors
    let oprf_rerand_executor = OpSequenceGpuOprfReRandExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_integer_and_re_randomize,
    );
    let oprf_bounded_rerand_executor = OpSequenceGpuOprfReRandExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_integer_bounded_and_re_randomize,
    );
    let oprf_custom_range_rerand_executor = OpSequenceGpuOprfReRandExecutor::new(
        &CudaOprfServerKey::par_generate_oblivious_pseudo_random_unsigned_custom_range_and_re_randomize,
    );

    let mut oprf_ops: Vec<(OprfExecutor, String)> = vec![
        (
            Box::new(oprf_executor),
            "par_generate_oblivious_pseudo_random_unsigned_integer".to_string(),
        ),
        (
            Box::new(oprf_rerand_executor),
            "par_generate_oblivious_pseudo_random_unsigned_integer_and_re_randomize".to_string(),
        ),
    ];

    let mut oprf_bounded_ops: Vec<(OprfBoundedExecutor, String)> = vec![
        (
            Box::new(oprf_bounded_executor),
            "par_generate_oblivious_pseudo_random_unsigned_integer_bounded".to_string(),
        ),
        (
            Box::new(oprf_bounded_rerand_executor),
            "par_generate_oblivious_pseudo_random_unsigned_integer_bounded_and_re_randomize"
                .to_string(),
        ),
    ];

    let mut oprf_custom_range_ops: Vec<(OprfCustomRangeExecutor, String)> = vec![
        (
            Box::new(oprf_custom_range_executor),
            "par_generate_oblivious_pseudo_random_unsigned_custom_range".to_string(),
        ),
        (
            Box::new(oprf_custom_range_rerand_executor),
            "par_generate_oblivious_pseudo_random_unsigned_custom_range_and_re_randomize"
                .to_string(),
        ),
    ];

    let (cks, sks, mut datagen) = random_op_sequence_test_init_gpu(
        param,
        &mut binary_ops,
        &mut unary_ops,
        &mut scalar_binary_ops,
        &mut overflowing_ops,
        &mut scalar_overflowing_ops,
        &mut comparison_ops,
        &mut scalar_comparison_ops,
        &mut select_op,
        &mut div_rem_op,
        &mut scalar_div_rem_op,
        &mut log2_ops,
        &mut match_value_ops,
        &mut match_value_or_ops,
        &mut oprf_ops,
        &mut oprf_bounded_ops,
        &mut oprf_custom_range_ops,
    );

    random_op_sequence_test(
        &mut datagen,
        &cks,
        &sks,
        &mut binary_ops,
        &mut unary_ops,
        &mut scalar_binary_ops,
        &mut overflowing_ops,
        &mut scalar_overflowing_ops,
        &mut comparison_ops,
        &mut scalar_comparison_ops,
        &mut select_op,
        &mut div_rem_op,
        &mut scalar_div_rem_op,
        &mut log2_ops,
        &mut match_value_ops,
        &mut match_value_or_ops,
        &mut oprf_ops,
        &mut oprf_bounded_ops,
        &mut oprf_custom_range_ops,
    );
}
