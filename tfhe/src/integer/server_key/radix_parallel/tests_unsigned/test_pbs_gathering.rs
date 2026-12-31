use crate::integer::keycache::KEY_CACHE;
use crate::integer::{BooleanBlock, RadixCiphertext, RadixClientKey};
use crate::shortint::atomic_pattern::pbs_gathering::test_support::{
    always_gather, atomic_pattern_address, take_batches_of, with_pbs_gathering_config,
};
use crate::shortint::parameters::test_params::{
    TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
    TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
};
use crate::shortint::parameters::AtomicPatternParameters;
use rand::Rng;
use rayon::prelude::*;

/// Several operations at once, with the PBS calls of their blocks gathered into batches under the
/// unchanged integer algorithms: the same ciphertexts as with one PBS a call.
#[test]
fn test_integer_operations_with_gathered_pbs() {
    const NUM_BLOCKS: usize = 16;
    const OPERATION_COUNT: usize = 6;

    let params: [AtomicPatternParameters; 3] = [
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.into(),
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128.into(),
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128.into(),
    ];
    let pool = rayon::ThreadPoolBuilder::new()
        .num_threads(16)
        .build()
        .unwrap();
    let mut rng = rand::thread_rng();

    for param in params {
        let (cks, sks) = KEY_CACHE.get_from_params(param);
        let cks = RadixClientKey::from((cks, NUM_BLOCKS));

        let clears: Vec<(u32, u32)> = (0..OPERATION_COUNT).map(|_| rng.gen()).collect();
        let operands: Vec<(RadixCiphertext, RadixCiphertext)> = clears
            .iter()
            .map(|&(lhs, rhs)| (cks.encrypt(lhs), cks.encrypt(rhs)))
            .collect();

        type Outputs = (
            RadixCiphertext,
            RadixCiphertext,
            RadixCiphertext,
            BooleanBlock,
        );
        let run = || -> Vec<Outputs> {
            pool.install(|| {
                operands
                    .par_iter()
                    .map(|(lhs, rhs)| {
                        (
                            sks.add_parallelized(lhs, rhs),
                            sks.mul_parallelized(lhs, rhs),
                            sks.bitand_parallelized(lhs, rhs),
                            sks.gt_parallelized(lhs, rhs),
                        )
                    })
                    .collect()
            })
        };

        let expected = with_pbs_gathering_config(None, run);
        for ((lhs, rhs), (add, mul, bitand, gt)) in clears.iter().zip(&expected) {
            assert_eq!(cks.decrypt::<u32>(add), lhs.wrapping_add(*rhs));
            assert_eq!(cks.decrypt::<u32>(mul), lhs.wrapping_mul(*rhs));
            assert_eq!(cks.decrypt::<u32>(bitand), lhs & rhs);
            assert_eq!(cks.decrypt_bool(gt), lhs > rhs);
        }

        let key = atomic_pattern_address(&sks.key.atomic_pattern);
        for max_batch_size in [8, 32] {
            let (results, batches) =
                with_pbs_gathering_config(Some(always_gather(max_batch_size)), || {
                    (run(), take_batches_of(&[key]))
                });

            assert!(results == expected, "{param:?}, {max_batch_size}");
            assert!(
                batches.iter().any(|batch| batch.size > 1),
                "{param:?}: no batch of several PBS"
            );
        }
    }
}
