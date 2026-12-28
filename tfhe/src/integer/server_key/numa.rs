use super::ServerKey;
use crate::shortint::numa::NumaTopology;

impl ServerKey {
    /// Returns this server key with one copy of its keyswitching and bootstrapping keys per node
    /// of `topology`, each in the memory of its node.
    ///
    /// Every bootstrap of the returned key reads the copy of the node of the CPU its thread runs
    /// on, so that the parallel algorithms read the copy of their node wherever their rayon
    /// tasks run. Run them on a pool from [`NumaTopology::pinned_thread_pool_builder`]. See
    /// [`crate::shortint::ServerKey::replicate_on_numa_nodes`] for the placement of the copies,
    /// the errors and the operations it does not support.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::integer::gen_keys_radix;
    /// use tfhe::shortint::numa::NumaTopology;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS;
    ///
    /// // 8 bits in 4 blocks of 2 bits
    /// let (cks, sks) = gen_keys_radix(PARAM_MESSAGE_2_CARRY_2_KS_PBS, 4);
    ///
    /// let topology = NumaTopology::detect().unwrap();
    /// let sks = sks.replicate_on_numa_nodes(&topology).unwrap();
    /// let pool = topology.pinned_thread_pool_builder().build().unwrap();
    ///
    /// let ct1 = cks.encrypt(100u64);
    /// let ct2 = cks.encrypt(55u64);
    /// let ct_res = pool.install(|| sks.add_parallelized(&ct1, &ct2));
    /// let res: u64 = cks.decrypt(&ct_res);
    /// assert_eq!(res, 155);
    /// ```
    pub fn replicate_on_numa_nodes(&self, topology: &NumaTopology) -> crate::Result<Self> {
        self.key
            .replicate_on_numa_nodes(topology)
            .map(Self::from_raw_parts)
    }
}

#[cfg(test)]
mod tests {
    use crate::integer::keycache::KEY_CACHE;
    use crate::integer::RadixCiphertext;
    use crate::shortint::atomic_pattern::pbs_gathering::test_support::{
        always_gather, take_batches_of, with_pbs_gathering_config,
    };
    use crate::shortint::atomic_pattern::pbs_gathering::PbsGatheringConfig;
    use crate::shortint::numa::server_key::replicated_copy_addresses;
    use crate::shortint::numa::NumaTopology;
    use crate::shortint::parameters::test_params::TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    use crate::shortint::parameters::AtomicPatternParameters;
    #[cfg(feature = "experimental")]
    use crate::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_SECURITY_160_2M128;

    /// The integer operations of the replicated key, on a pinned pool of several (fake) nodes
    /// and with PBS gathering configured by `gathering`, give the outputs of the plain key, bit
    /// for bit.
    fn operations_on_replicated_key(
        params: impl Into<AtomicPatternParameters>,
        gathering: Option<PbsGatheringConfig>,
    ) {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let (cks, sks) = KEY_CACHE.get_from_params(params);
        let replicated = sks.replicate_on_numa_nodes(&topology).unwrap();
        let pool = topology.pinned_thread_pool_builder().build().unwrap();

        // 16 bits in 8 blocks of 2 bits
        let num_blocks = 8;
        let (clear1, clear2) = (51_234u64, 4_321u64);
        let ct1 = cks.encrypt_radix(clear1, num_blocks);
        let ct2 = cks.encrypt_radix(clear2, num_blocks);

        let operations = |sks: &crate::integer::ServerKey| {
            (
                sks.add_parallelized(&ct1, &ct2),
                sks.mul_parallelized(&ct1, &ct2),
                sks.bitand_parallelized(&ct1, &ct2),
                sks.scalar_right_shift_parallelized(&ct1, 3u64),
                sks.gt_parallelized(&ct1, &ct2)
                    .into_radix::<RadixCiphertext>(1, sks),
            )
        };
        let copy_addresses = replicated_copy_addresses(&replicated.key.atomic_pattern);

        let expected = with_pbs_gathering_config(None, || operations(&sks));
        let (outputs, batches) = with_pbs_gathering_config(gathering, || {
            (
                pool.install(|| operations(&replicated)),
                take_batches_of(&copy_addresses),
            )
        });

        let decrypt = |ct: &RadixCiphertext| -> u64 { cks.decrypt_radix(ct) };
        assert_eq!(decrypt(&outputs.0), (clear1 + clear2) % (1 << 16));
        assert_eq!(decrypt(&outputs.1), (clear1 * clear2) % (1 << 16));
        assert_eq!(decrypt(&outputs.2), clear1 & clear2);
        assert_eq!(decrypt(&outputs.3), clear1 >> 3);
        assert_eq!(decrypt(&outputs.4), u64::from(clear1 > clear2));
        assert_eq!(outputs, expected);
        if gathering.is_some() {
            assert!(
                batches.iter().any(|batch| batch.size > 1),
                "no batch of several PBS"
            );
        }
    }

    #[test]
    fn test_integer_operations_on_replicated_key() {
        operations_on_replicated_key(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128, None);
    }

    #[test]
    fn test_integer_operations_on_replicated_key_with_gathered_pbs() {
        operations_on_replicated_key(
            TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
            Some(always_gather(8)),
        );
    }

    /// The experimental KS32 set with a one-hot keyswitch key at 160 bits
    #[cfg(feature = "experimental")]
    #[test]
    fn test_integer_operations_on_replicated_key_with_gathered_pbs_ks32_one_hot_160() {
        operations_on_replicated_key(
            PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_SECURITY_160_2M128,
            Some(always_gather(8)),
        );
    }
}
