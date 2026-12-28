//! One copy of a server key per NUMA node.

use super::{sys, NumaTopology};
use crate::core_crypto::prelude::{LweDimension, MsDecompressionType, UnsignedInteger};
use crate::shortint::atomic_pattern::{
    AtomicPattern, AtomicPatternKind, AtomicPatternMut, AtomicPatternServerKey,
};
use crate::shortint::ciphertext::CompressedModulusSwitchedCiphertext;
use crate::shortint::server_key::{
    LookupTableOwned, LookupTableSize, ManyLookupTableOwned, ModulusSwitchConfiguration,
    ShortintBootstrappingKey,
};
use crate::shortint::{Ciphertext, CiphertextModulus, EncryptionKeyChoice, ServerKey};
use std::sync::Arc;

impl ServerKey {
    /// Returns this server key with one copy of its keyswitching and bootstrapping keys per node
    /// of `topology`, each in the memory of its node.
    ///
    /// Each copy is written by a thread bound to its node, then its memory is bound to the node
    /// (`mbind`), so that the automatic NUMA balancing of the kernel does not move it. The
    /// placement is best effort: where the system refuses to bind memory (as the default profile
    /// of Docker does without the `SYS_NICE` capability), the copies are where the memory policy
    /// of the process puts the pages first written by a thread of the node, which is on the node
    /// by default, and the kernel may move them later. The results are the same in any case. Every
    /// lookup table evaluation of the returned key reads the copy of the node of the CPU its
    /// thread runs on: the operations of shortint and integer run on it unchanged, wherever
    /// their rayon tasks run. Run them on a pool from
    /// [`NumaTopology::pinned_thread_pool_builder`], so that a thread does not move to another
    /// node in the middle of an evaluation and its buffers stay in the memory of its node.
    ///
    /// With the gathering of PBS calls into batches on
    /// ([`set_pbs_gathering_config`](crate::shortint::atomic_pattern::pbs_gathering::set_pbs_gathering_config)),
    /// a thread gathers its PBS for the copy of its node and evaluates their batches with it.
    ///
    /// With a single node, the returned key is a copy of this one. Otherwise:
    ///
    /// - this key must use the Standard or the KeySwitch32 atomic pattern;
    /// - the returned key takes one copy of the keys per node, besides this key, which can be
    ///   dropped afterwards to free its memory;
    /// - its clones share its copies;
    /// - it cannot be serialized (an error), and the operations that read the keys outside of the
    ///   atomic pattern (such as the OPRF, the noise squashing and the casting key switches) do not
    ///   support it: they return an error or panic. Keep this key for them.
    ///
    /// Returns an error if this key does not use one of these atomic patterns, as a key already
    /// replicated.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::shortint::gen_keys;
    /// use tfhe::shortint::numa::NumaTopology;
    /// use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS;
    ///
    /// let (cks, sks) = gen_keys(PARAM_MESSAGE_2_CARRY_2_KS_PBS);
    ///
    /// let topology = NumaTopology::detect().unwrap();
    /// let sks = sks.replicate_on_numa_nodes(&topology).unwrap();
    /// let pool = topology.pinned_thread_pool_builder().build().unwrap();
    ///
    /// let ct = cks.encrypt(3);
    /// let lut = sks.generate_lookup_table(|x| (x * x) % 4);
    /// let ct_res = pool.install(|| sks.apply_lookup_table(&ct, &lut));
    /// assert_eq!(cks.decrypt(&ct_res), 1);
    /// ```
    pub fn replicate_on_numa_nodes(&self, topology: &NumaTopology) -> crate::Result<Self> {
        if topology.nodes().len() < 2 {
            return Ok(self.clone());
        }

        let atomic_pattern = NumaReplicatedAtomicPattern::new(&self.atomic_pattern, topology)?;
        Ok(Self {
            atomic_pattern: AtomicPatternServerKey::Dynamic(Box::new(atomic_pattern)),
            message_modulus: self.message_modulus,
            carry_modulus: self.carry_modulus,
            max_noise_level: self.max_noise_level,
            ciphertext_modulus: self.ciphertext_modulus,
        })
    }
}

/// An atomic pattern with one copy of its keys per NUMA node: each evaluation reads the copy of
/// the node of the CPU its thread runs on.
#[derive(Clone, Debug, PartialEq)]
struct NumaReplicatedAtomicPattern {
    /// One copy of the keys per node of `topology`, in the memory of its node. The clones of the
    /// key share them, so that a clone keeps their placement and takes no memory.
    copies: Arc<[AtomicPatternServerKey]>,
    topology: NumaTopology,
    /// The index in `copies` of the copy of each CPU, by CPU number. CPUs past its end (outside
    /// the topology) read copy 0.
    copy_of_cpu: Vec<usize>,
}

impl NumaReplicatedAtomicPattern {
    fn new(key: &AtomicPatternServerKey, topology: &NumaTopology) -> crate::Result<Self> {
        if matches!(key, AtomicPatternServerKey::Dynamic(_)) {
            return Err(crate::error!(
                "Only the keys of the Standard and KeySwitch32 atomic patterns can be replicated \
                on NUMA nodes"
            ));
        }

        let copies: Vec<_> = std::thread::scope(|scope| {
            // False positive: all the threads are spawned before the first join, so that the
            // copies are made at the same time.
            #[allow(clippy::needless_collect)]
            let threads: Vec<_> = topology
                .nodes()
                .iter()
                .map(|node| {
                    scope.spawn(move || {
                        // Written by a thread of the node, under a policy that allocates on the
                        // node only, the pages of the copy are in the memory of the node; binding
                        // them keeps them there. A copy that could not be placed still evaluates
                        // correctly, only slower: a refusal of the system is ignored.
                        let _ = sys::bind_current_thread_to_cpus(node.cpus());
                        let _ = sys::bind_current_thread_memory(node.id());
                        let copy = key.clone();
                        let _ = bind_key_memory(&copy, node.id());
                        copy
                    })
                })
                .collect();
            threads
                .into_iter()
                .map(|thread| {
                    thread
                        .join()
                        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
                })
                .collect()
        });

        let cpu_count = topology
            .nodes()
            .iter()
            .flat_map(|node| node.cpus())
            .max()
            .map_or(0, |&cpu| cpu + 1);
        let mut copy_of_cpu = vec![0; cpu_count];
        for (copy, node) in topology.nodes().iter().enumerate() {
            for &cpu in node.cpus() {
                copy_of_cpu[cpu] = copy;
            }
        }

        Ok(Self {
            copies: copies.into(),
            topology: topology.clone(),
            copy_of_cpu,
        })
    }

    /// The copy of the node of the CPU the calling thread runs on.
    fn local(&self) -> &AtomicPatternServerKey {
        let copy = sys::current_cpu()
            .and_then(|cpu| self.copy_of_cpu.get(cpu).copied())
            .unwrap_or(0);
        &self.copies[copy]
    }

    /// The parameters and settings of the key, the same in all the copies.
    fn any_copy(&self) -> &AtomicPatternServerKey {
        &self.copies[0]
    }
}

/// The addresses of the copies of the replicated key `key`, recorded as the keys of the gathered
/// PBS batches evaluated with them.
#[cfg(test)]
pub(crate) fn replicated_copy_addresses(key: &AtomicPatternServerKey) -> Vec<usize> {
    let AtomicPatternServerKey::Dynamic(key) = key else {
        panic!("the key is not replicated");
    };
    key.as_any()
        .downcast_ref::<NumaReplicatedAtomicPattern>()
        .expect("the key is not replicated")
        .copies
        .iter()
        .map(crate::shortint::atomic_pattern::pbs_gathering::test_support::atomic_pattern_address)
        .collect()
}

/// Binds to `node` the memory that the evaluations of `key` read.
fn bind_key_memory(key: &AtomicPatternServerKey, node: usize) -> crate::Result<()> {
    match key {
        AtomicPatternServerKey::Standard(ap) => {
            sys::bind_memory(ap.key_switching_key.as_ref(), node)?;
            bind_bootstrapping_key_memory(&ap.bootstrapping_key, node)
        }
        AtomicPatternServerKey::KeySwitch32(ap) => {
            sys::bind_memory(ap.key_switching_key.as_ref(), node)?;
            bind_bootstrapping_key_memory(&ap.bootstrapping_key, node)
        }
        AtomicPatternServerKey::Dynamic(_) => {
            unreachable!("NumaReplicatedAtomicPattern::new rejects the dynamic atomic patterns")
        }
    }
}

fn bind_bootstrapping_key_memory<InputScalar: UnsignedInteger>(
    key: &ShortintBootstrappingKey<InputScalar>,
    node: usize,
) -> crate::Result<()> {
    match key {
        ShortintBootstrappingKey::Classic {
            bsk,
            modulus_switch_noise_reduction_key,
        } => {
            sys::bind_memory(bsk.as_view().data(), node)?;
            if let ModulusSwitchConfiguration::DriftTechniqueNoiseReduction(key) =
                modulus_switch_noise_reduction_key
            {
                sys::bind_memory(key.modulus_switch_zeros.as_ref(), node)?;
            }
            Ok(())
        }
        ShortintBootstrappingKey::MultiBit { fourier_bsk, .. } => {
            sys::bind_memory(fourier_bsk.as_view().data(), node)
        }
    }
}

impl AtomicPattern for NumaReplicatedAtomicPattern {
    fn ciphertext_lwe_dimension(&self) -> LweDimension {
        self.any_copy().ciphertext_lwe_dimension()
    }

    fn ciphertext_lwe_dimension_for_key(&self, key_choice: EncryptionKeyChoice) -> LweDimension {
        self.any_copy().ciphertext_lwe_dimension_for_key(key_choice)
    }

    fn ciphertext_modulus(&self) -> CiphertextModulus {
        self.any_copy().ciphertext_modulus()
    }

    fn ciphertext_modulus_for_key(&self, key_choice: EncryptionKeyChoice) -> CiphertextModulus {
        self.any_copy().ciphertext_modulus_for_key(key_choice)
    }

    fn ciphertext_decompression_method(&self) -> MsDecompressionType {
        self.any_copy().ciphertext_decompression_method()
    }

    fn apply_lookup_table_assign(&self, ct: &mut Ciphertext, acc: &LookupTableOwned) {
        self.local().apply_lookup_table_assign(ct, acc)
    }

    fn apply_many_lookup_table(
        &self,
        ct: &Ciphertext,
        lut: &ManyLookupTableOwned,
    ) -> Vec<Ciphertext> {
        self.local().apply_many_lookup_table(ct, lut)
    }

    fn lookup_table_size(&self) -> LookupTableSize {
        self.any_copy().lookup_table_size()
    }

    fn kind(&self) -> AtomicPatternKind {
        self.any_copy().kind()
    }

    fn deterministic_execution(&self) -> bool {
        self.any_copy().deterministic_execution()
    }

    fn switch_modulus_and_compress(&self, ct: &Ciphertext) -> CompressedModulusSwitchedCiphertext {
        self.local().switch_modulus_and_compress(ct)
    }

    fn decompress_and_apply_lookup_table(
        &self,
        compressed_ct: &CompressedModulusSwitchedCiphertext,
        lut: &LookupTableOwned,
    ) -> Ciphertext {
        self.local()
            .decompress_and_apply_lookup_table(compressed_ct, lut)
    }
}

impl AtomicPatternMut for NumaReplicatedAtomicPattern {
    fn set_deterministic_execution(&mut self, new_deterministic_execution: bool) {
        if let Some(copies) = Arc::get_mut(&mut self.copies) {
            for copy in copies.iter_mut() {
                copy.set_deterministic_execution(new_deterministic_execution);
            }
            return;
        }

        // The copies are shared with clones of the key, which keep their setting: this key gets
        // copies of its own, placed as these.
        let mut key = self.any_copy().clone();
        key.set_deterministic_execution(new_deterministic_execution);
        if key.deterministic_execution() != self.deterministic_execution() {
            *self = Self::new(&key, &self.topology)
                .expect("the copies are not of a dynamic atomic pattern");
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shortint::atomic_pattern::pbs_gathering::test_support::{
        always_gather, atomic_pattern_address, take_batches_of, with_pbs_gathering_config,
    };
    use crate::shortint::atomic_pattern::AtomicPatternParameters;
    use crate::shortint::keycache::KEY_CACHE;
    use crate::shortint::parameters::test_params::{
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        TEST_PARAM_MESSAGE_2_CARRY_2_PBS_KS_GAUSSIAN_2M128,
        TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128,
    };
    use rayon::prelude::*;

    #[test]
    fn test_one_node_gives_the_plain_key() {
        let keys = KEY_CACHE.get_from_param(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let sks = keys.server_key();
        let topology = NumaTopology::detect().unwrap();
        let all_cpus: Vec<usize> = topology
            .nodes()
            .iter()
            .flat_map(|node| node.cpus().iter().copied())
            .collect();
        let one_node = NumaTopology::from_nodes(vec![(0, all_cpus)]);

        let replicated = sks.replicate_on_numa_nodes(&one_node).unwrap();
        assert!(matches!(
            replicated.atomic_pattern,
            AtomicPatternServerKey::Standard(_)
        ));
        assert_eq!(&replicated, sks);
    }

    #[test]
    fn test_copy_of_the_cpu() {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let keys = KEY_CACHE.get_from_param(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let key = &keys.server_key().atomic_pattern;
        let replicated = NumaReplicatedAtomicPattern::new(key, &topology).unwrap();

        assert_eq!(replicated.copies.len(), topology.nodes().len());
        for copy in replicated.copies.iter() {
            assert_eq!(copy, key);
        }

        // A thread on a CPU of a node reads the copy of that node
        std::thread::scope(|scope| {
            for (index, node) in topology.nodes().iter().enumerate() {
                let replicated = &replicated;
                scope.spawn(move || {
                    for &cpu in node.cpus() {
                        sys::bind_current_thread_to_cpus(&[cpu]).unwrap();
                        assert!(std::ptr::eq(
                            replicated.local(),
                            &raw const replicated.copies[index]
                        ));
                    }
                });
            }
        });

        // The clones share the copies
        let clone = replicated.clone();
        assert!(Arc::ptr_eq(&clone.copies, &replicated.copies));
    }

    /// The node of the page of each address in `addresses`, as the kernel reports it, or `None` if
    /// the process may not ask (as in a default Docker container).
    fn nodes_of_pages(addresses: &[usize]) -> Option<Vec<i32>> {
        let pages: Vec<*const libc::c_void> = addresses
            .iter()
            .map(|&address| address as *const libc::c_void)
            .collect();
        let mut nodes = vec![-1; pages.len()];
        // SAFETY: without target nodes, move_pages only writes the node of each page in `nodes`,
        // which holds one entry per page.
        let result = unsafe {
            libc::syscall(
                libc::SYS_move_pages,
                0,
                pages.len(),
                pages.as_ptr(),
                std::ptr::null::<libc::c_int>(),
                nodes.as_mut_ptr(),
                0,
            )
        };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            assert_eq!(error.raw_os_error(), Some(libc::EPERM), "{error}");
            return None;
        }
        Some(nodes)
    }

    /// The address of each whole page of `data`.
    fn pages<T>(data: &[T]) -> Vec<usize> {
        // SAFETY: sysconf has no precondition.
        let page_size = usize::try_from(unsafe { libc::sysconf(libc::_SC_PAGESIZE) }).unwrap();
        let start = (data.as_ptr() as usize).next_multiple_of(page_size);
        let end = data.as_ptr() as usize + std::mem::size_of_val(data);
        (start..end.saturating_sub(page_size - 1))
            .step_by(page_size)
            .collect()
    }

    /// The address of each whole page of the keyswitching and bootstrapping keys of `key`.
    fn key_pages(key: &AtomicPatternServerKey) -> Vec<usize> {
        fn classic_bootstrapping_key_pages<InputScalar: UnsignedInteger>(
            key: &ShortintBootstrappingKey<InputScalar>,
        ) -> Vec<usize> {
            let ShortintBootstrappingKey::Classic { bsk, .. } = key else {
                panic!("the parameters give a classic bootstrap");
            };
            pages(bsk.as_view().data())
        }

        let (mut addresses, bootstrapping_key_pages) = match key {
            AtomicPatternServerKey::Standard(ap) => (
                pages(ap.key_switching_key.as_ref()),
                classic_bootstrapping_key_pages(&ap.bootstrapping_key),
            ),
            AtomicPatternServerKey::KeySwitch32(ap) => (
                pages(ap.key_switching_key.as_ref()),
                classic_bootstrapping_key_pages(&ap.bootstrapping_key),
            ),
            AtomicPatternServerKey::Dynamic(_) => {
                panic!("the copies use the Standard or KeySwitch32 atomic pattern")
            }
        };
        addresses.extend(bootstrapping_key_pages);
        addresses
    }

    /// Each copy is in the memory of its node: the real nodes of a machine with several, the
    /// fake nodes of the only one otherwise (all their copies then on that node).
    fn copies_are_in_the_memory_of_their_nodes(params: impl Into<AtomicPatternParameters>) {
        let detected = NumaTopology::detect().unwrap();
        let topology = if detected.nodes().len() > 1 {
            detected
        } else {
            let Some(fake) = NumaTopology::split_first_node(2) else {
                return;
            };
            fake
        };
        let keys = KEY_CACHE.get_from_param(params);
        let replicated =
            NumaReplicatedAtomicPattern::new(&keys.server_key().atomic_pattern, &topology).unwrap();

        for (copy, node) in replicated.copies.iter().zip(topology.nodes()) {
            let addresses = key_pages(copy);
            assert!(!addresses.is_empty());
            let Some(page_nodes) = nodes_of_pages(&addresses) else {
                println!("skipped: the process may not ask for the node of a page");
                return;
            };
            for page_node in page_nodes {
                assert_eq!(page_node, node.id() as i32);
            }
        }
    }

    #[test]
    fn test_copies_are_in_the_memory_of_their_nodes() {
        copies_are_in_the_memory_of_their_nodes(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
    }

    #[test]
    fn test_copies_are_in_the_memory_of_their_nodes_ks32_one_hot_pbs() {
        copies_are_in_the_memory_of_their_nodes(
            TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128,
        );
    }

    #[test]
    fn test_replicating_a_dynamic_atomic_pattern_is_rejected() {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let keys = KEY_CACHE.get_from_param(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let replicated = keys
            .server_key()
            .replicate_on_numa_nodes(&topology)
            .unwrap();
        assert!(replicated.replicate_on_numa_nodes(&topology).is_err());
    }

    /// `topology` with nodes that do not exist, whose memory the system refuses to bind.
    fn with_missing_nodes(topology: &NumaTopology) -> NumaTopology {
        NumaTopology::from_nodes(
            topology
                .nodes()
                .iter()
                .enumerate()
                .map(|(index, node)| (1000 + index, node.cpus().to_vec()))
                .collect(),
        )
    }

    /// Where the system refuses to bind the memory of the copies (here to nodes that do not
    /// exist), the key is replicated all the same, and evaluates correctly.
    #[test]
    fn test_replication_without_memory_binding() {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let missing_nodes = with_missing_nodes(&topology);
        assert!(sys::bind_memory(&vec![0u8; 1 << 20], 1000).is_err());

        let keys = KEY_CACHE.get_from_param(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let (cks, sks) = (keys.client_key(), keys.server_key());
        let replicated = sks.replicate_on_numa_nodes(&missing_nodes).unwrap();

        let modulus = cks.parameters().message_modulus().0;
        let ct = cks.encrypt(3);
        let lut = sks.generate_lookup_table(|x| (3 * x + 1) % modulus);
        let expected = sks.apply_lookup_table(&ct, &lut);
        assert_eq!(cks.decrypt(&expected), (3 * 3 + 1) % modulus);
        assert_eq!(replicated.apply_lookup_table(&ct, &lut), expected);
    }

    #[test]
    fn test_replicated_key_is_not_serialized() {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let keys = KEY_CACHE.get_from_param(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
        let replicated = keys
            .server_key()
            .replicate_on_numa_nodes(&topology)
            .unwrap();
        assert!(bincode::serialize(&replicated).is_err());
    }

    /// The outputs of the replicated key, evaluated on a pinned pool of several (fake) nodes,
    /// are those of the plain key, bit for bit.
    fn evaluates_as_the_plain_key(params: impl Into<AtomicPatternParameters>) {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let keys = KEY_CACHE.get_from_param(params);
        let (cks, sks) = (keys.client_key(), keys.server_key());
        let mut sks = sks.clone();
        // The multi-bit bootstrap gives the same output each time only in deterministic mode.
        sks.set_deterministic_execution(true);

        let mut replicated = keys
            .server_key()
            .replicate_on_numa_nodes(&topology)
            .unwrap();
        replicated.set_deterministic_execution(true);
        assert!(replicated.deterministic_execution());
        assert!(matches!(
            replicated.atomic_pattern,
            AtomicPatternServerKey::Dynamic(_)
        ));
        let pool = topology.pinned_thread_pool_builder().build().unwrap();

        let modulus = cks.parameters().message_modulus().0;
        let inputs: Vec<Ciphertext> = (0..4 * pool.current_num_threads() as u64)
            .map(|msg| cks.encrypt(msg % modulus))
            .collect();
        let lut = sks.generate_lookup_table(|x| (3 * x + 1) % modulus);
        let many_lut =
            sks.generate_many_lookup_table(&[&|x: u64| x % 2, &|x: u64| (x + 1) % modulus]);

        let expected: Vec<_> = inputs
            .iter()
            .map(|ct| {
                let compressed = sks.switch_modulus_and_compress(ct);
                (
                    sks.apply_lookup_table(ct, &lut),
                    sks.apply_many_lookup_table(ct, &many_lut),
                    sks.decompress(&compressed),
                )
            })
            .collect();
        let outputs: Vec<_> = pool.install(|| {
            inputs
                .par_iter()
                .map(|ct| {
                    let compressed = replicated.switch_modulus_and_compress(ct);
                    (
                        replicated.apply_lookup_table(ct, &lut),
                        replicated.apply_many_lookup_table(ct, &many_lut),
                        replicated.decompress(&compressed),
                    )
                })
                .collect()
        });

        for (input, ((output, many_outputs, decompressed), expected)) in
            inputs.iter().zip(outputs.iter().zip(&expected))
        {
            let msg = cks.decrypt(input);
            assert_eq!(cks.decrypt(output), (3 * msg + 1) % modulus);
            assert_eq!(cks.decrypt(&many_outputs[0]), msg % 2);
            assert_eq!(cks.decrypt(&many_outputs[1]), (msg + 1) % modulus);
            assert_eq!(cks.decrypt(decompressed), msg);
            assert_eq!(output, &expected.0);
            assert_eq!(many_outputs, &expected.1);
            assert_eq!(decompressed, &expected.2);
        }
    }

    #[test]
    fn test_replicated_key_evaluates_as_the_plain_key_ks_pbs() {
        evaluates_as_the_plain_key(TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128);
    }

    #[test]
    fn test_replicated_key_evaluates_as_the_plain_key_ks32_pbs() {
        evaluates_as_the_plain_key(TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128);
    }

    #[test]
    fn test_replicated_key_evaluates_as_the_plain_key_ks32_one_hot_pbs() {
        evaluates_as_the_plain_key(TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128);
    }

    #[test]
    fn test_replicated_key_evaluates_as_the_plain_key_multi_bit() {
        evaluates_as_the_plain_key(
            TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128,
        );
    }

    /// With PBS gathering on, the lookup tables of the replicated key, on a pinned pool of
    /// several (fake) nodes, are evaluated in batches, each with the copy of the node of the
    /// thread that evaluates it, and give the outputs of the plain key, bit for bit.
    fn gathers_with_the_copy_of_the_thread_node(params: impl Into<AtomicPatternParameters>) {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let keys = KEY_CACHE.get_from_param(params);
        let (cks, sks) = (keys.client_key(), keys.server_key());

        let replicated = NumaReplicatedAtomicPattern::new(&sks.atomic_pattern, &topology).unwrap();
        let copy_addresses: Vec<usize> = replicated
            .copies
            .iter()
            .map(atomic_pattern_address)
            .collect();
        // The pinned pool binds its thread of index i to the i-th CPU of the topology
        let copy_of_thread: Vec<usize> = topology
            .nodes()
            .iter()
            .flat_map(|node| node.cpus())
            .map(|&cpu| replicated.copy_of_cpu[cpu])
            .collect();
        let replicated = ServerKey {
            atomic_pattern: AtomicPatternServerKey::Dynamic(Box::new(replicated)),
            ..sks.clone()
        };
        let pool = topology.pinned_thread_pool_builder().build().unwrap();

        let modulus = cks.parameters().message_modulus().0;
        let inputs: Vec<Ciphertext> = (0..8 * pool.current_num_threads() as u64)
            .map(|msg| cks.encrypt(msg % modulus))
            .collect();
        let lut = sks.generate_lookup_table(|x| (3 * x + 1) % modulus);
        let many_lut =
            sks.generate_many_lookup_table(&[&|x: u64| x % 2, &|x: u64| (x + 1) % modulus]);
        let evaluate = |sks: &ServerKey| -> Vec<_> {
            pool.install(|| {
                inputs
                    .par_iter()
                    .map(|ct| {
                        (
                            sks.apply_lookup_table(ct, &lut),
                            sks.apply_many_lookup_table(ct, &many_lut),
                        )
                    })
                    .collect()
            })
        };

        let expected = with_pbs_gathering_config(None, || evaluate(sks));
        let (outputs, batches) = with_pbs_gathering_config(Some(always_gather(8)), || {
            (evaluate(&replicated), take_batches_of(&copy_addresses))
        });

        for (input, (output, many_outputs)) in inputs.iter().zip(&outputs) {
            let msg = cks.decrypt(input);
            assert_eq!(cks.decrypt(output), (3 * msg + 1) % modulus);
            assert_eq!(cks.decrypt(&many_outputs[0]), msg % 2);
            assert_eq!(cks.decrypt(&many_outputs[1]), (msg + 1) % modulus);
        }
        assert_eq!(outputs, expected);

        assert!(
            batches.iter().any(|batch| batch.size > 1),
            "no batch of several PBS"
        );
        for batch in &batches {
            let thread = batch
                .thread_index
                .expect("the batches are evaluated in the pool");
            assert_eq!(batch.key, copy_addresses[copy_of_thread[thread]]);
        }
        // The threads of every node gather
        for &address in &copy_addresses {
            assert!(batches.iter().any(|batch| batch.key == address));
        }
    }

    #[test]
    fn test_replicated_key_gathers_with_the_copy_of_the_thread_node_ks_pbs() {
        gathers_with_the_copy_of_the_thread_node(
            TEST_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        );
    }

    #[test]
    fn test_replicated_key_gathers_with_the_copy_of_the_thread_node_pbs_ks() {
        gathers_with_the_copy_of_the_thread_node(
            TEST_PARAM_MESSAGE_2_CARRY_2_PBS_KS_GAUSSIAN_2M128,
        );
    }

    #[test]
    fn test_replicated_key_gathers_with_the_copy_of_the_thread_node_ks32_pbs() {
        gathers_with_the_copy_of_the_thread_node(
            TEST_PARAM_MESSAGE_2_CARRY_2_KS32_PBS_TUNIFORM_2M128,
        );
    }

    #[test]
    fn test_replicated_key_gathers_with_the_copy_of_the_thread_node_ks32_one_hot_pbs() {
        gathers_with_the_copy_of_the_thread_node(
            TEST_PARAM_MESSAGE_2_CARRY_2_KS32_ONE_HOT_PBS_TUNIFORM_2M128,
        );
    }

    #[test]
    fn test_deterministic_execution_of_a_shared_copy() {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let keys = KEY_CACHE
            .get_from_param(TEST_PARAM_MULTI_BIT_GROUP_3_MESSAGE_2_CARRY_2_KS_PBS_GAUSSIAN_2M128);
        let mut key = keys.server_key().atomic_pattern.clone();
        key.set_deterministic_execution(false);

        // Also where the system refuses to bind the memory of the copies
        for topology in [with_missing_nodes(&topology), topology] {
            let mut replicated = NumaReplicatedAtomicPattern::new(&key, &topology).unwrap();

            // Without clones, the setting changes in place
            let copies = Arc::as_ptr(&replicated.copies);
            replicated.set_deterministic_execution(true);
            assert!(replicated.deterministic_execution());
            assert_eq!(Arc::as_ptr(&replicated.copies), copies);

            // With a clone, the key gets copies of its own and the clone keeps its setting
            let clone = replicated.clone();
            replicated.set_deterministic_execution(false);
            assert!(!replicated.deterministic_execution());
            assert!(clone.deterministic_execution());
            assert!(!Arc::ptr_eq(&replicated.copies, &clone.copies));
            assert_eq!(replicated.copies.len(), topology.nodes().len());
        }
    }
}
