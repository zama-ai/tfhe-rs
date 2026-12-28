//! Placement of the server keys and of the threads on the NUMA nodes of a machine.
//!
//! On a machine with several NUMA nodes (several sockets, or a socket split into several
//! nodes), each node has its own memory, which its cores read faster than the memory of the
//! other nodes. Every keyswitch and every bootstrap read their whole key: with a single copy of
//! the server key, most of the threads read it from the memory of another node, through links
//! shared by all the cores, which bounds the throughput of the machine.
//!
//! This module gives each node its own copy of the keys, and the threads a fixed place on the
//! nodes:
//!
//! - [`NumaTopology::detect`] reads the nodes of the machine and the CPUs of each that the process
//!   may run on.
//! - [`ServerKey::replicate_on_numa_nodes`](crate::shortint::ServerKey::replicate_on_numa_nodes)
//!   makes one copy of the keyswitching and bootstrapping keys per node, in the memory of the node.
//!   Each lookup table evaluation reads the copy of the node of the CPU its thread runs on, so that
//!   the algorithms of shortint and integer run unchanged on the copies.
//! - [`NumaTopology::pinned_thread_pool_builder`] configures a rayon thread pool of one thread per
//!   CPU, each bound to its CPU, so that a thread never moves to another node in the middle of an
//!   operation, and allocating its memory on its node.
//!
//! This module is only available on Linux, which gives the topology in sysfs and the system
//! calls to bind threads and memory to nodes.

pub(crate) mod server_key;
mod sys;
mod topology;

pub use topology::{NumaNode, NumaTopology};

impl NumaTopology {
    /// A rayon thread pool builder for one thread per CPU of the topology, each bound to its CPU
    /// and allocating its memory on the node it runs on, whatever the memory policy of the
    /// process (e.g. `numactl --interleave=all`).
    ///
    /// The pinning is done by the builder's start handler: replacing it with
    /// [`rayon::ThreadPoolBuilder::start_handler`] leaves the threads free to move. The other
    /// settings, such as the stack size, can be changed before building the pool. If the
    /// system refuses to bind a thread, the thread runs unbound.
    ///
    /// The number of threads is best left unchanged: the CPUs are taken node after node, so that
    /// fewer threads fill the first nodes and leave the last ones idle, and the threads past the
    /// number of CPUs are not bound. A CPU quota (such as the CPU limit of a container) is not
    /// taken into account: restrict the CPUs of the process instead (`taskset`, a cpuset).
    ///
    /// # Multi-bit parameters
    ///
    /// A multi-bit bootstrap starts threads of its own, which inherit the CPU of the thread that
    /// calls it: on this pool, they share one CPU. This should make little difference when every
    /// CPU has a bootstrap to evaluate, but a multi-bit bootstrap evaluated alone is slower
    /// than on a pool whose threads are not bound.
    ///
    /// # Example
    ///
    /// ```rust
    /// use tfhe::shortint::numa::NumaTopology;
    ///
    /// let topology = NumaTopology::detect().unwrap();
    /// let pool = topology.pinned_thread_pool_builder().build().unwrap();
    ///
    /// let cpu_count: usize = topology.nodes().iter().map(|node| node.cpus().len()).sum();
    /// assert_eq!(pool.current_num_threads(), cpu_count);
    /// ```
    pub fn pinned_thread_pool_builder(&self) -> rayon::ThreadPoolBuilder {
        let cpus: Vec<usize> = self
            .nodes()
            .iter()
            .flat_map(|node| node.cpus().iter().copied())
            .collect();
        rayon::ThreadPoolBuilder::new()
            .num_threads(cpus.len())
            .start_handler(move |index| {
                // A thread that could not be bound still evaluates correctly, only slower: the
                // result is ignored rather than failing the start of the pool.
                if let Some(&cpu) = cpus.get(index) {
                    let _ = sys::bind_current_thread_to_cpus(&[cpu]);
                    let _ = sys::reset_current_thread_memory_policy();
                }
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_pinned_thread_pool() {
        let Some(topology) = NumaTopology::split_first_node(2) else {
            return;
        };
        let cpus: Vec<usize> = topology
            .nodes()
            .iter()
            .flat_map(|node| node.cpus().iter().copied())
            .collect();
        let pool = topology.pinned_thread_pool_builder().build().unwrap();
        assert_eq!(pool.current_num_threads(), cpus.len());

        // Each thread runs on its own CPU
        // SAFETY: no argument, -1 on error.
        let running_on = pool.broadcast(|_| unsafe { libc::sched_getcpu() });
        let running_on: Vec<usize> = running_on
            .into_iter()
            .map(|cpu| usize::try_from(cpu).unwrap())
            .collect();
        assert_eq!(running_on, cpus);
    }
}
