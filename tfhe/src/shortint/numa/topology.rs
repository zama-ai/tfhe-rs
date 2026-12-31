use super::sys;
use std::io::ErrorKind;
use std::ops::RangeInclusive;
use std::path::Path;

/// Where Linux lists the NUMA nodes, one `node<id>` directory each.
const SYSFS_NODES: &str = "/sys/devices/system/node";

/// A NUMA node and the CPUs of it the process may run on.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumaNode {
    id: usize,
    cpus: Vec<usize>,
}

impl NumaNode {
    /// The number of the node, as in `/sys/devices/system/node/node<id>`.
    pub fn id(&self) -> usize {
        self.id
    }

    /// The CPUs of the node the process may run on, in increasing order.
    pub fn cpus(&self) -> &[usize] {
        &self.cpus
    }
}

/// The NUMA nodes the process may run on, each with its CPUs.
///
/// Nodes without CPUs (memory-only nodes) are left out, as are the CPUs outside the affinity of
/// the process (as set by `taskset` or `numactl --cpunodebind`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NumaTopology {
    nodes: Vec<NumaNode>,
}

impl NumaTopology {
    /// Reads the topology of the machine from `/sys/devices/system/node`, restricted to the CPUs
    /// of the affinity of the process (that of its main thread).
    ///
    /// On a kernel without NUMA support, the topology is a single node 0 with all these CPUs.
    ///
    /// Returns an error on a machine with more than 1024 possible CPUs, the size of the CPU sets
    /// of the C library.
    pub fn detect() -> crate::Result<Self> {
        let allowed = sys::process_cpus()?;
        Self::from_sysfs(Path::new(SYSFS_NODES), &allowed)
    }

    /// The nodes, in increasing order of their numbers.
    pub fn nodes(&self) -> &[NumaNode] {
        &self.nodes
    }

    /// A topology of the given nodes, each given by its number and its CPUs.
    #[cfg(test)]
    pub(crate) fn from_nodes(nodes: Vec<(usize, Vec<usize>)>) -> Self {
        Self {
            nodes: nodes
                .into_iter()
                .map(|(id, cpus)| NumaNode { id, cpus })
                .collect(),
        }
    }

    /// The CPUs of the first node of the machine split into `count` fake nodes at most (two at
    /// least), all with the number of that node, to run the code of several nodes on a machine
    /// that has one. `None` if the node has a single CPU.
    #[cfg(test)]
    pub(crate) fn split_first_node(count: usize) -> Option<Self> {
        let topology = Self::detect().unwrap();
        let node = &topology.nodes[0];
        if node.cpus.len() < 2 {
            return None;
        }
        Some(Self::from_nodes(
            node.cpus
                .chunks(node.cpus.len().div_ceil(count))
                .map(|cpus| (node.id, cpus.to_vec()))
                .collect(),
        ))
    }

    /// The nodes listed under `root`, a directory laid out as `/sys/devices/system/node`, each
    /// with the CPUs of its `cpulist` that are in `allowed` (sorted): nodes left without CPUs are
    /// dropped. Without `root`, or if no node keeps a CPU, a single node 0 with all of `allowed`.
    fn from_sysfs(root: &Path, allowed: &[usize]) -> crate::Result<Self> {
        let entries = match std::fs::read_dir(root) {
            Ok(entries) => entries,
            Err(error) if error.kind() == ErrorKind::NotFound => {
                return Ok(Self::single_node(allowed));
            }
            Err(error) => {
                return Err(crate::error!("Cannot read {}: {error}", root.display()));
            }
        };

        let mut nodes = Vec::new();
        for entry in entries {
            let entry =
                entry.map_err(|error| crate::error!("Cannot read {}: {error}", root.display()))?;
            let Some(id) = entry
                .file_name()
                .to_str()
                .and_then(|name| name.strip_prefix("node"))
                .and_then(|id| id.parse().ok())
            else {
                // Other entries: "online", "possible", "has_cpu", "power", ...
                continue;
            };

            let path = entry.path().join("cpulist");
            let list = std::fs::read_to_string(&path)
                .map_err(|error| crate::error!("Cannot read {}: {error}", path.display()))?;
            let ranges = parse_cpu_list(&list).ok_or_else(|| {
                crate::error!("Invalid CPU list {:?} in {}", list.trim(), path.display())
            })?;
            let cpus: Vec<usize> = allowed
                .iter()
                .copied()
                .filter(|cpu| ranges.iter().any(|range| range.contains(cpu)))
                .collect();
            if !cpus.is_empty() {
                nodes.push(NumaNode { id, cpus });
            }
        }

        if nodes.is_empty() {
            return Ok(Self::single_node(allowed));
        }
        nodes.sort_by_key(|node| node.id);
        Ok(Self { nodes })
    }

    fn single_node(cpus: &[usize]) -> Self {
        Self {
            nodes: vec![NumaNode {
                id: 0,
                cpus: cpus.to_vec(),
            }],
        }
    }
}

/// The ranges of a CPU list in the format of the kernel, such as `0-23,96-119` (see
/// `Documentation/admin-guide/cputopology.rst`), or `None` if it is malformed. An empty list
/// (a node without CPUs) gives no range.
fn parse_cpu_list(list: &str) -> Option<Vec<RangeInclusive<usize>>> {
    list.trim()
        .split(',')
        .filter(|range| !range.is_empty())
        .map(|range| {
            let (first, last) = range.split_once('-').unwrap_or((range, range));
            let (first, last) = (first.parse().ok()?, last.parse().ok()?);
            (first <= last).then_some(first..=last)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    /// A directory laid out as `/sys/devices/system/node`, removed when dropped.
    struct FakeSysfs {
        root: PathBuf,
    }

    impl FakeSysfs {
        /// `name` makes the directory unique among the tests run at once. `nodes` gives the
        /// directory name of each node and the content of its `cpulist`.
        fn new(name: &str, nodes: &[(&str, &str)]) -> Self {
            let root =
                std::env::temp_dir().join(format!("tfhe-numa-sysfs-{name}-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&root);
            for (node, cpulist) in nodes {
                let dir = root.join(node);
                std::fs::create_dir_all(&dir).unwrap();
                std::fs::write(dir.join("cpulist"), cpulist).unwrap();
            }
            // Entries of the real directory that are not nodes
            std::fs::create_dir_all(root.join("power")).unwrap();
            for file in ["online", "possible", "has_cpu", "has_memory", "uevent"] {
                std::fs::write(root.join(file), "0-1\n").unwrap();
            }
            Self { root }
        }
    }

    impl Drop for FakeSysfs {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.root);
        }
    }

    fn ids_and_cpus(topology: &NumaTopology) -> Vec<(usize, Vec<usize>)> {
        topology
            .nodes()
            .iter()
            .map(|node| (node.id(), node.cpus().to_vec()))
            .collect()
    }

    #[test]
    fn test_parse_cpu_list() {
        let cpus = |list| parse_cpu_list(list).map(|ranges| ranges.into_iter().flatten().collect());
        let expected: Vec<usize> = (0..=23).chain(96..=119).collect();
        assert_eq!(cpus("0-23,96-119\n"), Some(expected));
        assert_eq!(cpus("5"), Some(vec![5]));
        assert_eq!(cpus("0,2,4-5"), Some(vec![0, 2, 4, 5]));
        assert_eq!(cpus("0,,1"), Some(vec![0, 1]));
        assert_eq!(cpus("\n"), Some(vec![]));
        assert_eq!(cpus(""), Some(vec![]));
        assert_eq!(cpus("3-1"), None);
        assert_eq!(cpus("0-a"), None);
        assert_eq!(cpus("-1"), None);
    }

    #[test]
    fn test_topology_of_several_nodes() {
        // Two sockets with SMT: the second thread of each core numbered after all the cores, as
        // on most x86 servers, and node 10 listed after node 2 by number, not by name.
        let sysfs = FakeSysfs::new(
            "several",
            &[
                ("node0", "0-3,16-19\n"),
                ("node1", "4-7,20-23\n"),
                ("node2", "8-11,24-27\n"),
                ("node10", "12-15,28-31\n"),
            ],
        );
        let allowed: Vec<usize> = (0..32).collect();
        let topology = NumaTopology::from_sysfs(&sysfs.root, &allowed).unwrap();
        assert_eq!(
            ids_and_cpus(&topology),
            [
                (0, vec![0, 1, 2, 3, 16, 17, 18, 19]),
                (1, vec![4, 5, 6, 7, 20, 21, 22, 23]),
                (2, vec![8, 9, 10, 11, 24, 25, 26, 27]),
                (10, vec![12, 13, 14, 15, 28, 29, 30, 31]),
            ]
        );
    }

    #[test]
    fn test_topology_keeps_the_allowed_cpus() {
        // A process restricted to some CPUs of node 0 and of node 2, with a memory-only node 3
        // (no CPU) and a node whose CPUs are all outside the affinity.
        let sysfs = FakeSysfs::new(
            "allowed",
            &[
                ("node0", "0-7\n"),
                ("node1", "8-15\n"),
                ("node2", "16,18,20-23\n"),
                ("node3", "\n"),
            ],
        );
        let allowed = [1, 2, 3, 18, 21, 40];
        let topology = NumaTopology::from_sysfs(&sysfs.root, &allowed).unwrap();
        assert_eq!(
            ids_and_cpus(&topology),
            [(0, vec![1, 2, 3]), (2, vec![18, 21])]
        );
    }

    #[test]
    fn test_topology_without_numa_support() {
        // Without the directory (a kernel without NUMA support), or with no node keeping a CPU
        // of the affinity, all the CPUs form one node.
        let allowed = [0, 1, 2, 5];
        let missing = std::env::temp_dir().join("tfhe-numa-sysfs-missing-directory");
        let topology = NumaTopology::from_sysfs(&missing, &allowed).unwrap();
        assert_eq!(ids_and_cpus(&topology), [(0, vec![0, 1, 2, 5])]);

        let sysfs = FakeSysfs::new("no-allowed-cpu", &[("node0", "8-15\n")]);
        let topology = NumaTopology::from_sysfs(&sysfs.root, &allowed).unwrap();
        assert_eq!(ids_and_cpus(&topology), [(0, vec![0, 1, 2, 5])]);
    }

    #[test]
    fn test_topology_rejects_a_malformed_cpu_list() {
        let sysfs = FakeSysfs::new("malformed", &[("node0", "0-3\n"), ("node1", "7-4\n")]);
        let allowed: Vec<usize> = (0..8).collect();
        assert!(NumaTopology::from_sysfs(&sysfs.root, &allowed).is_err());
    }

    #[test]
    fn test_detect() {
        // Every CPU the process may run on is in exactly one node.
        let topology = NumaTopology::detect().unwrap();
        let mut cpus: Vec<usize> = topology
            .nodes()
            .iter()
            .flat_map(|node| node.cpus().iter().copied())
            .collect();
        cpus.sort_unstable();
        assert_eq!(cpus, sys::process_cpus().unwrap());
    }
}
