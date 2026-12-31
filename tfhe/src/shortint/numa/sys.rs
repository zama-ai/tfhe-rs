//! The Linux system calls of the NUMA placement.

use std::io::Error as IoError;

// From linux/mempolicy.h, which the libc crate does not export.
const MPOL_DEFAULT: libc::c_int = 0;
const MPOL_BIND: libc::c_int = 2;
const MPOL_MF_MOVE: libc::c_uint = 1 << 1;

/// The CPUs the process may run on: the affinity of its main thread, which the other threads
/// inherit unless they change their own.
pub(super) fn process_cpus() -> crate::Result<Vec<usize>> {
    // SAFETY: a zeroed cpu_set_t is an empty set, which sched_getaffinity fills; getpid has no
    // precondition.
    let set = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        if libc::sched_getaffinity(
            libc::getpid(),
            std::mem::size_of::<libc::cpu_set_t>(),
            &raw mut set,
        ) != 0
        {
            return Err(crate::error!(
                "Cannot read the CPU affinity of the process: {}",
                IoError::last_os_error()
            ));
        }
        set
    };
    Ok((0..libc::CPU_SETSIZE as usize)
        // SAFETY: cpu is below CPU_SETSIZE, the size of the set.
        .filter(|&cpu| unsafe { libc::CPU_ISSET(cpu, &set) })
        .collect())
}

/// The CPU the calling thread runs on, as of the call: unless the thread is bound to one CPU,
/// the scheduler may move it right after.
pub(super) fn current_cpu() -> Option<usize> {
    // SAFETY: no argument, -1 on error.
    usize::try_from(unsafe { libc::sched_getcpu() }).ok()
}

/// Binds the calling thread to `cpus`, which must be below `CPU_SETSIZE`.
pub(super) fn bind_current_thread_to_cpus(cpus: &[usize]) -> crate::Result<()> {
    // SAFETY: a zeroed cpu_set_t is an empty set; the set outlives the call.
    let result = unsafe {
        let mut set: libc::cpu_set_t = std::mem::zeroed();
        for &cpu in cpus {
            libc::CPU_SET(cpu, &mut set);
        }
        libc::sched_setaffinity(0, std::mem::size_of::<libc::cpu_set_t>(), &raw const set)
    };
    if result != 0 {
        return Err(crate::error!(
            "Cannot bind a thread to the CPUs {cpus:?}: {}",
            IoError::last_os_error()
        ));
    }
    Ok(())
}

/// The mask of `node` and its `maxnode` argument for the memory policy system calls, which
/// read one bit less than they are given (as numactl passes them).
fn node_mask(node: usize) -> (Vec<libc::c_ulong>, libc::c_ulong) {
    let bits = libc::c_ulong::BITS as usize;
    let mut mask = vec![0; node / bits + 1];
    mask[node / bits] |= 1 << (node % bits);
    let maxnode = (mask.len() * bits + 1) as libc::c_ulong;
    (mask, maxnode)
}

/// Makes the calling thread allocate its new pages on `node` only.
pub(super) fn bind_current_thread_memory(node: usize) -> crate::Result<()> {
    let (mask, maxnode) = node_mask(node);
    // SAFETY: the mask holds maxnode - 1 bits and outlives the call.
    let result =
        unsafe { libc::syscall(libc::SYS_set_mempolicy, MPOL_BIND, mask.as_ptr(), maxnode) };
    if result != 0 {
        return Err(crate::error!(
            "Cannot bind the memory of a thread to NUMA node {node}: {}",
            IoError::last_os_error()
        ));
    }
    Ok(())
}

/// Makes the calling thread allocate its new pages on the node it runs on, whatever the policy
/// of the process (e.g. `numactl --interleave=all`).
pub(super) fn reset_current_thread_memory_policy() -> crate::Result<()> {
    // SAFETY: MPOL_DEFAULT takes no node mask.
    let result = unsafe {
        libc::syscall(
            libc::SYS_set_mempolicy,
            MPOL_DEFAULT,
            std::ptr::null::<libc::c_ulong>(),
            0 as libc::c_ulong,
        )
    };
    if result != 0 {
        return Err(crate::error!(
            "Cannot reset the memory policy of a thread: {}",
            IoError::last_os_error()
        ));
    }
    Ok(())
}

/// Binds the pages of `data` to `node`, moving them there if they are elsewhere.
///
/// Only the pages that lie entirely in `data` are bound: the pages at its ends may hold other
/// data. The kernel's automatic NUMA balancing leaves bound pages where they are, where it would
/// otherwise move them toward the threads of other nodes that read them.
pub(super) fn bind_memory<T>(data: &[T], node: usize) -> crate::Result<()> {
    // SAFETY: sysconf has no precondition.
    let page_size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
    let page_size = usize::try_from(page_size)
        .map_err(|_| crate::error!("Cannot read the page size: {}", IoError::last_os_error()))?;
    let address = data.as_ptr() as usize;
    let start = address.next_multiple_of(page_size);
    let end = (address + std::mem::size_of_val(data)) / page_size * page_size;
    if end <= start {
        return Ok(());
    }

    let (mask, maxnode) = node_mask(node);
    // SAFETY: the range lies in the allocation of `data`, which outlives the call, and the
    // mask holds maxnode - 1 bits. A memory policy does not change the content of the pages.
    let result = unsafe {
        libc::syscall(
            libc::SYS_mbind,
            start,
            end - start,
            // mbind takes the mode as an unsigned long
            MPOL_BIND as libc::c_ulong,
            mask.as_ptr(),
            maxnode,
            MPOL_MF_MOVE,
        )
    };
    if result != 0 {
        return Err(crate::error!(
            "Cannot bind memory to NUMA node {node}: {}",
            IoError::last_os_error()
        ));
    }
    Ok(())
}
