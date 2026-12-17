//! The Linux system calls of the NUMA placement.

use std::io::Error as IoError;

// From linux/mempolicy.h, which the libc crate does not export.
const MPOL_DEFAULT: libc::c_int = 0;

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
