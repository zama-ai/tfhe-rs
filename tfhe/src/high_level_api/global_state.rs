//! In this module, we store the hidden (to the end-user) internal state/keys that are needed to
//! perform operations.
#[cfg(feature = "gpu")]
use crate::core_crypto::gpu::vec::GpuIndex;
#[cfg(feature = "gpu")]
use crate::core_crypto::gpu::CudaStreams;
use crate::high_level_api::errors::{UninitializedServerKey, UnwrapResultExt};
use crate::high_level_api::keys::{InternalServerKey, ServerKey};
#[cfg(feature = "gpu")]
use crate::high_level_api::CudaServerKey;
use std::cell::RefCell;

/// We store the internal keys as thread local, meaning each thread has its own set of keys.
///
/// This means that the user can do computations in multiple threads
/// (eg a web server that processes multiple requests in multiple threads).
/// The user however, has to initialize the internal keys each time it starts a thread.
thread_local! {
    static INTERNAL_KEYS: RefCell<Option<InternalServerKey>> = const { RefCell::new(None) };
}

/// The function used to initialize internal keys.
///
/// As each thread has its own set of keys,
/// this function must be called at least once on each thread to initialize its keys.
///
///
/// # Example
///
/// Only working in the `main` thread
///
/// ```rust
/// use tfhe::{generate_keys, ConfigBuilder};
///
/// let config = ConfigBuilder::default().build();
/// let (client_key, server_key) = generate_keys(config);
///
/// tfhe::set_server_key(server_key);
/// // Now we can do operations on homomorphic types
/// ```
///
///
/// Working with multiple threads
///
/// ```rust
/// use std::thread;
/// use tfhe::ConfigBuilder;
///
/// let config = ConfigBuilder::default().build();
/// let (client_key, server_key) = tfhe::generate_keys(config);
/// let server_key_2 = server_key.clone();
///
/// let th1 = thread::spawn(move || {
///     tfhe::set_server_key(server_key);
///     // Now, this thread we can do operations on homomorphic types
/// });
///
/// let th2 = thread::spawn(move || {
///     tfhe::set_server_key(server_key_2);
///     // Now, this thread we can do operations on homomorphic types
/// });
///
/// th2.join().unwrap();
/// th1.join().unwrap();
/// ```
pub fn set_server_key<T: Into<InternalServerKey>>(keys: T) {
    let _old = replace_server_key(Some(keys));
}

pub fn unset_server_key() {
    let _old = INTERNAL_KEYS.take();
}

fn replace_server_key(new_one: Option<impl Into<InternalServerKey>>) -> Option<InternalServerKey> {
    let keys = new_one.map(Into::into);
    INTERNAL_KEYS.replace(keys)
}

pub fn with_server_key_as_context<T, F>(keys: ServerKey, f: F) -> T
where
    F: FnOnce() -> T,
{
    // If there is an existing key, save it to be restored later
    let previous_key = replace_server_key(Some(keys));

    struct ServerKeyGuard(Option<InternalServerKey>);
    impl Drop for ServerKeyGuard {
        fn drop(&mut self) {
            let _ = replace_server_key(self.0.take());
        }
    }

    let _guard = ServerKeyGuard(previous_key);
    f()
}

/// Convenience function that allows to write functions that needs to access the internal keys
///
/// # Panics
///
/// Panics if the server key is not set
#[track_caller]
#[inline]
pub(in crate::high_level_api) fn with_internal_keys<T, F>(func: F) -> T
where
    F: FnOnce(&InternalServerKey) -> T,
{
    try_with_internal_keys(|maybe_key| {
        let key = maybe_key.ok_or(UninitializedServerKey).unwrap_display();
        func(key)
    })
}

#[inline]
pub(in crate::high_level_api) fn try_with_internal_keys<T, F>(func: F) -> T
where
    F: FnOnce(Option<&InternalServerKey>) -> T,
{
    // Should use `with_borrow` when its stabilized
    INTERNAL_KEYS.with(|keys| {
        let maybe_key = &*keys.borrow();
        let key = maybe_key.as_ref();
        func(key)
    })
}

/// Calls `func` with the CPU server key set for the current thread
///
/// This is meant for types built on top of the high level API outside of this crate, which need
/// the CPU server key to compute.
///
/// # Errors
///
/// Returns an error if no server key is set, or if the server key set is not a CPU one.
///
/// # Panics
///
/// Panics if `func` sets or unsets the server key of the current thread (e.g. with
/// [`set_server_key`], [`unset_server_key`] or [`with_server_key_as_context`]).
#[allow(
    clippy::match_wildcard_for_single_variants,
    reason = "The variants other than CPU depend on hardware features"
)]
pub fn try_with_cpu_server_key<T, F>(func: F) -> crate::Result<T>
where
    F: FnOnce(&ServerKey) -> T,
{
    try_with_internal_keys(|maybe_key| match maybe_key.ok_or(UninitializedServerKey)? {
        InternalServerKey::Cpu(cpu_key) => Ok(func(cpu_key)),
        #[allow(unreachable_patterns, reason = "It depends on hardware features")]
        key => Err(crate::error!(
            "A CPU server key is required, but the server key set is for {:?}",
            key.device()
        )),
    })
}

#[inline]
pub(in crate::high_level_api) fn device_of_internal_keys() -> Option<crate::Device> {
    // Should use `with_borrow` when its stabilized
    INTERNAL_KEYS.with(|keys| {
        let cell = keys.borrow();
        cell.as_ref().map(InternalServerKey::device)
    })
}

/// This returns the [tag](crate::Tag) stored in the internal server key
#[inline]
pub(in crate::high_level_api) fn tag_of_internal_server_key() -> crate::Result<crate::Tag> {
    INTERNAL_KEYS.with(|keys| {
        let cell = keys.borrow();
        Ok(match cell.as_ref().ok_or(UninitializedServerKey)? {
            InternalServerKey::Cpu(cpu_key) => cpu_key.tag.clone(),
            #[cfg(feature = "gpu")]
            InternalServerKey::Cuda(cuda_key) => cuda_key.tag.clone(),
            #[cfg(feature = "hpu")]
            InternalServerKey::Hpu(hpu_device) => hpu_device.tag.clone(),
        })
    })
}

#[inline]
pub(crate) fn with_cpu_internal_keys<T, F>(func: F) -> T
where
    F: FnOnce(&ServerKey) -> T,
{
    // Should use `with_borrow` when its stabilized
    INTERNAL_KEYS.with(|keys| {
        let maybe_key = &*keys.borrow();
        let key = maybe_key
            .as_ref()
            .ok_or(UninitializedServerKey)
            .unwrap_display();
        #[allow(irrefutable_let_patterns, reason = "It depends on hardware features")]
        let InternalServerKey::Cpu(cpu_key) = key
        else {
            panic!(
                "Cpu key requested but only the key for {:?} is available",
                key.device()
            )
        };
        func(cpu_key)
    })
}

/// Calls `func` with the Cuda server key set for the current thread
///
/// This is the function to use for GPU work (computations, GPU to GPU copies and
/// CPU to GPU copies if the Cuda server key is set): its streams are the ones of the server key,
/// so the results are on the GPU of the server key.
///
/// The exceptions are:
/// - copying data from the GPU to the CPU, which must use
///   [with_thread_local_cuda_streams_for_gpu_indexes], as no Cuda server key may be set then
/// - `Clone` implementations, which cannot fail, and must use [cuda_clone]
///
/// # Panics
///
/// Panics if no server key is set, or if it is not a Cuda server key
#[inline]
#[cfg(feature = "gpu")]
pub(crate) fn with_cuda_internal_keys<T, F>(func: F) -> T
where
    F: FnOnce(&CudaServerKey) -> T,
{
    // Should use `with_borrow` when its stabilized
    INTERNAL_KEYS.with(|keys| {
        let maybe_key = &*keys.borrow();
        let key = maybe_key
            .as_ref()
            .ok_or(UninitializedServerKey)
            .unwrap_display();
        let InternalServerKey::Cuda(cuda_key) = key else {
            panic!(
                "CUDA key requested but only the key for {:?} is available",
                key.device()
            )
        };
        func(cuda_key)
    })
}

/// GPU data that can be duplicated on the GPU, see [cuda_clone]
#[cfg(feature = "gpu")]
pub(in crate::high_level_api) trait CudaDuplicate: Sized {
    /// The GPUs where the data lives
    fn gpu_indexes(&self) -> &[GpuIndex];

    /// Duplicates the data, on the GPUs of `streams`
    fn duplicate(&self, streams: &CudaStreams) -> Self;
}

/// Clones GPU data, to be used in `Clone` implementations, which cannot fail:
///
/// - if a Cuda server key is set, its streams are used, so the clone is on the GPU of the server
///   key, as with [with_cuda_internal_keys]
/// - otherwise (no server key, or a CPU one), thread-local streams on the GPUs of `value` are used,
///   so the clone stays on the GPU of the cloned data
#[cfg(feature = "gpu")]
pub(in crate::high_level_api) fn cuda_clone<T: CudaDuplicate>(value: &T) -> T {
    try_with_internal_keys(|server_key| match server_key {
        Some(InternalServerKey::Cuda(cuda_key)) => value.duplicate(&cuda_key.streams),
        _ => with_thread_local_cuda_streams_for_gpu_indexes(value.gpu_indexes(), |streams| {
            value.duplicate(streams)
        }),
    })
}

#[cfg(feature = "gpu")]
pub use gpu::clear_gpu_thread_locals;
#[cfg(feature = "gpu")]
pub(in crate::high_level_api) use gpu::with_thread_local_cuda_streams_for_gpu_indexes;

#[cfg(feature = "gpu")]
pub use gpu::CudaGpuChoice;

#[derive(Clone)]
#[cfg(feature = "gpu")]
pub struct CustomMultiGpuIndexes(Vec<GpuIndex>);

#[cfg(feature = "gpu")]
mod gpu {
    use crate::core_crypto::gpu::get_number_of_gpus;

    use super::*;
    use std::cell::LazyCell;

    struct CudaStreamPool {
        custom: Option<CudaStreams>,
        single: Vec<LazyCell<CudaStreams, Box<dyn Fn() -> CudaStreams>>>,
    }

    impl CudaStreamPool {
        fn new() -> Self {
            Self {
                custom: None,
                single: (0..get_number_of_gpus())
                    .map(|index| {
                        let ctor =
                            Box::new(move || CudaStreams::new_single_gpu(GpuIndex::new(index)));
                        LazyCell::new(ctor as Box<dyn Fn() -> CudaStreams>)
                    })
                    .collect(),
            }
        }

        fn clear(&mut self) {
            self.custom.take();
            // "Reset" the lazycells instead of emptying the vec as this allows to reuse the
            // the StreamPool, the streams are going to get re-created lazily again
            for (index, cell) in self.single.iter_mut().enumerate() {
                let ctor =
                    Box::new(move || CudaStreams::new_single_gpu(GpuIndex::new(index as u32)));
                *cell = LazyCell::new(ctor as Box<dyn Fn() -> CudaStreams>);
            }
        }
    }

    thread_local! {
        static POOL: RefCell<CudaStreamPool> = RefCell::new(CudaStreamPool::new());
    }

    /// Calls `func` with thread-local streams on the GPUs given by `gpu_indexes`
    ///
    /// This function must **only** be used to copy data from the GPU to the CPU
    /// (e.g. decryption, moving a ciphertext to the CPU), as no Cuda server key may be set
    /// at that time. `gpu_indexes` must be the GPUs where the data lives.
    ///
    /// For anything else (computations, GPU to GPU copies, CPU to GPU copies...),
    /// [with_cuda_internal_keys](super::with_cuda_internal_keys) must be used, so that the
    /// streams of the server key are used and the results are on its GPU. `Clone`
    /// implementations, which cannot fail, must use [cuda_clone](super::cuda_clone) instead.
    pub(in crate::high_level_api) fn with_thread_local_cuda_streams_for_gpu_indexes<
        R,
        F: for<'a> FnOnce(&'a CudaStreams) -> R,
    >(
        gpu_indexes: &[GpuIndex],
        func: F,
    ) -> R {
        if gpu_indexes.len() == 1 {
            POOL.with_borrow(|pool| func(&pool.single[gpu_indexes[0].get() as usize]))
        } else {
            POOL.with_borrow_mut(|pool| match &pool.custom {
                Some(streams) if streams.gpu_indexes != gpu_indexes => {
                    pool.custom = Some(CudaStreams::new_multi_gpu_with_indexes(gpu_indexes));
                }
                None => {
                    pool.custom = Some(CudaStreams::new_multi_gpu_with_indexes(gpu_indexes));
                }
                _ => {}
            });

            POOL.with_borrow(|pool| func(pool.custom.as_ref().unwrap()))
        }
    }

    impl CustomMultiGpuIndexes {
        pub fn new(indexes: Vec<GpuIndex>) -> Self {
            Self(indexes)
        }
        pub fn gpu_indexes(&self) -> &[GpuIndex] {
            self.0.as_slice()
        }
    }

    #[derive(Clone, Default)]
    pub enum CudaGpuChoice {
        Single(GpuIndex),
        #[default]
        Multi,
        Custom(CustomMultiGpuIndexes),
    }

    impl From<GpuIndex> for CudaGpuChoice {
        fn from(value: GpuIndex) -> Self {
            Self::Single(value)
        }
    }

    impl From<Vec<GpuIndex>> for CustomMultiGpuIndexes {
        fn from(value: Vec<GpuIndex>) -> Self {
            Self(value)
        }
    }

    impl From<CustomMultiGpuIndexes> for CudaGpuChoice {
        fn from(values: CustomMultiGpuIndexes) -> Self {
            Self::Custom(values)
        }
    }

    impl CudaGpuChoice {
        pub(crate) fn build_streams(self) -> CudaStreams {
            match self {
                Self::Single(idx) => CudaStreams::new_single_gpu(idx),
                Self::Multi => CudaStreams::new_multi_gpu(),
                Self::Custom(idxs) => CudaStreams::new_multi_gpu_with_indexes(idxs.gpu_indexes()),
            }
        }
    }

    /// Clears all the thread_locals that store Cuda related items
    /// this means keys, and other internal data, streams used
    pub fn clear_gpu_thread_locals() {
        unset_server_key();
        POOL.with_borrow_mut(|pool| pool.clear());
    }
}

#[cfg(feature = "hpu")]
pub(in crate::high_level_api) use hpu::with_thread_local_hpu_device;

#[cfg(feature = "hpu")]
mod hpu {
    use super::*;

    use crate::high_level_api::keys::HpuTaggedDevice;

    use super::INTERNAL_KEYS;

    pub(in crate::high_level_api) fn with_thread_local_hpu_device<F, R>(func: F) -> R
    where
        F: FnOnce(&HpuTaggedDevice) -> R,
    {
        INTERNAL_KEYS.with_borrow(|keys| {
            let Some(InternalServerKey::Hpu(device)) = keys else {
                panic!("Hpu device was requested but it is not available")
            };
            func(device)
        })
    }
}
