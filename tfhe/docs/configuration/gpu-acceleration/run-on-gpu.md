# GPU acceleration

**TFHE-rs** has a CUDA GPU backend  that enables faster integer arithmetic operations on encrypted data, when compared to the default CPU backend. This guide explains how to update your existing program to leverage GPU acceleration, or to start a new program using GPU. 

To explore a simple code example, go to:
{% content-ref url="./simple-example.md" %} A simple TFHE-rs GPU example {% endcontent-ref %}

## FHE performance on GPU

The GPU backend is **up to 4.2x faster** than the CPU one. For a comparison between CPU and GPU latencies, see the following page.
{% content-ref url="../../getting-started/benchmarks/README.md" %} GPU vs CPU benchmarks {% endcontent-ref %}

Different integer operations obtain different speedups. Please refer to the [detailed GPU benchmarks of FHE operations](../../getting-started/benchmarks/gpu/README.md) for detailed figures.

{% hint style="warning" %}
To reproduce TFHE-rs GPU benchmarks, see [this dedicated page](../../getting-started/benchmarks/gpu/gpu-programmable-bootstrapping.md). To obtain the best performance when running benchmarks, set the environment variable `CUDA_MODULE_LOADING=EAGER` to avoid CUDA API overheads during the first kernel execution. Bear in mind that GPU warmup is necessary before doing performance measurements.
{% endhint %}

## GPU TFHE-rs parameter sets

By default, when the `gpu` feature is enabled, [`tfhe::ConfigBuilder::default()`](https://doc.rust-lang.org/nightly/core/default/trait.Default.html#tymethod.default) uses the same classic PBS parameters as the CPU backend:
- PBS parameters: [`PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`](https://docs.rs/tfhe/latest/tfhe/shortint/parameters/aliases/constant.PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.html)

For higher performance, you can additionally enable the `gpu-experimental-pbs` feature. This switches the default to a GPU-tuned multi-bit PBS parameter set:
- PBS parameters (with `gpu-experimental-pbs`): [`PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`](https://docs.rs/tfhe/latest/tfhe/shortint/parameters/aliases/constant.PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.html)
- Compression parameters: [`COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`](https://docs.rs/tfhe/latest/tfhe/shortint/parameters/aliases/constant.COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.html)

Multi-bit PBS splits each bootstrap into independent sub-bootstraps that the GPU can execute in parallel on the device's compute units. On GPU this yields lower per-operation latency than the classic PBS parameter set, which is why the multi-bit set is the recommended choice for latency-sensitive GPU workloads (see also the [Parallelized PBS](../parallelized-pbs.md) page).

The CPU and GPU parameters cannot be mixed when performing computation and compression, for security reasons.

## GPU TFHE-rs features

The GPU backend is designed to speed up server-side FHE operations and supports the following TFHE-rs features:

- [FHE ciphertext operations](./gpu-operations.md)
- [Ciphertext compression](./compressing-ciphertexts.md)
- [Encrypted pseudo random values](./encrypted-prf.md)
- [Transciphering](./transciphering.md)
- [Ciphertexts Rerandomization](./rerand.md)
- [Noise squashing](./noise-squashing.md)
- [Zero-knowledge proofs](./zk-pok.md)
- [Multi-GPU for throughput optimization](./multi-gpu.md)

The following features are not supported:

- [Key generation](../../fhe-computation/compute/configure-and-generate-keys.md)
- [Encryption](../../fhe-computation/compute/encrypt-data.md) / [decryption](../../fhe-computation/compute/decrypt-data.md)

## GPU programming model

The GPU TFHE-rs integer API is mostly identical to the CPU API: both integer datatypes and operations syntax are the same. All the while, some GPU program design principles must be considered:
* Key generation, encryption, and decryption are performed on the CPU. When used in operations, ciphertexts are automatically copied to or from the first GPU that the user configures for TFHE-rs.
* GPU syntax for integer FHE operations is identical to the equivalent CPU code. Serialization is identical, but deserialized data is always stored on the CPU: to avoid a copy each time it is used, call `move_to_current_device` on data used in several operations, after checking its [conformance](../../fhe-computation/data-handling/serialization.md#safe-serialization-deserialization).
* By default, TFHE-rs uses the same cryptographic parameters on CPU and GPU, so ciphertexts and server-keys generated for the CPU can be processed with GPU-enabled TFHE-rs without conversion. Enabling the `gpu-experimental-pbs` feature selects a GPU-tuned multi-bit PBS parameter set instead; in that mode CPU-generated ciphertexts are not compatible.
* Each server key instance is assigned to a set of GPUs, which are automatically used in parallel. To set the active GPUs for a CPU thread, activate the server key assigned to the GPUs you want to use.
* GPU integer operations are synchronous to the calling thread. To execute in parallel on several GPUs, use Rust parallel constructs such as `par_iter`.

The key differences between the CPU API and the GPU API are:
* The GPU backend only supports compressed server keys that must be decompressed on a GPU selected by the user. Use [`CompressedServerKey::decompress_to_gpu`](https://docs.rs/tfhe/latest/tfhe/struct.CompressedServerKey.html#method.decompress_to_gpu) to decompress to all available GPUs, or [`CompressedServerKey::decompress_to_specific_gpu`](https://docs.rs/tfhe/latest/tfhe/struct.CompressedServerKey.html#method.decompress_to_specific_gpu) to target a subset.
* GPU operations run the risk of exhausting GPU memory. Each operation exposes a `get_<op>_size_on_gpu` helper that returns the number of bytes it will need before launching the kernel. See the [Checking GPU memory availability](#checking-gpu-memory-availability) section.
* All Zama protocol features are supported on GPU, but some features available on CPU are only exposed on GPU behind experimental feature flags (see [Experimental features](#experimental-features) below).
* For ciphertext compression the cryptographic parameters must be chosen explicitly by the user. The default classic set works on both CPU and GPU. If multi-bit parameters for computation are enabled and used on GPU through the `gpu-experimental-pbs` feature, computation and compression parameters must match: computation parameters [`PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`](https://docs.rs/tfhe/latest/tfhe/shortint/parameters/aliases/constant.PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.html) must be used alongside matching compression parameters [`COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`](https://docs.rs/tfhe/latest/tfhe/shortint/parameters/aliases/constant.COMP_PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.html).

### Checking GPU memory availability

GPU operations allocate device memory on each invocation. Each operation exposes a dedicated sizing helper that returns the number of bytes it will allocate. A full list of these helpers is available in the [`tfhe::prelude` module](https://docs.rs/tfhe/latest/tfhe/prelude/index.html) under the `*SizeOnGpu` traits. Pair the returned size with one of the following checks against the target `GpuIndex`:

- [`check_valid_cuda_malloc`](https://docs.rs/tfhe/latest/tfhe/core_crypto/gpu/fn.check_valid_cuda_malloc.html) returns a `bool`, so the caller can fall back to a different strategy if the GPU does not have enough free memory.
- [`check_valid_cuda_malloc_assert_oom`](https://docs.rs/tfhe/latest/tfhe/core_crypto/gpu/fn.check_valid_cuda_malloc_assert_oom.html) panics with a message reporting the requested allocation size and the total GPU memory, useful when the caller cannot reasonably continue without the allocation.

## Experimental features

The following GPU features are available behind opt-in Cargo feature flags.

- `gpu-experimental-pbs`: switches the default PBS parameter set to the GPU-tuned multi-bit variant [`PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128`](https://docs.rs/tfhe/latest/tfhe/shortint/parameters/aliases/constant.PARAM_GPU_MULTI_BIT_GROUP_4_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128.html), which gives better latency than the classic PBS set on GPU. Implies the `gpu` feature. In this mode CPU-generated ciphertexts are not compatible with the GPU backend.
- `gpu-zk`: enables GPU acceleration of zero-knowledge proof generation and verification (the `gpu` feature alone only accelerates compact-ciphertext expansion). Implies the `gpu` and `zk-pok` features.

## Project configuration

### 1. Prerequisites

To compile and execute GPU TFHE-rs programs, make sure your system has the following software installed.

* CUDA version >= 10
* Compute Capability >= 3.0
* [gcc](https://gcc.gnu.org/) >= 8.0 - check this [page](https://gist.github.com/ax3l/9489132) for more details about nvcc/gcc compatible versions
* [cmake](https://cmake.org/) >= 3.24
* libclang, to match Rust bingen [requirements](https://rust-lang.github.io/rust-bindgen/requirements.html) >= 9.0
* Rust version - see this [page](../rust-configuration.md)

### 2. Import GPU-enabled TFHE-rs

To use the **TFHE-rs** GPU backend in your project, add the following dependency in your `Cargo.toml`.

```toml
tfhe = { version = "~1.9.0", features = ["shortint", "integer", "gpu"] }
```

To additionally enable the GPU-tuned multi-bit PBS parameter set (see [GPU TFHE-rs parameter sets](#gpu-tfhe-rs-parameter-sets)), enable the `gpu-experimental-pbs` feature, which implies `gpu`:

```toml
tfhe = { version = "~1.9.0", features = ["shortint", "integer", "gpu-experimental-pbs"] }
```

If none of the supported backends is configured in `Cargo.toml`, the CPU backend is used.

{% hint style="success" %}
For optimal performance when using **TFHE-rs**, run your code in release mode with the `--release` flag.
{% endhint %}

### 3. Supported platforms

The **TFHE-rs** GPU backend is supported on Linux (x86, aarch64). The following table lists compatibility status for other platforms.

| OS      | x86 | aarch64 |
| ------- |-----|---------|
| Linux   | Yes | Yes     |
| macOS   | No  | No      |
| Windows | No  | No      |
