# Encrypted pseudo random values on the GPU

This document explains how to generate oblivious encrypted pseudo random values on the GPU. The server-side API is identical to the one for the [CPU backend](../../fhe-computation/advanced-features/encrypted-prf.md); only the server-key setup differs. Determinism, versioning (`OprfVersion`, `VersionedOprfSeed`), and the semantics of each generator method are unchanged — refer to the CPU page for those.

## API elements discussed in this document

- [`FheUint::generate_oblivious_pseudo_random`](https://docs.rs/tfhe/latest/tfhe/struct.FheUint.html#method.generate_oblivious_pseudo_random): generates an encrypted random integer taken uniformly over the full integer range.
- [`FheUint::generate_oblivious_pseudo_random_bounded`](https://docs.rs/tfhe/latest/tfhe/struct.FheUint.html#method.generate_oblivious_pseudo_random_bounded): generates an encrypted random integer taken uniformly over `[0, 2^random_bits_count)`.
- [`FheUint::generate_oblivious_pseudo_random_custom_range`](https://docs.rs/tfhe/latest/tfhe/struct.FheUint.html#method.generate_oblivious_pseudo_random_custom_range): generates an encrypted random integer in a user-defined range.
- [`FheUint::get_generate_oblivious_pseudo_random_size_on_gpu`](https://docs.rs/tfhe/latest/tfhe/struct.FheUint.html#method.get_generate_oblivious_pseudo_random_size_on_gpu): returns the GPU memory required to evaluate `generate_oblivious_pseudo_random`. See [Checking GPU memory availability](./run-on-gpu.md#checking-gpu-memory-availability).

## GPU PRF example

The following example mirrors the CPU example but sets up a GPU server key with `CompressedServerKey::new(...).decompress_to_gpu()`. The parameter set, the seed handling, and the output distribution are identical to the CPU case. Before running the operation, we check that the active GPU has enough free memory.

The PRF is deterministic per `(seed, version, server key)`, so to produce a series of distinct random values we call the generator once per distinct seed.

```rust
use tfhe::core_crypto::gpu::check_valid_cuda_malloc;
use tfhe::prelude::FheDecrypt;
use tfhe::{
    set_server_key, ClientKey, CompressedServerKey, ConfigBuilder, FheUint8, GpuIndex,
    OprfVersion, VersionedOprfSeed,
};

pub fn main() {
    let config = ConfigBuilder::default().build();
    let client_key = ClientKey::generate(config);
    let compressed_server_key = CompressedServerKey::new(&client_key);

    set_server_key(compressed_server_key.decompress_to_gpu());

    // Ensure the active GPU has enough free memory for this operation.
    let size = FheUint8::get_generate_oblivious_pseudo_random_size_on_gpu();
    if !check_valid_cuda_malloc(size, GpuIndex::new(0)) {
        panic!("Not enough GPU memory to run generate_oblivious_pseudo_random");
    }

    // DANGER: Static seeds given as an example only
    // use proper seeding strategy depending on use case
    let seeds: [&[u8]; 8] = [
        b"req-0", b"req-1", b"req-2", b"req-3",
        b"req-4", b"req-5", b"req-6", b"req-7",
    ];

    for seed in seeds {
        let versioned = VersionedOprfSeed::new(seed, OprfVersion::V1_9);
        let ct = FheUint8::generate_oblivious_pseudo_random(versioned);
        let value: u8 = ct.decrypt(&client_key);
        println!("Encrypted pseudo-random value: {value}");
    }
}
```
