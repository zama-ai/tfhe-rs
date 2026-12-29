# Ciphertext Re-Randomization on the GPU

This document explains how to re-randomize encrypted inputs on the GPU before using them in an FHE computation. The API is identical to the one for the [CPU backend](../../fhe-computation/advanced-features/rerand.md); only the server-key setup differs.

## API elements discussed in this document

- [`FheUint::re_randomize`](https://docs.rs/tfhe/latest/tfhe/struct.FheUint.html#method.re_randomize): re-randomizes a ciphertext in place using a seed produced by a [`ReRandomizationContext`](https://docs.rs/tfhe/latest/tfhe/struct.ReRandomizationContext.html).
- [`ReRandomizationContext`](https://docs.rs/tfhe/latest/tfhe/struct.ReRandomizationContext.html) / [`ReRandomizationMode`](https://docs.rs/tfhe/latest/tfhe/enum.ReRandomizationMode.html): bind each re-randomization to the ciphertexts being consumed, the function description, and a nonce; `ReRandomizationMode::default()` performs the re-randomization without requiring a dedicated [`CompactPublicKey`](https://docs.rs/tfhe/latest/tfhe/struct.CompactPublicKey.html).

## Compatibility

Two configurations of the re-randomization are available at the parameter level, selected via [`ReRandomizationConfiguration`](https://docs.rs/tfhe/latest/tfhe/enum.ReRandomizationConfiguration.html) in the `MetaParameters` (or directly via [`ReRandomizationParameters`](https://docs.rs/tfhe/latest/tfhe/enum.ReRandomizationParameters.html)):

Since **v1.9.0**, GPU re-randomization with `DerivedCompactPublicKeyWithoutKeySwitch` performs a PBS, matching the CPU behavior. This induces additional computation, increasing re-rand operation latency. 

- **`DerivedCompactPublicKeyWithoutKeySwitch`** — the [`CompactPublicKey`](https://docs.rs/tfhe/latest/tfhe/struct.CompactPublicKey.html) The example below uses this mode, through the `V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128` meta-parameter set. 
- **[deprecated] `LegacyDedicatedCompactPublicKeyWithKeySwitch`** — uses a dedicated `CompactPublicKey` and a key-switching key to move the re-randomization encryption from the CPK secret key to the compute secret key.  

## GPU re-randomization example

The example below is the GPU counterpart of the CPU re-randomization example. The parameter set is the same — `V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128` already enables re-randomization and bundles the classic PBS parameters used by default on GPU — only the server-key setup differs: `CompressedServerKey::new(...).decompress_to_gpu()` instead of `generate_keys`.

```rust
use tfhe::prelude::*;
use tfhe::shortint::parameters::v1_9::meta::cpu::V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
use tfhe::{
    set_server_key, ClientKey, CompressedCiphertextListBuilder, CompressedServerKey, FheUint64,
    ReRandomizationContext, ReRandomizationMode,
};

pub fn main() {
    // The chosen parameters have re-rand enabled and don't require an extra CompactPublicKey
    let client_key =
        ClientKey::generate(V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128);
    let compressed_server_key = CompressedServerKey::new(&client_key);

    let compact_public_encryption_domain_separator = *b"TFHE_Enc";
    let rerand_domain_separator = *b"TFHE_Rrd";

    set_server_key(compressed_server_key.decompress_to_gpu());

    // We want to compute FheUint64 + FheUint64, prepare inputs
    let clear_a = rand::random::<u64>();
    let clear_b = rand::random::<u64>();
    let a = FheUint64::encrypt(clear_a, &client_key);
    let b = FheUint64::encrypt(clear_b, &client_key);

    // Simulate the data being stored on disk
    let mut builder = CompressedCiphertextListBuilder::new();
    builder.push(a);
    builder.push(b);
    let list = builder.build().unwrap();

    // Actual Re-Randomization context
    let c = {
        // Inputs are fetched from storage
        let mut a: FheUint64 = list.get(0).unwrap().unwrap();
        let mut b: FheUint64 = list.get(1).unwrap().unwrap();

        // Simulate a 256 bits nonce to make the execution unique
        let nonce: [u8; 256 / 8] = core::array::from_fn(|_| rand::random());

        let mut re_rand_context = ReRandomizationContext::new(
            rerand_domain_separator,
            // First is the function description, second is a nonce
            [b"FheUint64+FheUint64".as_slice(), nonce.as_slice()],
            compact_public_encryption_domain_separator,
        );

        // Add ciphertexts to the context
        re_rand_context.add_ciphertext(&a);
        re_rand_context.add_ciphertext(&b);

        // Get the seeds for the re-randomization
        let mut seed_gen = re_rand_context.finalize();

        // Re-Randomize a and b
        a.re_randomize(ReRandomizationMode::default(), seed_gen.next_seed().unwrap())
            .unwrap();
        b.re_randomize(ReRandomizationMode::default(), seed_gen.next_seed().unwrap())
            .unwrap();

        // Compute our function F
        a + b
    };

    // Check everything went well
    let dec: u64 = c.decrypt(&client_key);
    assert_eq!(clear_a.wrapping_add(clear_b), dec);
}
```
