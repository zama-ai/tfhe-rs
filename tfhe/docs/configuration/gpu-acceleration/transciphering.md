# Transciphering on the GPU

This document explains how to use the one-time pad (OTP) transciphering functionality on the GPU. The server-side API is identical to the one for the [CPU backend](../../fhe-computation/advanced-features/transciphering.md); only the server-key setup differs. The security considerations around pad reuse and safe deserialization also apply unchanged — refer to the CPU page.

## API elements discussed in this document

- [`OneTimePadFheSecretMask::new_random`](https://docs.rs/tfhe/latest/tfhe/struct.OneTimePadFheSecretMask.html#method.new_random): generates an encrypted pad of a given bit-length, derived from a seed.
- [`OneTimePadFheSecretMask::squash_noise`](https://docs.rs/tfhe/latest/tfhe/struct.OneTimePadFheSecretMask.html#method.squash_noise): produces a noise-squashed version of the pad ready to be decrypted by the pad holder.
- [`StreamCiphertextList::builder`](https://docs.rs/tfhe/latest/tfhe/struct.StreamCiphertextList.html#method.builder): builds a client-side list of values XORed with the plaintext pad.
- [`TranscipherSession::one_time_pad`](https://docs.rs/tfhe/latest/tfhe/struct.TranscipherSession.html#method.one_time_pad): opens a transciphering session that consumes the encrypted pad and the client list to produce FHE ciphertexts.
- [`OneTimePadFheSecretMask::move_to_current_device`](https://docs.rs/tfhe/latest/tfhe/struct.OneTimePadFheSecretMask.html#method.move_to_current_device): moves an existing pad to the active device, for example after deserialization or when switching between CPU and GPU server keys.
- [`safe_deserialize_conformant`](https://docs.rs/tfhe/latest/tfhe/safe_serialization/fn.safe_deserialize_conformant.html) with [`IntegerStreamCiphertextListConformanceParams`](https://docs.rs/tfhe/latest/tfhe/struct.IntegerStreamCiphertextListConformanceParams.html): safely deserializes a client-produced `StreamCiphertextList` after validating its shape against the server's parameters. **Required** on untrusted inputs.

## Pad portability across devices

A pad generated under a CPU server key can be used with a GPU server key and vice versa, as long as the same seed and [parameter set](./run-on-gpu.md#gpu-tfhe-rs-parameter-sets) are used on both sides. After deserializing a pad, or when switching the active server key between CPU and GPU, call `move_to_current_device` on the pad to place it on the current device before using it in `TranscipherSession::one_time_pad`.

## GPU OTP transciphering example

The example below is the GPU counterpart of the CPU OTP example. The parameter set is the same — `V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128` already bundles the classic PBS parameters used by default on GPU — only the server-key setup differs: `CompressedServerKey::new(...).decompress_to_gpu()` instead of `generate_keys`.

The client-produced `StreamCiphertextList` is XORed user input, so when the server receives it from an untrusted source it must be deserialized with `safe_deserialize_conformant` against the expected `IntegerStreamCiphertextListConformanceParams`. The example shows the full round-trip through `safe_serialize` / `safe_deserialize_conformant`.

```rust
use tfhe::prelude::*;
use tfhe::safe_serialization::{safe_deserialize_conformant, safe_serialize};
use tfhe::shortint::parameters::v1_9::meta::cpu::V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128;
use tfhe::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
use tfhe::transciphering::{OneTimePadPlainState, StreamCipherKind};
use tfhe::{
    set_server_key, ClientKey, CompressedServerKey, FheBool, FheInt8, FheUint64,
    HlTranscipherer, IntegerStreamCiphertextListConformanceParams, OneTimePadFheSecretMask,
    Seed, StreamCiphertextList, TranscipherSession,
};

const SIZE_LIMIT: u64 = 1 << 30;

pub fn main() {
    // These parameters enable transciphering, and noise squashing to decrypt the pad.
    let client_key =
        ClientKey::generate(V1_9_META_PARAM_CPU_2_2_KS_PBS_PKE_TO_SMALL_ZKV2_TUNIFORM_2M128);
    let compressed_server_key = CompressedServerKey::new(&client_key);

    set_server_key(compressed_server_key.decompress_to_gpu());

    // Server: generate an encrypted pad, large enough for a u64, a bool and an i8.
    // Each value starts on a byte boundary, so the bool takes 8 bits of the pad.
    let n_bits: u64 = 64 + 8 + 8;
    // DANGER: Static Seed(0) given as an example only
    // use proper seeding strategy depending on use case
    let fhe_pad = OneTimePadFheSecretMask::new_random(Seed(0), n_bits).unwrap();

    // Decrypt the pad and send it to the client.
    let squashed_pad = fhe_pad.squash_noise().unwrap();
    let plain_pad = squashed_pad.decrypt(&client_key);

    // Client: encrypt the values with the pad.
    let clear_a: u64 = 1234567;
    let clear_b = true;
    let clear_c: i8 = -42;

    let client_list = StreamCiphertextList::builder()
        .push(clear_a)
        .push(clear_b)
        .push(clear_c)
        .build(&mut OneTimePadPlainState::new(plain_pad))
        .unwrap();

    // Client → server: serialize the XORed input list and send it over the wire.
    let mut wire = vec![];
    safe_serialize(&client_list, &mut wire, SIZE_LIMIT).unwrap();

    // Server: validate and deserialize the untrusted input against the expected shape.
    let conformance = IntegerStreamCiphertextListConformanceParams::from_parameters_and_max_n_bits(
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
        StreamCipherKind::OneTimePad,
        n_bits as usize,
    );
    let list: StreamCiphertextList =
        safe_deserialize_conformant(wire.as_slice(), SIZE_LIMIT, &conformance).unwrap();

    // Server: transcipher the values using the encrypted pad.
    let mut session = TranscipherSession::one_time_pad(fhe_pad).unwrap();
    let expander = session.transcipher_list(&list).unwrap();

    let a: FheUint64 = expander.get(0).unwrap().unwrap();
    let b: FheBool = expander.get(1).unwrap().unwrap();
    let c: FheInt8 = expander.get(2).unwrap().unwrap();

    // The transciphered values are regular ciphertexts, ready for FHE computations.
    let dec_a: u64 = a.decrypt(&client_key);
    let dec_b: bool = b.decrypt(&client_key);
    let dec_c: i8 = c.decrypt(&client_key);
    assert_eq!((dec_a, dec_b, dec_c), (clear_a, clear_b, clear_c));

    println!("Transciphered values: ({dec_a}, {dec_b}, {dec_c})");
}
```
