//! CPU benchmarks for the bit-sliced shortint AES-128 transciphering pipeline
//! (`tfhe::transciphering::ciphers::aes`).
//!
//! Available cases (filter with criterion's `--bench` arg or via the Makefile's
//! `BENCH_FILTER`):
//!   * `key_expansion`        : one-time `AesFheKey::new` cost per key.
//!   * `keystream_1_block`    : single CTR block (128 bits) without `apply_keystream`; the unit hot
//!     path.
//!   * `keystream_16_blocks`  : 16 CTR blocks (cheap multi-block measurement).
//!   * `transcipher_16_blocks` : end-to-end `transcipher` over 16 blocks (`next_keystream_bits` +
//!     `apply_keystream`).
//!
//! Run with:
//! ```sh
//! cargo bench --features=shortint,internal-keycache \
//!     --bench shortint-aes-transciphering
//! ```

use benchmark::params_aliases::BENCH_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
use benchmark::utilities::bench_and_record;
use benchmark_spec::tfhe::transciphering::aes::AesFlavor;
use benchmark_spec::tfhe::transciphering::TranscipheringBench;
use benchmark_spec::{BenchmarkMetric, BenchmarkSpec};
use criterion::{criterion_group, Criterion};
use rand::{RngExt, SeedableRng};
use std::hint::black_box;
use tfhe::keycache::NamedParam;
use tfhe::shortint::prelude::*;
use tfhe::shortint::AtomicPatternParameters;
use tfhe::transciphering::ciphers::aes::{
    AesFheRoundKeys, AesFheState, AesPlainKey, AesPlainState,
};
use tfhe::transciphering::{StreamCipher, Transcipherer, TranscipheringOutputLayout};

const N_BLOCKS: usize = 16;
const BLOCK_BITS: usize = 128;
const BLOCK_BYTES: usize = 16;

pub fn cpu_aes_transciphering(c: &mut Criterion) {
    let bench_name = "transciphering::cpu::aes";

    let seed: u64 = rand::rng().random();
    let mut rng = rand::rngs::StdRng::seed_from_u64(seed);

    let key: u128 = rng.random();
    let iv: u128 = rng.random();

    let mut group = c.benchmark_group(bench_name);
    group
        .sample_size(10)
        .measurement_time(std::time::Duration::from_secs(60))
        .warm_up_time(std::time::Duration::from_secs(5));

    let params = BENCH_PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;
    let param_name = params.name();
    let atomic_param: AtomicPatternParameters = params.into();
    let log2_msg = atomic_param.message_modulus().0.ilog2();

    let (cks, sks) = gen_keys(params);
    let enc_key = AesPlainKey::from(key).encrypt(&cks);

    // ---- key_expansion ----
    let benchmark_spec = BenchmarkSpec::new_transciphering(
        TranscipheringBench::Aes(AesFlavor::KeyExpansion),
        &param_name,
        None,
        BenchmarkMetric::Latency,
        None,
    );
    bench_and_record(
        &mut group,
        &benchmark_spec,
        "aes_key_expansion",
        BLOCK_BITS as u64,
        vec![log2_msg; BLOCK_BITS],
        |b| {
            b.iter(|| {
                black_box(AesFheRoundKeys::new(&sks, &enc_key));
            })
        },
    );

    // ---- key_expansion_plus_1_block ----
    // Cold-start cost: fresh key schedule + one CTR block keystream per iter.

    let benchmark_spec = BenchmarkSpec::new_transciphering(
        TranscipheringBench::Aes(AesFlavor::KeyExpansionPlus1Block),
        &param_name,
        None,
        BenchmarkMetric::Latency,
        None,
    );
    bench_and_record(
        &mut group,
        &benchmark_spec,
        "aes_key_expansion_plus_1_block",
        BLOCK_BITS as u64,
        vec![log2_msg; BLOCK_BITS],
        |b| {
            b.iter(|| {
                let fhe_key = AesFheRoundKeys::new(&sks, &enc_key);
                let mut stream = AesFheState::new(fhe_key, iv);
                black_box(stream.next_keystream_bits(&sks, BLOCK_BITS).unwrap());
            })
        },
    );

    // Single stream reused across the remaining benches via `seek(_, 0)`.
    let fhe_key = AesFheRoundKeys::new(&sks, &enc_key);
    let mut stream = AesFheState::new(fhe_key, iv);

    // ---- keystream_1_block ----

    let benchmark_spec = BenchmarkSpec::new_transciphering(
        TranscipheringBench::Aes(AesFlavor::Keystream1Block),
        &param_name,
        None,
        BenchmarkMetric::Latency,
        None,
    );
    bench_and_record(
        &mut group,
        &benchmark_spec,
        "aes_keystream_1_block",
        BLOCK_BITS as u64,
        vec![log2_msg; BLOCK_BITS],
        |b| {
            b.iter(|| {
                stream.seek(&sks, 0);
                black_box(stream.next_keystream_bits(&sks, BLOCK_BITS).unwrap());
            })
        },
    );

    // ---- keystream_16_blocks ----
    let total_bits = BLOCK_BITS * N_BLOCKS;

    let benchmark_spec = BenchmarkSpec::new_transciphering(
        TranscipheringBench::Aes(AesFlavor::Keystream16Blocks),
        &param_name,
        None,
        BenchmarkMetric::Latency,
        None,
    );
    bench_and_record(
        &mut group,
        &benchmark_spec,
        "aes_keystream_16_blocks",
        total_bits as u64,
        vec![log2_msg; total_bits],
        |b| {
            b.iter(|| {
                stream.seek(&sks, 0);
                black_box(stream.next_keystream_bits(&sks, total_bits).unwrap());
            })
        },
    );

    // ---- transcipher_16_blocks ----
    // Pre-compute the symmetric ciphertext so the bench only times the FHE
    // side. The clear `AesPlainStream` starts at counter 0, matching our
    // `seek(&sks, 0)` reset below.
    let total_bytes = BLOCK_BYTES * N_BLOCKS;
    let message = vec![0u8; total_bytes];
    let sym_cipher = AesPlainState::new(key, iv).encrypt(&message).unwrap();
    let layout =
        TranscipheringOutputLayout::radix(sym_cipher.n_bits(), sks.message_modulus).unwrap();

    let benchmark_spec = BenchmarkSpec::new_transciphering(
        TranscipheringBench::Aes(AesFlavor::Transcipher16Blocks),
        &param_name,
        None,
        BenchmarkMetric::Latency,
        None,
    );
    bench_and_record(
        &mut group,
        &benchmark_spec,
        "aes_transcipher_16_blocks",
        total_bits as u64,
        vec![log2_msg; total_bits],
        |b| {
            b.iter(|| {
                stream.seek(&sks, 0);
                black_box(stream.transcipher(&sks, &sym_cipher, &layout).unwrap());
            })
        },
    );

    group.finish();
}

criterion_group!(cpu_aes, cpu_aes_transciphering);

fn main() {
    cpu_aes();
    Criterion::default().configure_from_args().final_summary();
}
