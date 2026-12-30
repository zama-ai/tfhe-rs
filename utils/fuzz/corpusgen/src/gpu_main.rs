use std::fs::File;
use std::path::Path;

use fuzz_utils::{
    AUX_MAX_SIZE, AuxDataDir, CorpusDir, FUZZ_DOMAIN_SEPARATOR,
    INSECURE_FUZZ_GPU_COMPRESSION_PARAMS, INSECURE_FUZZ_GPU_KS_PARAMS, INSECURE_FUZZ_GPU_PARAMS,
    INSECURE_FUZZ_GPU_PKE_PARAMS,
};
use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};
use tfhe::core_crypto::prelude::*;
use tfhe::integer::U256;
use tfhe::safe_serialization::safe_serialize;
use tfhe::zk::CompactPkeCrs;
use tfhe::{
    ClientKey, CompactCiphertextList, CompactCiphertextListBuilder, CompactPublicKey,
    ConfigBuilder, ProvenCompactCiphertextList, generate_keys,
};

// Fixed seed so regenerating the big corpus produces the same bytes — AFL campaigns
// should start from an identical seed input across runs.
const BIG_CORPUS_SEED: u64 = 0x000F_022B_16C0_u64;
const BIG_CORPUS_ITEMS: usize = 32;

fn push_small(builder: &mut CompactCiphertextListBuilder) {
    // One ciphertext per fhevm backend-ciphertext variant (H ∪ U160), fixed values.
    // U160 lives in a U256 container with the top 96 bits zero (fhevm eaddress encoding).
    let u160_val = U256::from((1u128, (1u128 << 32) - 1));
    let u256_val = U256::from((2u128, 3u128));

    builder
        .push(true)
        .push(137u8)
        .push(42069u16)
        .push(123_456_789u32)
        .push(9_876_543_210u64)
        .push(1_000_000_000_000_000_000u128);
    builder.push_with_num_bits(u160_val, 160).unwrap();
    builder.push(u256_val);
}

fn push_big(builder: &mut CompactCiphertextListBuilder, rng: &mut StdRng) {
    // Distribution per item: with probability 1/10 pick uniformly from the "others"
    // set {U8, U16, U32, U128, U256}; otherwise pick uniformly from {Bool, U64, U160}
    // (each gets 3/10 of the total). Values are random.
    for _ in 0..BIG_CORPUS_ITEMS {
        if rng.gen_range(0..10) == 0 {
            match rng.gen_range(0..5) {
                0 => {
                    builder.push(rng.r#gen::<u8>());
                }
                1 => {
                    builder.push(rng.r#gen::<u16>());
                }
                2 => {
                    builder.push(rng.r#gen::<u32>());
                }
                3 => {
                    builder.push(rng.r#gen::<u128>());
                }
                _ => {
                    let v = U256::from((rng.r#gen::<u128>(), rng.r#gen::<u128>()));
                    builder.push(v);
                }
            }
        } else {
            match rng.gen_range(0..3) {
                0 => {
                    builder.push(rng.r#gen::<bool>());
                }
                1 => {
                    builder.push(rng.r#gen::<u64>());
                }
                _ => {
                    // U160 in a U256 container, top 96 bits zero (fhevm eaddress).
                    let low128 = rng.r#gen::<u128>();
                    let high32 = rng.r#gen::<u32>() as u128;
                    let v = U256::from((low128, high32));
                    builder.push_with_num_bits(v, 160).unwrap();
                }
            }
        }
    }
}

fn write_corpus(corpus_path: &Path, compact_list: &ProvenCompactCiphertextList) {
    std::fs::create_dir_all(corpus_path.parent().unwrap()).unwrap();
    let f = File::create(corpus_path).unwrap();
    safe_serialize(compact_list, f, AUX_MAX_SIZE).unwrap();
}

fn write_aux(
    aux: &AuxDataDir,
    client_key: &ClientKey,
    crs: &CompactPkeCrs,
    compact_pub_key: &CompactPublicKey,
) {
    std::fs::create_dir_all(aux).unwrap();
    safe_serialize(
        client_key,
        File::create(aux.gpu_client_key_path()).unwrap(),
        AUX_MAX_SIZE,
    )
    .unwrap();
    safe_serialize(crs, File::create(aux.gpu_crs_path()).unwrap(), AUX_MAX_SIZE).unwrap();
    safe_serialize(
        compact_pub_key,
        File::create(aux.gpu_public_key_path()).unwrap(),
        AUX_MAX_SIZE,
    )
    .unwrap();
}

fn main() {
    // Shared setup: one keypair, one CRS, one public key for both corpora. Sharing avoids
    // paying the key/CRS generation cost twice, and lets the harness verify either corpus
    // against the same aux data (though we still write both sibling aux dirs for the
    // documented per-campaign layout).
    let config = ConfigBuilder::with_custom_parameters(INSECURE_FUZZ_GPU_PARAMS)
        .use_dedicated_compact_public_key_parameters((
            INSECURE_FUZZ_GPU_PKE_PARAMS,
            INSECURE_FUZZ_GPU_KS_PARAMS,
        ))
        .enable_compression(INSECURE_FUZZ_GPU_COMPRESSION_PARAMS)
        .build();
    let (client_key, _) = generate_keys(config);
    let compact_pub_key = CompactPublicKey::new(&client_key);

    // FUZZ: max_bit_size=4 shrinks the CRS (k=1, smallest D, smallest d+k MSMs). Trade-off:
    // build_with_proof_packed splits the ciphertext list into many more sub-proofs (k=1
    // → ~one sub-proof per shortint), and verify runs par_iter over all of them. Big-corpus
    // verify time in the fuzz harness is dominated by ZK_CUDA_FUZZ_STUBS so the sub-proof
    // cost is paid once here at corpusgen, not during the campaign.
    let crs = CompactPkeCrs::from_config(config, 4).unwrap();

    // Regular corpus.
    println!("==> Generating regular corpus");
    let mut small_builder = CompactCiphertextList::builder(&compact_pub_key);
    push_small(&mut small_builder);
    let small_list = small_builder
        .build_with_proof_packed(&crs, FUZZ_DOMAIN_SEPARATOR, ZkComputeLoad::Verify)
        .unwrap();
    let small_corpus = CorpusDir::new();
    write_corpus(&small_corpus.gpu_input_path(), &small_list);
    write_aux(&AuxDataDir::new(), &client_key, &crs, &compact_pub_key);

    // Big corpus (BIG_CORPUS_ITEMS, randomised types; see push_big for distribution).
    println!("==> Generating big corpus ({BIG_CORPUS_ITEMS} items)");
    let mut big_builder = CompactCiphertextList::builder(&compact_pub_key);
    let mut rng = StdRng::seed_from_u64(BIG_CORPUS_SEED);
    push_big(&mut big_builder, &mut rng);
    let big_list = big_builder
        .build_with_proof_packed(&crs, FUZZ_DOMAIN_SEPARATOR, ZkComputeLoad::Verify)
        .unwrap();
    let big_corpus = CorpusDir::new_gpu_big();
    write_corpus(&big_corpus.gpu_input_path(), &big_list);
    write_aux(
        &AuxDataDir::new_gpu_big(),
        &client_key,
        &crs,
        &compact_pub_key,
    );

    println!("==> Done");
}
