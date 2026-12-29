use crate::high_level_api::prelude::*;
use crate::high_level_api::{
    generate_keys, set_server_key, ClientKey, ConfigBuilder, FheUint16, ServerKey,
};
use crate::shortint::numa::NumaTopology;
use crate::shortint::parameters::PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128;

/// The operations evaluated by both keys.
fn operations(a: &FheUint16, b: &FheUint16) -> Vec<FheUint16> {
    vec![a + b, a * b, a & b, a >> 3u16, a.gt(b).if_then_else(a, b)]
}

fn keys() -> (ClientKey, ServerKey) {
    generate_keys(ConfigBuilder::with_custom_parameters(
        PARAM_MESSAGE_2_CARRY_2_KS_PBS_TUNIFORM_2M128,
    ))
}

/// Test: the operations of the high-level API on the replicated key, run on a pinned pool of
/// several (fake) nodes with the key set on each of its threads, give the outputs of the plain
/// key, bit for bit.
#[test]
fn test_hlapi_operations_on_replicated_key() {
    let Some(topology) = NumaTopology::split_first_node(2) else {
        return;
    };
    let (cks, sks) = keys();
    let replicated = sks.replicate_on_numa_nodes(&topology).unwrap();
    let pool = topology.pinned_thread_pool_builder().build().unwrap();

    let (clear1, clear2) = (51_234u16, 4_321u16);
    let a = FheUint16::encrypt(clear1, &cks);
    let b = FheUint16::encrypt(clear2, &cks);

    set_server_key(sks);
    let expected = operations(&a, &b);

    pool.broadcast(|_| set_server_key(replicated.clone()));
    let outputs = pool.install(|| operations(&a, &b));

    let decrypted: Vec<u16> = outputs.iter().map(|ct| ct.decrypt(&cks)).collect();
    assert_eq!(
        decrypted,
        [
            clear1.wrapping_add(clear2),
            clear1.wrapping_mul(clear2),
            clear1 & clear2,
            clear1 >> 3,
            clear1.max(clear2),
        ]
    );
    let raw = |cts: Vec<FheUint16>| -> Vec<_> {
        cts.into_iter().map(|ct| ct.into_raw_parts().0).collect()
    };
    assert_eq!(raw(outputs), raw(expected));
}

/// Test: the replicated key refuses to be serialized, as the shortint key it holds does, so that
/// it is never sent or stored in place of the plain key.
#[test]
fn test_hlapi_replicated_key_is_not_serialized() {
    let Some(topology) = NumaTopology::split_first_node(2) else {
        return;
    };
    let (_, sks) = keys();
    let replicated = sks.replicate_on_numa_nodes(&topology).unwrap();

    assert!(bincode::serialize(&sks).is_ok());
    assert!(bincode::serialize(&replicated).is_err());
}
