//! Harness that deserializes, verifies, and re-randomize+expands a `ProvenCompactCiphertextList`
//! on GPU — mirroring the fhevm host-executor path.
//!
//! Verification routes through the GPU ZK backend (via the `tfhe/gpu-zk` feature, which pulls
//! in `tfhe-zk-pok/gpu`). On a valid proof the harness proceeds to
//! `rerand_and_expand_verified_list`, which runs
//! `ProvenCompactCiphertextList::re_randomize_and_expand_without_verification` and extracts each
//! element — no arithmetic, no compression. Uses the CUDA-aware AFL entry point so the CUDA context
//! is created in the forkserver parent.

use tfhe::ProvenCompactCiphertextList;
use tfhe::safe_serialization::safe_deserialize_conformant;

use fuzz_utils::{
    ExecEndCause, FUZZ_DOMAIN_SEPARATOR, GpuFuzzContext, INPUT_MAX_SIZE, harness_cuda_main,
    rerand_and_expand_verified_list,
};

fn handle_input(input: &[u8], ctx: &GpuFuzzContext) -> ExecEndCause {
    let Ok(ct_list) = safe_deserialize_conformant::<ProvenCompactCiphertextList>(
        input,
        INPUT_MAX_SIZE,
        &ctx.conformance_params,
    ) else {
        return ExecEndCause::SafeDeserializationFailed;
    };

    if ct_list
        .verify(&ctx.crs, &ctx.public_key, FUZZ_DOMAIN_SEPARATOR)
        .is_invalid()
    {
        return ExecEndCause::ZkVerificationFailed;
    }

    rerand_and_expand_verified_list(&ct_list, &ctx.public_key, input)
}

fn main() {
    harness_cuda_main(handle_input)
}
