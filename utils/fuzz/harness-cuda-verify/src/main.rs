//! GPU harness: deserialize a `ProvenCompactCiphertextList`, move it to the GPU, verify the ZK
//! proof.
//!
//! The host→device transfer
//! (`CudaProvenCompactCiphertextList::from_proven_compact_ciphertext_list`) happens inside
//! `move_to_current_device`. Verification itself is routed through `tfhe-zk-pok/gpu`. The
//! CUDA-aware AFL entry point ensures the CUDA context is created in the forkserver parent.

use fuzz_utils::{ExecEndCause, GpuFuzzContext, handle_verify_input, harness_cuda_main};

fn handle_input(input: &[u8], ctx: &GpuFuzzContext) -> ExecEndCause {
    handle_verify_input(input, &ctx.conformance_params, &ctx.crs, &ctx.public_key)
}

fn main() {
    harness_cuda_main(handle_input)
}
