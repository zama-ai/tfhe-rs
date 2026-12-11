//! GPU harness: deserialize → re-randomize + expand at the proven-list level → compress. No
//! arithmetic on the expanded ciphertexts — the compute stage was dropping exec rate below
//! AFL's useful threshold at the synthetic fuzz params without covering kernels beyond what
//! the expand path already does. `rerand_and_expand_without_verification` drives the GPU
//! rerand + list-level expand kernels, and `builder.build()` drives compression.

use tfhe::ProvenCompactCiphertextList;
use tfhe::safe_serialization::safe_deserialize_conformant;

use fuzz_utils::{
    ExecEndCause, GpuFuzzContext, INPUT_MAX_SIZE, harness_cuda_main,
    rerand_and_expand_without_verification, use_list_gpu,
};

fn handle_input(input: &[u8], ctx: &GpuFuzzContext) -> ExecEndCause {
    let Ok(ct_list) = safe_deserialize_conformant::<ProvenCompactCiphertextList>(
        input,
        INPUT_MAX_SIZE,
        &ctx.conformance_params,
    ) else {
        return ExecEndCause::SafeDeserializationFailed;
    };

    let exp = match rerand_and_expand_without_verification(&ct_list, &ctx.public_key, input) {
        Ok(e) => e,
        Err(cause) => return cause,
    };

    use_list_gpu(&exp)
}

fn main() {
    harness_cuda_main(handle_input)
}
