//! Harness that deserializes a `ProvenCompactCiphertextList` and verifies the ZK proof.

use fuzz_utils::{handle_verify_input, harness_main};

fn main() {
    harness_main(handle_verify_input)
}
