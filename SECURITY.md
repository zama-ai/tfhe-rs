# Security Policy

We take security seriously. If you discover a vulnerability, please follow the guidelines below to report it to us responsibly.

## Scope and threat model

Read this section before you report. It applies to every finding, whether a person or an automated tool found it. A finding outside this scope is not eligible for a security advisory or bounty under this policy. If it is still a bug, open a normal issue.

### Threat model

TFHE-rs is a library. The key owner holds the secret `ClientKey`. The server holds only public material (server key, public key, CRS) and computes on ciphertexts. The server is trusted to compute correctly, and it is not trusted with plaintexts.

The attacker is a client that sends serialized ciphertexts and proofs to a server. The attacker controls every byte that it sends, including the metadata of a list and the seed of a seeded (compressed) ciphertext. It can also read every ciphertext, public key and proof. The attacker does not control what the server configures: the parameter set, the keys and their tags, the CRS and the proof metadata.

TFHE-rs is both a production library and a research library. Only one path is hardened for untrusted input. Production users, such as the Zama Protocol, use this path:

1. Deserialize with `safe_deserialize_conformant`, with the conformance parameters of the expected parameter set and a size limit that fits the expected object.
2. Verify the zero-knowledge proof of a compact ciphertext list before its expansion.
3. Compute with the high-level API (the `Fhe*` types), with production parameters: 2 message bits and 2 carry bits.

**Analyze every finding on the assumption that the input passed the conformance check (`is_conformant`). This check is the main defense.** It validates the object against the expected parameters: each block must declare empty carries and the nominal noise level, a list must have the expected expansion kind, and the curve points of a proof must be valid. An input that conformance rejects is not a vulnerability, unless deserialization or the conformance check itself panics (guarantee 3).

### Security guarantees

A vulnerability is a break of one of these guarantees on the hardened path. These cases off this path are also vulnerabilities, rated **Low**: see *Code below the high-level API* and *Non-production code and parameters* below.

1. **Confidentiality.** Ciphertexts, public keys and proofs do not reveal the secret key or the plaintexts, at the claimed security level (128 bits, IND-CPA^D).
2. **Proof soundness.** A proof verifies only if its statement is true: the list is an encryption under the public key, with a plaintext and a noise within the bounds of the CRS. It verifies only with the ciphertext list, public key, CRS and metadata that it was made for.
3. **Robust parsing.** For any input, deserialization (including `Upgrade` implementations) and the conformance check do not panic, and do not allocate memory out of proportion to the size limit.
4. **Robust computation.** After an input passes conformance, proof verification, expansion and every operation of the high-level API return a result or an error. They do not panic, corrupt memory, or use more memory or compute than the expected parameters allow.
5. **Clean inputs.** After proof verification, the high-level and `integer` expansions give clean ciphertexts (empty carries, nominal noise), whatever the attacker encrypted in the list.
6. **Correct results.** On inputs that the high-level API can produce, a high-level operation decrypts to the correct value, except with the failure probability of the parameter set. When an operation succeeds on the GPU or HPU backend, it decrypts to the same value as on the CPU.
7. **Randomness.** Key generation and encryption use unpredictable randomness that does not repeat, from the default seeder.

A conformance check that misses a property that later code relies on breaks guarantee 4. So does a type that production code receives from untrusted parties but that has no conformance check.

### Out of scope

- **A skipped check.** The finding needs an API that skips a step of the hardened path: plain `serde` deserialization, `safe_deserialize` (no conformance), a `disable_*` option, a size limit larger than the available memory, or an expansion without proof verification when the finding needs what the proof guarantees.
- **A trusted input.** The finding needs an attacker-chosen parameter set, key, key tag or CRS, or an attacker-chosen HPU configuration or firmware. The application must authenticate the keys and the CRS that it loads. CRS generation is out of scope.
- **The attacker's own data.** A client chooses the values and the types of its own list. It gains nothing when it changes them, and a wrong result on its own malformed data is not a vulnerability. The proof does not authenticate the sender of a list or the order of lists: protection against a man in the middle belongs to the application.
- **Code below the high-level API.** `unchecked_*` operations; functions of the `core_crypto` layer; functions of the `integer` and `shortint` layers on inputs that do not meet their documented preconditions; inputs that the high-level API cannot produce and that conformance rejects. These layers have preconditions that the high-level API enforces. Other defects in `integer` and `shortint` functions that the high-level API does not expose are rated **Low**.
- **Non-production code and parameters.** Parameter sets that TFHE-rs does not ship with a 128-bit security claim (for example test parameter sets); debug, profiling and experimental features, and the `tfhe-experimental` crate; benchmarks, examples, tests, CI and scripts; panics that occur only with debug assertions, overflow checks or the `noise-asserts` feature. For operations that use `FheUint2` or `FheInt2`, only memory unsafety is a vulnerability. Defects that need a shipped 128-bit parameter set other than the production parameters are rated **Low**.
- **Language bindings.** The C API, and the server-side functions of the JS on WASM API (for example proof verification, expansion of a list, decompression of a ciphertext). The high-level client-side functions of the JS on WASM API (encryption, decryption, proof generation) stay in scope for guarantees 1 and 7. Key generation in JS on WASM is for tests only and is out of scope.
- **Responsibilities of the application.** The choice of the security model (parameter sets with a failure probability of 2^-64 are for IND-CPA only; sIND-CPA^D needs [re-randomization](tfhe/docs/fhe-computation/advanced-features/rerand.md) of the inputs). The seeds that the caller supplies: re-randomization and the encrypted PRF are deterministic by design. The limits on input size and request rate. The binding of a proof to its context: a second valid proof for the same true statement is not a vulnerability, and the application binds a proof to its context through the proof metadata. The correct use of the API: misuse can panic or give a wrong result, for example an operation without a server key.
- **Attacks outside the model.** A server that does not compute correctly: TFHE-rs does not prove that a computation is correct. The server also sees sizes, types and the order of operations. Side channels, and an attacker who reads the memory of a process. Trivial ciphertexts, which are not encrypted by design.
- **No demonstrated impact.** A theoretical claim without a working attack, or without an attack cost below the claimed security level. A missing check on a value that the attacker cannot set. A lint or style finding.
- **Another project.** Smart contracts, the fhevm protocol and the KMS have their own repositories and security policies.

### Severity

Zama rates in-scope vulnerabilities on four levels, not by CVSS score: **Critical**, **High**, **Medium** (**Moderate** in GitHub advisories) and **Low**. Out-of-scope findings receive no severity rating, except the cases that the Out of scope list rates **Low**. Zama sets the final severity. Zama publishes a security advisory when users must upgrade urgently. A Low vulnerability can be fixed in a regular release without an advisory.

| Level | Impact (guarantee number) |
| --- | --- |
| **Critical** | Practical recovery of the secret key, or of all or part of the value of a high-level ciphertext (such as a bit or a range) (1). Predictable or repeated default-seeder randomness that breaks key generation or encryption (7). A proof that verifies for a false statement (invalid encryption, or plaintext or noise outside the CRS bounds), or for different proven ciphertexts, public key, CRS or metadata than the ones it was made for (2; reordering or relabeling a client's own list is out of scope). Memory unsafety (such as out-of-bounds memory access, use-after-free or arbitrary code execution) reachable on the hardened path (3, 4). |
| **High** | Security demonstrably below 128 bits with a concrete attack or under the [security estimator](tfhe/docs/getting-started/security-and-cryptography.md) without practical recovery of the key or of plaintext bits (1). A proof-soundness break needing a non-default option (2). Reduced default-seeder entropy that brings attack cost below 128 bits, without predictable or repeated keys or ciphertexts (7). Verified expansion producing dirty blocks from an untrusted list without key or plaintext recovery (5). Silent wrong decryption, failure probability above the parameter set's bound, or GPU or HPU disagreeing with CPU on a production-path operation when an untrusted client can trigger it on valid inputs (6). On the production path, reachable from untrusted bytes: process abort, release-mode panic, OOM, GPU or HPU fault without memory unsafety, memory allocation out of proportion to the size limit (3), or memory or compute beyond what the expected parameters allow (4). |
| **Medium** | Any High availability or correctness impact (3, 4, 6) on a secondary type or operation, or on the production path only under a non-default option. |
| **Low** | Wrong result, panic or extra memory or compute on the hardened path that requires a correct server-side use of the high-level API that no untrusted client input can trigger (3, 4, 6). Any defect of the kinds in guarantees 1 to 7 that needs an `integer` or `shortint` function that the high-level API does not expose, or a shipped 128-bit parameter set other than the production parameters. |

Definitions for this table:

- The **production path** is: proof verification and expansion, compression and decompression, re-randomization, noise squashing, the encrypted PRF, `FheUint*` (except `FheUint2`, `bitslice` and `KVStore`), `FheBool`, safe deserialization and conformance of these types and of the ciphertext lists, compressed lists and proofs above, and key generation and encryption.
- A **secondary** type or operation is any other high-level type or operation on the hardened path, except `FheUint2` and `FheInt2` (for example `FheInt*`, `bitslice` and `KVStore`).
- A **non-default option** is a documented setting that keeps execution on the hardened path (not one that skips a check, and not a feature or parameter set listed under Out of scope). The backend (CPU, GPU or HPU) is not a non-default option, and a non-default option does not lower guarantees 1, 5 or 7.

How to apply the levels:

- **Established impact only.** Rate the impact the defect establishes on the hardened path (for the Low cases off this path, the impact through that function or parameter set), not a hypothetical chain assuming skipped conformance or access to decryption results beyond the security model of the parameter set (see *Responsibilities of the application*). Two reports of the same defect receive the same severity.
- **Conformance bypasses.** Rate a missing or broken conformance check by the worst break of guarantees 1 to 7 established when later code runs on the accepted input. A missing check that causes no break has no demonstrated impact (out of scope).
- **Availability is never Critical.** Panics, aborts, OOMs and extra memory or compute without memory unsafety are at most **High**.
- **Root causes and chains.** Rate one root cause by its worst impact. Bundling unrelated Low or out-of-scope findings does not raise the severity. A chain of in-scope defects, each demonstrated on the hardened path, is rated by its end impact.

### What a report must contain

One report covers one finding: one root cause, or one chain of defects with one end impact. Send any other finding in a separate report.

- The commit hash or release tag, the parameter set, the backend (CPU, GPU or HPU) and the Cargo features.
- The guarantee that the finding breaks, the severity level it meets and why, and the path from the attacker's bytes to the bug, with file paths and line numbers.
- A reproducer that runs in a release build: the exact command, the expected result and the actual result. Its input must pass `safe_deserialize_conformant`; if conformance does not apply, say why.

Reports that are out of scope, duplicate, or lack enough detail may be closed without individual follow-up. We prioritize follow-up through the private GHSA thread for reports accepted for triage.

## Reporting a Vulnerability

If you find a security-related bug in this project, we kindly ask you for responsible disclosure and for giving us
appropriate time to react, analyze and develop a fix to mitigate the found security vulnerability.

Please report any vulnerability privately using the [GitHub security advisory report](https://github.com/zama-ai/tfhe-rs/security/advisories/new).

## Recognition

We appreciate and acknowledge responsible reporters publicly (unless requested otherwise) in our security advisories and contributors list.

## Bug Bounty

Eligible security vulnerabilities may qualify for Zama's bug bounty program.
See https://www.zama.org/security for scope, rewards, and the submission process.
