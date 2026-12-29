# Security Policy

We take security seriously. If you discover a vulnerability, please follow the guidelines below to report it to us responsibly.

## Scope and threat model

Read this section before you report. It applies to every finding, whether a person or an automated tool found it. A finding outside this scope is not eligible for a security advisory or bounty under this policy. If it is still a bug, open a normal issue.

### Threat model

TFHE-rs is a library. The key owner holds the secret `ClientKey`. The server holds only public material (server key, public key, CRS) and computes on ciphertexts. The server is trusted to compute correctly, and it is not trusted with plaintexts.

The attacker is a client that sends serialized ciphertexts and proofs to a server.

- The attacker controls every byte that it sends, including the metadata of a list and the seed of a seeded (compressed) ciphertext.
- The attacker can read every ciphertext, public key and proof.
- The attacker can choose the sequence of high-level operations that the server runs on these inputs, and their clear operands. This is the case when the attacker calls or writes a smart contract.
- The attacker does not control what the server configures: the parameter set, the keys and their tags, the CRS and the proof metadata.

TFHE-rs is both a production library and a research library. Only one path is hardened for untrusted input. Production users, such as the Zama Protocol, use this path:

1. Deserialize with `safe_deserialize_conformant`, with the conformance parameters of the expected parameter set and a size limit that fits the expected object.
2. Verify the zero-knowledge proof of a compact ciphertext list before its expansion.
3. Compute with the high-level API (the `Fhe*` types), with production parameters: 2 message bits and 2 carry bits.

```
untrusted bytes -> safe_deserialize_conformant -> proof verification -> expansion -> high-level operations
```

**Analyze every finding on the assumption that the input passed the conformance check (`is_conformant`). This check is the main defense.** It validates an object against the expected parameters. For example:

- Each block of a ciphertext must declare empty carries and the nominal noise level.
- A compact ciphertext list must have the expected expansion kind.
- The curve points of a proof must be valid.

An input that conformance rejects is not a vulnerability. There is one exception: deserialization and the conformance check themselves must not panic or allocate memory out of proportion to the size limit (guarantee 3 below).

### Security guarantees

A vulnerability is a break of one of these guarantees on the hardened path.

1. **Confidentiality.** Ciphertexts, public keys and proofs do not reveal the secret key or the plaintexts, at the claimed security level (128 bits, IND-CPA^D).
2. **Proof soundness.** A proof verifies only if its statement is true: the list is an encryption under the public key, with a plaintext and a noise within the bounds of the CRS. It verifies only with the ciphertext list, public key, CRS and metadata that it was made for.
3. **Robust parsing.** For any input, deserialization (including `Upgrade` implementations) and the conformance check do not panic, and do not allocate memory out of proportion to the size limit.
4. **Robust computation.** After an input passes conformance, proof verification, expansion and every operation of the high-level API return a result or an error. They do not panic, corrupt memory, or use more memory or compute than the expected parameters allow.
5. **Clean inputs.** After proof verification, the high-level and `integer` expansions give clean ciphertexts, whatever the attacker encrypted in the list. A clean ciphertext has empty carries, the nominal noise and the number of blocks of its type. A clean boolean holds 0 or 1.
6. **Correct results.** On inputs that the high-level API can produce, a high-level operation decrypts to the correct value, except with the failure probability of the parameter set. When an operation succeeds on the GPU or HPU backend, it decrypts to the same value as on the CPU.
7. **Randomness.** Key generation and encryption take a seed from the default seeder and expand it with the random generator of the library. The seed is unpredictable. The generated values are unpredictable and do not repeat.

A conformance check that misses a property that later code relies on breaks guarantee 4. So does a type that production code receives from untrusted parties but that has no conformance check.

Two kinds of defects outside the hardened path are also vulnerabilities. They are always rated **Low**:

- A defect in a function of the `integer` or `shortint` layer that the high-level API does not expose, on an input that the function accepts.
- A defect that needs a parameter set that TFHE-rs ships with a 128-bit security claim, other than the production parameters.

### Out of scope

- **A skipped check.** The finding needs an API that skips a step of the hardened path:
  - plain `serde` deserialization, or `safe_deserialize` (no conformance);
  - a `disable_*` option;
  - a size limit larger than the available memory;
  - an expansion without proof verification, when the attack uses a list that proof verification rejects.
- **A trusted input.** The finding needs an attacker-chosen parameter set, key, key tag or CRS, or an attacker-chosen HPU configuration or firmware. The application must authenticate the keys and the CRS that it loads. CRS generation is out of scope.
- **The attacker's own data.** A client chooses the values and the types of its own list. It gains nothing when it changes them, and a wrong result on its own malformed data is not a vulnerability.
- **Code below the high-level API.**
  - `unchecked_*` operations, in every layer.
  - Direct calls to functions of the `core_crypto` layer. A `core_crypto` defect that the high-level API reaches is in scope.
  - Functions of the `integer` and `shortint` layers on inputs that their documentation forbids.
  - Inputs that the high-level API cannot produce and that conformance rejects.
- **Non-production code and parameters.**
  - Parameter sets that TFHE-rs does not ship with a 128-bit security claim (for example test parameter sets).
  - Debug, profiling and experimental features, and the `tfhe-experimental` crate.
  - Benchmarks, examples, tests, CI and scripts.
- **Language bindings.** The C API, and the server-side functions of the JS on WASM API (for example proof verification, expansion of a list, decompression of a ciphertext). Key generation in JS on WASM is for tests only and is also out of scope. The other high-level client-side functions of the JS on WASM API (encryption, decryption, proof generation) stay in scope for guarantees 1 and 7.
- **Responsibilities of the application.**
  - The sanitization of untrusted inputs: the application must call `safe_deserialize_conformant` and verify the proofs.
  - The authentication of inputs. The proof does not authenticate the sender of a list or the order of lists. Protection against a man in the middle belongs to the application.
  - The binding of a proof to its context. A second valid proof for the same true statement is not a vulnerability. The application binds a proof to its context through the proof metadata.
  - The choice of the security model. Parameter sets with a failure probability of 2^-64 are for IND-CPA only. sIND-CPA^D needs [re-randomization](tfhe/docs/fhe-computation/advanced-features/rerand.md) of the inputs.
  - The seeds that the caller supplies. Re-randomization and the encrypted PRF are deterministic by design.
  - The limits on input size and request rate.
  - The correct use of the API. Misuse can panic or give a wrong result, for example an operation without a server key.
- **Attacks outside the model.**
  - A server that does not compute correctly. TFHE-rs does not prove that a computation is correct.
  - What the server sees: sizes, types and the order of operations.
  - Side channels, and an attacker who reads the memory of a process.
  - Trivial ciphertexts, which are not encrypted by design.
- **No demonstrated impact.** A theoretical claim without a working attack, or without an attack cost below the claimed security level. A missing check on a value that the attacker cannot set. A lint or style finding.
- **Another project.** Smart contracts, the fhevm protocol and the KMS are not part of TFHE-rs. See https://www.zama.org/security to report a finding on them.

### Severity

Zama rates vulnerabilities on four levels, not by CVSS score: **Critical**, **High**, **Medium** (**Moderate** in GitHub advisories) and **Low**. Out-of-scope findings receive no severity. Zama sets the final severity.

Zama publishes a security advisory when users must upgrade urgently. A Low vulnerability can be fixed in a regular release without an advisory.

The number in parentheses is the guarantee that the impact breaks.

**Critical**

- Recovery of the secret key, or of all or part of a plaintext, such as one bit or a range (1).
- Key generation or encryption with predictable or repeated randomness (7).
- A proof that verifies for a false statement, or with a ciphertext list, public key, CRS or metadata other than the ones it was made for (2).
- Memory unsafety on the hardened path, such as an out-of-bounds access, a use-after-free or code execution (3, 4).

**High**

- Security below 128 bits, shown by a concrete attack or by the [security estimator](tfhe/docs/getting-started/security-and-cryptography.md), without recovery of the key or of a plaintext (1).
- A seed with less than 128 bits of entropy, without predictable or repeated values (7).
- A verified expansion that gives a ciphertext that is not clean (5).
- On the production path, a wrong result, a failure probability above the bound of the parameter set, or a GPU or HPU result that differs from the CPU result (6).
- On the production path, a panic, an abort, an out-of-memory error or a GPU or HPU fault (3, 4).
- On the production path, more memory or compute than the size limit and the expected parameters allow (3, 4).

**Medium**

- One of the High impacts on guarantees 3, 4 or 6, on a secondary type or operation.

**Low**

- An impact on guarantees 3, 4 or 6 that the attacker cannot trigger, because it needs a choice that only the server makes.
- Any defect in a function of the `integer` or `shortint` layer that the high-level API does not expose, on an input that the function accepts.
- Any defect that needs a shipped 128-bit parameter set other than the production parameters.

Definitions:

- The **production path** is:
  - safe deserialization and conformance of the types below and of their compressed forms (`Compressed*`);
  - proof verification and expansion (`ProvenCompactCiphertextList`);
  - compression and decompression (`CompressedCiphertextList`, `CompressedSquashedNoiseCiphertextList`);
  - re-randomization, noise squashing and the encrypted PRF;
  - the operations of `FheBool` and of `FheUint*` (except `bitslice` and `KVStore`);
  - key generation and encryption.
- A **secondary** type or operation is any other type or operation of the high-level API. Examples: `FheInt*`, `FheAsciiString`, `bitslice` and `KVStore`.

Rules:

- **Rate what the report demonstrates.** Do not rate a chain that assumes a skipped conformance check. Do not assume that the attacker sees decryption results, unless the security model of the parameter set covers it (see *Responsibilities of the application*).
- **Same defect, same severity.** Two reports of the same defect receive the same severity.
- **Missing conformance check.** Rate it by the worst break of a guarantee that follows when later code runs on the accepted input. If no break follows, the finding has no demonstrated impact.
- **Availability is never Critical.** A panic, an abort, an out-of-memory error, or extra memory or compute, without memory unsafety, is at most **High**.
- **Debug-only panics.** A panic that occurs only with debug assertions, overflow checks or the `noise-asserts` feature is not an availability impact. Rate what the release build does, for example a wrong result.
- **Root causes and chains.** Rate one root cause by its worst impact. A bundle of unrelated Low or out-of-scope findings does not raise the severity. Rate a chain of in-scope defects by its end impact.

### What a report must contain

One report covers one finding: one root cause, or one chain of defects with one end impact. Send any other finding in a separate report.

- The commit hash or release tag, the parameter set, the backend (CPU, GPU or HPU) and the Cargo features.
- The guarantee that the finding breaks, the severity level it meets and why, and the path from the attacker's bytes to the bug, with file paths and line numbers.
- A reproducer that runs in a release build: the exact command, the expected result and the actual result. Its input must pass `safe_deserialize_conformant`. If conformance does not apply, say why.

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
