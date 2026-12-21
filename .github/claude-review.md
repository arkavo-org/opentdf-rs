<!-- Guidance for .github/workflows/claude-code-review.yml, read from the base branch. -->

# Review guidance: opentdf-rs

Read CLAUDE.md. This is a public cryptography library that must interoperate with OpenTDF.

- Decryption verifies the policy binding and integrity before it returns plaintext. Failures are
  errors, never empty or partial output.
- The Access PDP fails closed. A change to its behavior needs the matching change to the Lean model
  and theorems in proofs/pdp/ in the same pull request.
- Wire formats, algorithm names, salts and encodings must match the specification and the other SDKs.
  Check that containers written by earlier versions still open.
- Nonces are never reused, keys are cleared from memory where the crate already does so, and secret
  values are compared in constant time.
- Archives and manifests are untrusted: no panics, unbounded allocations or unchecked offsets.
- The native and WASM clients share a protocol; check that a change to one does not break the other.
  Public API breaks need a version change.
