# Security guidance

## Current status

This project is an experimental prototype. The default signer is a test stub,
the network discovery protocol is unauthenticated, the current checker does not
cover the full target logic, and policy privacy is not protected by a ZK proof.
Do not deploy it for real authorization, confidential policies, or trusted
time.

## Secure-development baseline

- Keep parsers and wire decoders separate from proof constructors. Accept only
  bounded, canonical encodings; reject unknown versions, trailing bytes,
  duplicate fields, invalid enums, overlong names, integer overflow, and
  oversized counts before allocation or state changes.
- Do not parse untrusted input with ad hoc `scanf`, `atoi`, shell expansion,
  or format-string construction. Use explicit lengths, checked numeric
  conversion, and exact schemas.
- Make every allocation, conversion, socket operation, and cryptographic
  operation failure explicit. Do not turn errors into success, false, or a
  completed-search result.
- Keep cryptographic keys out of ordinary application memory where an HSM is
  available. Production key operations must use an authenticated adapter and
  pin principal, algorithm, key version, and purpose.
- Do not use `CL_CRYPTO_STUB=1` outside synthetic tests. No secret should be
  passed in command-line arguments or routine logs.
- Bound recursion, proof DAG size, message size, peer count, pending requests,
  solver time/memory, and retries. Resource exhaustion returns an explicit
  error or pending result.
- Keep policy text, substitutions, proof witnesses, tool arguments, and
  patient/business data out of routine telemetry. Do not add a transparent
  certificate fallback for private policies.
- Sign canonical, domain-separated records. Verify expected statement digest,
  semantics identity, request nonce, exact policy version, and status
  checkpoint before accepting evidence.
- Treat network discovery as a hint. Do not infer identity, authority, or
  policy from a Bloom-filter match or peer address.
- Use privilege separation, least privilege, restrictive filesystem/socket
  permissions, core-dump controls, and redacted error messages in production
  services.

## LangSec rules for future parser and protocol work

1. Define a grammar/schema before implementation; avoid accepting “almost
   valid” input.
2. Parse into typed structures with explicit bounds and validated enums.
3. Canonicalize once and use the canonical bytes for hashes, signatures,
   caches, request IDs, and proof statements.
4. Reject malformed input before invoking Yices, a tool, a signer, or policy
   search.
5. Separate syntax validation from semantic validation and from authorization.
6. Keep error states distinct: malformed, unsupported, invalid proof,
   unsatisfiable, timeout, unavailable, and unknown.
7. Fuzz parsers and serializers with sanitizers; include round-trip and
   differential tests for canonical encodings.

## Reporting

Until a private security channel is configured, do not put exploitable details
or policy/key material in public issues. Report a minimal reproduction with
synthetic data and the affected commit. Maintainers should establish a private
advisory/contact route before claiming a vulnerability response process.
