# Implementation status

This repository is an experimental C11 runtime skeleton, not yet a complete
Cyberlogic implementation. The staged target and security gates are in
[`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md). Do not deploy this tree as
a production authorization or evidence system.

## Completed in this working branch

- Fixed the three-agent test script to wait for each child portably and show
  child logs on failure.
- Added `cl_time_service`, a bounded time-attestation core. It binds a
  32-byte caller nonce, timestamp, sequence, and signer principal into one
  signed FOHH claim. Tests use an injectable clock and cover tampering,
  principal mismatch, clock failures, nonce mismatch, and sequence bounds.
- Added a bounded, versioned TCP framing protocol and `cyberlogic-time`
  development agent. It accepts one nonce request per connection, binds only
  to IPv4 loopback, and requires explicit `--dev-stub`. Unit and integration
  tests verify a response and reject an oversized request frame.
- Added Apache-2.0 licensing, release documentation, manual pages, source
  archive/install targets, and documentation link checks.
- Started Phase 0 implementation: specified the v1 proof/envelope boundary
  and added a strict outer-envelope validator. It enforces magic/version,
  exact five-record order, flags, input length, and a 16 MiB body cap. A
  second entry point also checks the statement blob length and request
  principal layout. It does not yet parse terms, manifests, or logical proofs.
- Started Phase 1 kernel hardening: unification now enforces compatible sorts
  and rolls all tentative bindings back if a compound unification fails.
  Quantifier nodes now have a constructor, scoped groundness handling, and
  deterministic serialization. The local prover/checker handle universal
  eigenvariable introduction and existential witnesses. Clause proof nodes
  must name a clause in the verifier's policy context; the checker validates
  the instantiated head and body. Alpha-canonical term decoding remains
  missing.
- Added strict warning, integer-conversion, stack-protector, fortification,
  and sanitizer build settings.
- Added this status note and the complete phased implementation plan.

## Remaining security and implementation gates

- The default signer is a deterministic development stub, not ML-DSA. The
  signer daemon does not yet provide the HSM-backed IPC signing service.
- The time agent is a development-only loopback service. It has no durable
  sequence checkpoint, secure clock qualification, HSM-backed signer,
  replicated providers, quorum policy, or production rate limits. A process
  restart resets its sequence. The random, registry, revocation, and file
  services remain design targets; the current executable set does not provide
  an always-available service fabric.
- There is no Cyberlogic source parser/compiler, canonical policy IR compiler,
  general expressive FOHH checker, or termination analyzer yet.
- Phase 0 is not complete: payload-level canonical encoders/decoders,
  conformance byte vectors, and independent decoding are still required.
- The existing prover/checker code is a narrow prototype and does not yet
  implement the complete selected FOHH and `KB_Q` semantics.
- Distributed discovery/heartbeat exists, but authenticated asynchronous
  proof requests, imported proof certificates, policy registry/version
  checkpoints, revocation/status proofs, and privacy-preserving certificates
  are not implemented.
- No ZK/STARK proof backend, full external-tool contract verifier, deployment
  CLI, or privacy-safe network monitoring suite is present.
- Existing beacon framing and socket configuration need strict bounded
  decoding, authentication, resource limits, and security review before use
  outside local tests.

## Test status

The complete current suite passes under both the normal hardened build and
ASan/UBSan. The multi-agent integration test needs permission to bind local
TCP/UDP ports in restricted environments. `clang-tidy` was not available in
the current environment. These tests do not establish production
cryptographic security or correctness of unimplemented semantics.
