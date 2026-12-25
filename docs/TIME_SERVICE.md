# Time attestation core contract

`cl_time_issue` implements the local core of a Cyberlogic time authority. It
does not open a network socket. Network framing and an HSM signer adapter are
separate layers so untrusted bytes never enter the proof-term constructors.

## Request and response

The request is exactly one 32-byte caller-generated nonce. The service samples
`CLOCK_REALTIME` through an injectable clock, increments its sequence only
after a successful signature operation, and signs the ground proposition
`cl_time_attestation_v1(Principal, NonceHex, UnixSeconds, Nanoseconds,
Sequence)`. The caller receives the same fields and signature. The signer
principal exported by the signer must equal the configured service principal.

The verifier reconstructs the same ground claim, checks the expected nonce,
checks the public key principal against the attested principal, validates
numeric bounds, and delegates signature validation to the configured signer
implementation. A time policy still has to decide which principal/key is
trusted, what skew/validity it accepts, how it tracks nonce use, and how it
handles key revocation.

## Security limits

- The request nonce blocks replay into a different outstanding request. The
  client must generate unpredictable unique nonces and keep a pending-request
  table; this module does not generate or persist nonces.
- `sequence` is process-local. Restart-safe anti-rollback requires a durable
  monotonic counter or an authenticated checkpoint and is not implemented.
- `CLOCK_REALTIME` is the host wall clock. This service does not establish that
  the host clock is accurate or protected from an administrator or OS attack.
- The default repository build uses `CL_CRYPTO_STUB=1`; the stub is not a
  digital signature and cannot establish trusted time. The module is for
  synthetic development until an ML-DSA/HSM signer and qualified clock source
  are configured.
- Calls sharing a service instance must be serialized by the caller. A
  multi-threaded server must protect `last_sequence` and sign/sequence updates
  as one critical section.

## Input hardening

This API accepts fixed-size nonce arrays and bounded NUL-terminated principal
identifiers. It rejects empty/overlong names, identity mismatches, negative
seconds, nanoseconds outside `[0, 10^9)`, zero/overflowing sequence values,
invalid signature lengths, and caller nonce mismatches. It does not parse
text, JSON, or attacker-controlled term syntax.

## Tests

`tests/test_time.c` uses a deterministic fake clock and the repository’s
development signer. It covers a valid issue/verify path; principal mismatch;
nonce replay; timestamp tampering; invalid nanoseconds; sequence increments;
clock failure without sequence consumption; sequence bound; and overlong
principal rejection. These tests validate service logic only, not real ML-DSA
security or network protocol behavior.
