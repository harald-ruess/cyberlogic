# Time attestation core contract

`cl_time_issue` implements the core of a Cyberlogic time authority.
`cyberlogic-time` is a TCP agent that exposes this core through a strict,
fixed-size framed protocol. The current executable is deliberately restricted
to loopback and the deterministic development signer. It is for synthetic
testing, not trusted time.

## Request and response

The request body is exactly 37 bytes: ASCII `CLTR`, protocol version 1, and
one 32-byte caller-generated nonce. A four-byte big-endian length prefix must
equal 37. One request is accepted per TCP connection. The response body starts
with `CLTA` and version 1, followed by a 64-byte zero-padded principal, Unix
seconds (u64 big-endian), nanoseconds (u32 big-endian), sequence (u64
big-endian), signature length (u16 big-endian), then signature bytes. Its body
length must equal 91 plus signature length. Integers are unsigned on the wire;
the service rejects values outside its supported logical range. The client
rejects malformed lengths, wrong magic/version, noncanonical principal
padding, invalid time ranges, and oversized signatures.

The service samples `CLOCK_REALTIME` through an injectable clock, increments
its sequence only after a successful signature operation, and signs the ground proposition
`cl_time_attestation_v1(Principal, NonceHex, UnixSeconds, Nanoseconds,
Sequence)`. The caller receives the same fields and signature. The signer
principal exported by the signer must equal the configured service principal.

The client reconstructs the same ground claim, checks the expected nonce,
checks the public key principal against the attested principal, validates
numeric bounds, and delegates signature validation to the configured signer
implementation. A time policy still has to decide which principal/key is
trusted, what skew/validity it accepts, how it tracks nonce use, and how it
handles key revocation. Production high availability uses a configured set of
independent time authorities and threshold/spread rules; service-set design is
in [`BUILTIN_SERVICES.md`](BUILTIN_SERVICES.md).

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
- The network agent binds only to IPv4 loopback. It handles one connection at
  a time with a bounded two-second frame deadline. It does not provide
  production rate limiting or a replicated service set.
- Calls sharing a service instance must be serialized by the caller. A
  multi-threaded server must protect `last_sequence` and sign/sequence updates
  as one critical section.

## Input hardening

The API accepts fixed-size nonce arrays and bounded NUL-terminated principal
identifiers. It rejects empty/overlong names, identity mismatches, negative
seconds, nanoseconds outside `[0, 10^9)`, zero/overflowing sequence values,
invalid signature lengths, and caller nonce mismatches. It does not parse
text, JSON, or attacker-controlled term syntax.

## Tests

`tests/test_time.c` uses a deterministic fake clock and the repository’s
development signer. It covers a valid issue/verify path; principal mismatch;
nonce replay; timestamp tampering; invalid nanoseconds; sequence increments;
clock failure without sequence consumption; sequence bound; and overlong
principal rejection. `tests/test_time_wire.c` covers framed request/response,
verifiable signatures, oversized frame rejection, and the loopback agent
lifecycle. These tests validate protocol/service logic only, not real ML-DSA
security or production availability.
