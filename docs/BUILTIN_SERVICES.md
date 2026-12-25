# Critical built-in services and availability

## Availability semantics

Cyberlogic must not depend on one time server, one random-number server, or
one registry process. “Always available” is an operational goal implemented
with independently operated replicas, discovery across failure domains,
durable request/retry state, and explicit quorum rules.

No distributed system can promise an answer through every partition or
correlated outage. If a proof requires a service quorum and the caller cannot
reach it, the result remains `pending/unknown`. A timeout, missing server, or
empty discovery result is not a Cyberlogic proof of negation. The caller may
apply a separate fail-closed operational policy.

## Initial service set

| Service | Contract | Availability rule | Current implementation |
|---|---|---|---|
| Time authority | Nonce-bound signed time, source identity, sequence, declared timescale and accuracy/uncertainty | Query multiple independent authorities; accept only the policy’s threshold and skew rule; otherwise pending | TCP loopback development agent and local service core; deterministic stub only |
| Randomness authority | Nonce- and purpose-bound output with source identity, entropy-source/version evidence, and replay binding | Require a configured threshold of independent sources; combine only under a reviewed protocol with at least one honest unpredictable contribution | Not implemented |
| Policy/status registry | Immutable policy commitments/versions, authenticated checkpoints, delegation and revocation state | Replicated read path; verify checkpoint signatures and freshness; stale or unavailable required status is pending | Not implemented |
| Signing/HSM service | Principal-scoped signature over canonical evidence envelopes | Multiple HSM endpoints or controlled key replicas; signing availability never exposes key bytes | Development stub only; no HSM IPC service |
| File/object service | Content-addressed immutable file retrieval and storage | Replicated object stores; verify digest after retrieval; unavailable content is pending | Not implemented |

These are services, not special logical axioms. Each result must enter a proof
through a typed tool/evidence contract that binds the service ID/version,
request nonce, arguments, output, signature, and policy snapshot.

## Time service

For an ordinary timestamp, a request includes a fresh 32-byte nonce. A provider
signs the nonce, principal, timestamp, and sequence. The verifier checks the
expected nonce and trust/status record. For claims needing stronger assurance,
the policy names the number of independent authorities required and a maximum
spread between their signed times. Different identities backed by one
operator, one clock appliance, or one cloud failure domain do not count as
independent sources.

If fewer than the required authorities respond, continue retries and report
pending. Cached statements may be used only within explicit age/skew bounds.
The source time scale, leap-second handling, accuracy claim, and clock-health
evidence must be part of the production contract before time can authorize a
decision.

## Randomness service

A random response must bind a caller nonce, purpose, output length, service
identity, algorithm/version, and source health evidence. The caller rejects
replayed or cross-purpose outputs. A threshold design should use distinct
failure domains and a reviewed commitment/reveal or verifiable-randomness
protocol; simply taking the first response or XORing unauthenticated bytes is
not sufficient. Local OS CSPRNG output may be a separately declared source,
but it must not silently replace a named remote authority.

When the threshold cannot be met, keep the request pending and retain its
stable request ID for retry. Do not return weak or predictable fallback bytes
under the same contract.

## Discovery and resilience

- Bootstrap from multiple pinned registry/discovery roots, not one seed host.
- Publish signed service descriptors with service type, supported contract
  versions, principal/key IDs, region/failure-domain labels, endpoint, and
  status checkpoint. Never infer trust from the descriptor alone.
- Keep at least three independent providers for quorum services where the
  chosen fault model permits; set threshold and maximum tolerated failures in
  policy rather than hard-coding them in the kernel.
- Maintain per-provider backoff, circuit state, and health measurements. Retry
  asynchronously with bounded exponential backoff and jitter while preserving
  request IDs and nonce bindings.
- Keep service liveness separate from logical completion. A healthy endpoint
  that has not answered a request does not complete that subgoal.
- Replicate durable request ledgers and accepted registry checkpoints. On
  restart, resume pending work and reject checkpoint rollback.
- Expose privacy-safe health counters; do not log random values, query goals,
  policy text, or time-request nonces.

## Current gap

Only the development time endpoint exists, and it binds to IPv4 loopback. It
uses a deterministic non-cryptographic signer, a host wall clock, and a
process-local sequence. There is no production quorum routing, random service,
registry/status service, replicated scheduler, durable retry ledger, or HSM.
The current endpoint is for protocol development and synthetic tests only.
