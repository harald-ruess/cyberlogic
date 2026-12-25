# Architecture and current behavior

## Current program shape

```text
policy/example terms -> in-process cl_prover -> cl_proof_t -> cl_checker

cyberlogicd -> UDP beacon / ping / pong -> local peer table

cyberlogic-time TCP agent -> strict frame codec -> cl_time_service
                        -> injected clock + signer -> signed response
```

The source tree is currently a C prototype, not the full target architecture.
The independent checker handles a small proof-term vocabulary. The prover
contains an experimental private-clause/modal-attestation behavior. The
network daemon advertises Bloom-filter capabilities and tracks peer liveness;
it does not transport or verify Cyberlogic proof requests. A separate time
agent accepts one fixed-size TCP frame per connection and is loopback-only in
the current development-stub build.

## Logical core

`cl_term.h` represents sorted constants, integers, variables, applications,
truth, conjunction, disjunction, implication, a guard extension, quantifier
nodes, and attestation. `prover.c` performs local proof search and
`checker.c` checks the current certificate constructors. This is not yet a
complete implementation of expressive FOHH: quantifier rules, the complete
`KB_Q` semantics, distributed imports, and the agreed canonical proof/wire
format are not all implemented.

Before extending syntax, each surface construct must elaborate into an
explicit kernel rule or typed evidence node. No parser/compiler should be
treated as trusted to establish a theorem.

## Signing and time

`cl_sign_ipc.h` defines signer operations and storage sizes for the planned
ML-DSA integration. `sign_ipc.c` currently supplies a deterministic keyed
SHA-256 test stub. `sign_daemon.c` is not yet an IPC server. The API boundary
allows a future HSM adapter, but current signatures are not production
signatures.

`cl_time.h` issues a signed claim containing service principal, request nonce,
wall-clock seconds/nanoseconds, and a sequence. `cl_time_wire` carries it over
one bounded TCP connection. The sequence is process-local. The caller supplies
the nonce and is responsible for key trust, freshness, replay state, and
pending-request lifecycle. The service relies on host `CLOCK_REALTIME` unless
another clock callback is injected.

## Network

`net_daemon.c` uses a single poll loop, UDP beacons/pings, TCP/UDP port binds,
and a local peer table. Its current frame handling copies C structs from
datagrams and does not authenticate discovery messages. Do not expose it to
untrusted networks. The release target needs a versioned canonical wire codec,
strict length checks, authenticated identities, replay protection, bounded
queues, and proof request/response processing.

## Intended architecture

The intended phase sequence is described in [`IMPLEMENTATION_PLAN.md`](IMPLEMENTATION_PLAN.md):
strict FOHH compiler and independent C kernel; Yices and typed tool contracts;
private async proof composition; termination and completion evidence; ZK
backend; policy registry/update/revocation; then setup and monitoring tools.

## Trust boundaries

- The source parser and compiler are untrusted producers of canonical IR.
- Proof search is untrusted; the independent checker decides validity.
- The signer/HSM, policy registry/status source, Yices adapter, and declared
  external tool contracts have explicit trust assumptions.
- The coordinator and remote agents are not trusted with private policy
  clauses.
- Timeout, unreachable peers, and missing responses mean pending/unknown, not
  logical falsehood.
