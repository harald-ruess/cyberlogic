# Cyberlogic C

Cyberlogic C is an experimental POSIX C11 implementation workspace for
proof-carrying, distributed Cyberlogic policies. The current code is a narrow
runtime prototype. It is **not a complete FOHH implementation and is not ready
for production authorization decisions**. See
[`docs/IMPLEMENTATION_STATUS.md`](docs/IMPLEMENTATION_STATUS.md) for exact
implemented and missing features, and [`docs/IMPLEMENTATION_PLAN.md`](docs/IMPLEMENTATION_PLAN.md)
for the staged target.

## Security status

The default build defines `CL_CRYPTO_STUB=1`. The current keyed SHA-256 test
construction is not a digital signature and does not provide ML-DSA security.
Do not use the stub to authorize transactions, trust agent identities, or
accept time attestations. The signer executable is a development skeleton; it
does not yet expose the planned HSM-backed signing IPC service. The network
time agent requires an explicit development-stub flag, binds only to loopback,
and is not trusted time. See
[`docs/SECURITY.md`](docs/SECURITY.md).

## Current features

- A small C term/FOHH proof-search and proof-checking prototype.
- Local private-clause handling and a development attestation signer.
- Capability Bloom-filter helpers and UDP discovery/heartbeat demo.
- A nonce-bound time-attestation core with injectable signer and clock.
- A framed TCP time-agent prototype for loopback development.
- Incremental tool-context synchronization prototype.
- A canonical v1 envelope framing validator with malformed-input tests; the
  payload codec and logical verifier are still under implementation.
- Sort-aware unification with failure rollback and initial quantifier-term
  support in the C kernel prototype.
- Strict compiler warnings, stack protection, fortification in normal builds,
  and AddressSanitizer/UndefinedBehaviorSanitizer builds.

These components do not yet implement the complete selected FOHH semantics,
private ZK certificates, authenticated distributed proof search, policy
registry/revocation, termination checker, external-tool contract checker, or
deployment/monitoring suite.

## Build requirements

- POSIX environment with a C11 compiler (tested here with Apple Clang).
- `make` and a shell for the test scripts.
- Local TCP/UDP bind permission for the three-agent integration test.
- `mandoc` is optional for rendering and linting manual pages.

The current core has no mandatory third-party library dependency. The
`.gitmodules` entries are placeholders for future PQC backends; they are not
wired into this build.

## Build and test

```sh
make clean
make all
make test
make clean
make SANITIZE=1 test
```

The normal build enables strict warnings, integer conversion diagnostics,
stack protection, `_FORTIFY_SOURCE`, and overflow-related compiler controls.
The sanitizer build omits fortification because Clang predefines
`_FORTIFY_SOURCE=0`; ASan and UBSan are enabled instead. The multi-agent test
needs permission to bind localhost sockets.

Run manual-page syntax checks with:

```sh
make man-check
```

## Programs

### `cyberlogicd`

The current daemon demonstrates local peer discovery and liveness only. It
does not serve proof requests or authenticate peers. Supported options are:

```text
cyberlogicd [--id NAME] [--port PORT] [--mcast IPv4:PORT]
            [--seed-port PORT]... [--run-ms MILLISECONDS]
```

Defaults are `agent0`, port `9001`, and multicast `239.255.67.76:9000`. With no
`--run-ms`, it runs until SIGINT or SIGTERM. Use isolated test ports and a
trusted network only; discovery beacons are not authenticated.

### `cyberlogic-signer`

`cyberlogic-signer --id NAME --self-test` runs the current development signer
self-test. Without `--self-test`, the current program only reports
initialization and exits. It does not load a durable key or provide a signing
socket. Its test seed is deterministic. Do not use it outside tests.

### `cyberlogic-time`

The current time agent accepts one fixed-size nonce request per TCP connection
and returns a signed timestamp frame. It is a local development agent only:
the executable requires `--dev-stub`, binds only IPv4 loopback, and uses a
deterministic signer seed. Its sequence is in memory and resets on restart.
The signature is verifiable by the client, but the stub is not cryptographic
trusted time.

```text
cyberlogic-time --dev-stub [--id NAME] [--bind 127.0.0.1]
                [--port PORT] [--run-ms MILLISECONDS]
```

Use `--help` for syntax and `--version` for the build version. The protocol and
client API are documented in [`docs/TIME_SERVICE.md`](docs/TIME_SERVICE.md)
and [`man/cyberlogic-time.1`](man/cyberlogic-time.1).

## Time attestation core and network agent

`include/cl_time.h` and `src/time_service.c` provide an in-process API that
signs a caller-supplied 32-byte nonce together with principal, wall-clock
seconds/nanoseconds, and a process-local sequence. `cyberlogic-time` and
`cl_time_wire` carry the request and response over a bounded framed TCP
connection. The verifier reconstructs the claim and checks the expected nonce
and principal binding. The development agent has no durable counter, clock
qualification, replicated service discovery, or production signer integration.
Full contract and limitations:
[`docs/TIME_SERVICE.md`](docs/TIME_SERVICE.md).

The planned set of critical services and its availability model are in
[`docs/BUILTIN_SERVICES.md`](docs/BUILTIN_SERVICES.md). Required services use
replicated providers and persistent retries; a missing quorum leaves work
pending rather than changing its logical result.

## Source layout

- `include/` — C interfaces for terms, proof search, checking, discovery, and
  time attestation, and the v1 envelope boundary.
- `src/` — implementation, including the development signer and network demo.
- `tests/` — unit tests and a local three-agent integration test.
- `policies/` — experimental policy example(s); no general source compiler is
  included yet.
- `docs/` — architecture/status, implementation plan, interface contract,
  security guidance, testing, release procedure, and service contracts.
- `man/` — manual pages for the current daemon, signer, and time API.

## Release posture

The version in `VERSION` is an experimental development version. The project
is not a production release until the release gates in
[`docs/RELEASE.md`](docs/RELEASE.md) pass. In particular, a non-stub PQ
signature provider, authenticated wire protocol, full independent verifier,
privacy proof system, and external security review are still required.

## License

This project is distributed under the Apache License 2.0. See [`LICENSE`](LICENSE).
