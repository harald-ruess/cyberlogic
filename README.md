# cyberlogic-c

Distributed **Cyberlogic** evidential transaction runtime in vanilla POSIX C11:

- **Logical Core (`include/cl_term.h`, `include/cl_prover.h`, `include/cl_checker.h`):**
  Multi-sorted intuitionistic first-order Hereditary Harrop (`fohh`) formulas extended with the lax attestation modality `K |> phi`, arena-allocated ASTs, deterministic canonical binary serialization, trailed unification, context-aware tabling hooks, and an independent `<500 LOC` proof-term verifier (`cl_checker`).
- **Policy Hiding & Trust Negotiation:**
  Separates `export` vs. `private` clauses with modal attestation cut (`K |> phi` opaque collapse) and sequential guard barriers (`G_guard >> G_secret`) to prevent backward abductive leakage.
- **Post-Quantum Signer Isolation (`include/cl_sign_ipc.h`, `src/sign_daemon.c`):**
  Out-of-process `cyberlogic-signer` daemon isolating secret keys over Unix domain sockets with a pluggable vtable ready for `vendor/mldsa-native` (FIPS 204 ML-DSA-65) and `vendor/mlkem-native` (FIPS 203 ML-KEM-768). Includes a deterministic keyed SHA-256 MAC fallback when compiled without PQC submodules (`CL_CRYPTO_STUB=1`, default until submodules are wired).
- **Trail-Synchronized Stateful Tools (`include/cl_prover.h`, `src/tools/smt_lib2.c`):**
  Persistent Merkle assertion-DAG handles coupled with `push`/`pop`/`assert` Lowest-Common-Ancestor (LCA) synchronization for incremental SMT-LIBv2 / Yices 2 sessions, plus compensatable holds and deferred commit effects.
- **Multi-Port Discovery & Two-Tier Heartbeats (`include/cl_net.h`, `src/net_daemon.c`):**
  Single-threaded `poll()` daemon supporting TCP/UDP port binding, `SO_REUSEPORT` UDP multicast capability beacons (256-bit Bloom filters), Tier-1 peer liveness pings, and Tier-2 transaction-cohort heartbeat leases.

## Quickstart

```sh
make all
make test
```

Compile with AddressSanitizer + UndefinedBehaviorSanitizer:

```sh
make clean && make SANITIZE=1 test
```

Launch local agents manually across ports:

```sh
./bin/cyberlogicd --id notary --port 9001 --mcast 239.255.67.76:9000
./bin/cyberlogicd --id bank_b --port 9002 --mcast 239.255.67.76:9000
./bin/cyberlogicd --id alice  --port 9003 --mcast 239.255.67.76:9000 --ping-demo
```
