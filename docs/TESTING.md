# Testing

## Required local checks

```sh
make clean
make test
make clean
make SANITIZE=1 test
make man-check
make docs-check
```

The network test binds localhost TCP/UDP ports and may need to run outside a
restricted sandbox. It starts three short-lived daemons and checks discovery
and clean shutdown. It does not test authenticated message transport.

## Test layers

- **Term and proof core:** `tests/test_core.c` checks the narrow implemented
  prover/checker path, tool LCA sync, Bloom-filter helpers, sorted-unification
  failure rollback, quantifier scope/groundness, both quantifier introduction
  rules, and policy-clause identity checks.
- **Time service:** `tests/test_time.c` uses a deterministic fake clock and
  development signer. It checks nonce binding, claim tampering, identity/key
  mismatch, length/range failures, sequence behavior, and clock/signing errors.
- **Network smoke test:** `tests/run_3agents.sh` verifies local beacon
  discovery and process completion only.
- **Man pages:** `mandoc -Tlint` checks syntax and common formatting defects.
- **Envelope framing:** `tests/test_envelope.c` checks canonical record order,
  exact length accounting, flags, version, truncation, trailing bytes, and
  oversized declarations. It also checks statement/request-binding lengths
  and principal syntax; policy/evidence/certificate payloads remain opaque.
- **Documentation:** `make docs-check` validates required release files and
  relative links where the simple checker can resolve them.
- **Sanitizers:** ASan and UBSan run the unit and local integration tests.

## Release evidence

Record compiler/version, OS, commit, exact make commands, and complete test
output with each release candidate. A passing test suite does not establish
cryptographic security, full FOHH correctness, absence of policy leakage, or
network security. Those require independent review and tests for the
implemented feature set.
