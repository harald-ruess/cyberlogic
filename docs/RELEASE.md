# Release procedure and checklist

## Current release block

The current code is development-only. Do not publish a production release
until the blocking security items below are resolved and reviewed. A source
archive can still be produced for research and synthetic testing if it is
clearly labeled experimental.

## Before a research/source release

- [ ] Update `VERSION` and add a dated `CHANGELOG.md` entry.
- [ ] Confirm Apache-2.0 licensing is authorized for all included source and
  preserve third-party/submodule notices.
- [ ] Review `git status`; exclude `build/`, `bin/`, keys, sockets, logs,
  private policies, and local configuration.
- [ ] Run `make clean && make test` and `make clean && make SANITIZE=1 test`.
- [ ] Run `make man-check` and `make docs-check`.
- [ ] Inspect the archive listing and verify it contains source, headers,
  docs, tests, license, and man pages only.
- [ ] Record compiler, OS, commit, test commands/results, and known limitations.
- [ ] Publish notes that explicitly identify `CL_CRYPTO_STUB=1` and the
  unauthenticated discovery/demo status.

## Before a production release

- [ ] Replace the signer stub with reviewed ML-DSA/HSM integration and
  non-exportable-key lifecycle controls.
- [ ] Implement strict authenticated wire framing, request binding, replay
  handling, bounded resource use, and policy registry/version/revocation
  checks.
- [ ] Implement the agreed full FOHH/`KB_Q` kernel and independent verifier;
  validate proof-rule soundness independently.
- [ ] Implement private ZK certificates and review witness privacy, leakage,
  post-quantum assumptions, recursion, and exact parameters.
- [ ] Implement trusted time source qualification, durable anti-rollback
  state, key status checks, and operational recovery procedures.
- [ ] Implement termination/completion analysis and external-tool contracts.
- [ ] Complete parser/serializer fuzzing, malformed-message tests,
  fault-injection, concurrency, restart, rollback, and load tests.
- [ ] Obtain independent security review for kernel, crypto, wire protocol,
  and privacy claims; close critical/high findings.
- [ ] Verify dependencies/submodules, SBOM, reproducible build, provenance,
  artifact checksums/signature, and supported-platform matrix.
- [ ] Review installation permissions, service hardening, operator runbooks,
  incident response, backup/recovery, and upgrade/rollback behavior.
- [ ] Tag the exact reviewed commit, produce the source archive, verify it
  from a clean checkout, and publish release notes and checksums.

## Build/install smoke test

Use a temporary `DESTDIR` so packaging can be checked without modifying the
host installation. Confirm that install/uninstall only touch the selected
prefix and that the staged binaries/man pages match the tagged source.
