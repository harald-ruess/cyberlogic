# Changelog

All notable changes to Cyberlogic C are recorded here. This repository is in
development; the entries below do not imply production readiness.

## 0.2.0-dev

- Specify the version-1 proof and envelope interface and add strict outer
  framing plus statement/request-binding validation with malformed-input tests.
- Add sorted, failure-atomic unification; quantifier term support and local
  `forall`/`exists` proof introduction; and verifier checks against named
  policy clauses.
- Add nonce-bound in-process time-attestation core and deterministic tests.
- Add loopback-only `cyberlogic-time` TCP development agent with strict,
  bounded framing and signed response verification tests.
- Harden default C compiler diagnostics and sanitizer build flags.
- Fix portable waiting and failure-log reporting in the three-agent test.
- Add implementation plan/status, time-service contract, security, testing,
  release, architecture, and operator documentation.
- Add Apache License 2.0, manual pages, staged install, and source archive
  targets.
- Document independent critical-service providers and quorum-based
  availability. Only the development time endpoint currently exists.

## 0.1.0-dev

- Initial C11 term, proof-checking, signer stub, tool-session, and discovery
  prototypes.
