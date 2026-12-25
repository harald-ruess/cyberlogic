# Cyberlogic complete implementation plan

## Purpose

Build a distributed Cyberlogic system in which independently operated agents execute expressive first-order hereditary Harrop (FOHH) policies, asynchronously request subproofs from other agents, and return evidence that an independent verifier can check without learning private policy clauses.

Keep the trusted logical kernel small and in C. The compiler, search engine, network services, monitoring, and deployment tools may be larger, but they must emit inputs that the kernel and verifier can check. Rust may implement a replaceable proving backend behind the C ABI; the policy compiler, kernel, verifier, and operational tools remain usable from a vanilla C system.

## System map

```mermaid
flowchart LR
  src[Cyberlogic source] --> compiler[Compiler and static analysis]
  compiler --> ir[Canonical kernel IR]
  ir --> search[Local and distributed proof search]
  search <--> agents[Agent network]
  search --> witness[Private derivation witness]
  witness --> prover[ZK prover backend]
  prover --> cert[Private proof certificate]
  cert --> verifier[Independent verifier]
  verifier --> decision[Proven / refuted by explicit evidence / unknown]
  compiler --> ops[Network setup and policy registry tools]
  agents --> monitor[Privacy-safe monitoring and operations]
  verifier --> monitor
  tools[External tools and Yices] --> search
  tools --> verifier
```

## Component responsibilities

### 1. Language definition and compiler

**Deliverables**

- Versioned grammar, sorted signature declarations, source locations, and stable symbol IDs.
- Parser and AST for expressive FOHH, knowledge/attestation forms, constraints, typed tools, policy versions, delegation, revocation, assertions, timestamping syntax, and approved surface sugar.
- Elaboration from sugar into explicit kernel rules/evidence. Sugar never changes the kernel’s proof meaning.
- Static checks for sort correctness, clause-head restrictions, variable scope, allowed external-tool signatures, policy identity, and unsupported constructs.
- Compiler output: canonical kernel IR plus source map, compiler/semantics identity, declared proof-search assumptions, and an optional optimized bytecode image.
- Reference interpreter and optimized compiler must produce equivalent proof obligations and accepted certificates.

**Kernel boundary**

The compiler does not prove its own output correct. The verifier checks canonical proof nodes against the kernel semantics. Compiled execution may accelerate search, but cannot add proof rules.

### 2. Kernel IR and proof-search engine

**Kernel features**

- Sorted first-order terms, standardization apart, unification, substitution, eigenvariable handling, and explicit scopes.
- Full selected FOHH goal rules: truth, atom, conjunction, disjunction, implication/hypothetical goals, universal and existential goals. Clause heads stay atomic; clause bodies use the chosen FOHH grammar.
- Cyberlogic attestation and the CADE `KB_Q` proof rules, including the eligible-context restriction for `KBRight` and explicit `Import` nodes for remote evidence.
- Typed evidence nodes for signatures, constraints, tool results, status proofs, policy/version bindings, and source provenance.
- Canonical derivation DAG with cycle rejection, bounded lengths, strict resource accounting, and deterministic serialization.

**Search execution**

- First build a direct reference interpreter with explicit goal stack, substitution environment, trail, alternatives, and resumable continuation state.
- Add tabling and duplicate suppression for recursive goals. A repeated goal is a dependency/cycle, not by itself evidence that the whole search is complete.
- Add an optional WAM-like bytecode/compiler after reference traces are stable.
- Keep distributed search asynchronous: requests have stable IDs, query/substitution/scope bindings, deadline/retry metadata, pinned policy snapshots, and resumable continuation IDs.
- A positive proof may finish early. Exhaustion, timeout, service failure, or a partition is `unknown/pending`; no proof-search status is turned into logical negation.

### 3. Independent verifier

**Verifier inputs**

- Canonically encoded public statement and expected request digest.
- Root ZK proof and verifier/program identity.
- Policy commitment/version manifest and authenticated registry checkpoint.
- Imported child proof roots and their query/substitution bindings.
- Signature, revocation/status, Yices, and external-tool evidence required by the theorem.

**Verification sequence**

1. Strictly decode and canonicalize all records; reject unknown fields, duplicate IDs, noncanonical encodings, oversized records, and unsupported versions.
2. Check expected statement digest, semantics/compiler identity, policy commitments, version snapshot, revocation checkpoint, and request scope.
3. Verify the ZK proof using the exact verifier ID and parameters.
4. Verify nested proof commitments/recursive composition, imported assumptions, evidence typing, and the final conclusion.
5. Verify trusted external evidence contracts and return a structured result: `proven`, `invalid`, `unsupported`, or `unknown` with a safe reason code.

No verifier interface may offer a transparent policy proof mode. During development and testing, use synthetic policies but exercise the same private-proof envelope and verifier path.

### 4. Privacy and ZK backend

- Keep all policy clauses and policy-dependent derivation details private from coordinator and verifier from the first inter-agent path.
- Put a stable C ABI around prover and verifier backends. Public statement, private witness, proof bytes, and verifier ID have explicit ownership and size limits.
- Backend relation starts with the bounded hospital proof, then covers the full kernel proof checker, `KB_Q`, imports, signatures, constraints, status evidence, and recursive child proofs.
- Evaluate backend witness-hiding/ZK assurance, post-quantum assumptions, recursion, proof size, proving cost, and implementation maturity as separate gates.
- Never infer privacy from short proofs or opaque proof bytes alone. Audit the exact public inputs, verifier relation, parameter set, leakage statement, logs, crash handling, and network behavior.
- Production selection is blocked until the exact mode both proves the implemented checker and meets the project’s privacy and post-quantum requirements.

### 5. Constraint service

- Define a small sorted constraint language for integers, characters, lists, equality/disequality, and explicitly selected arithmetic/list predicates.
- Canonicalize every constraint query and bind it to the request, policy snapshot, solver version/configuration, and result.
- Implement the Yices 2 C adapter with per-query contexts and bounded time/memory. Preserve `sat`, `unsat`, `unknown`, and solver failure distinctly; return minimal unsat cores as optional diagnostic evidence.
- Treat Yices as trusted per project decision. Bind the solver input/output to the proof relation; the prover cannot merely assert that Yices succeeded.
- Expand the current hospital constraint adapter from the fixed principal-distinctness fragment to the declared sorted theory only after its semantic contract is frozen.

### 6. External tools and files

- Tool declarations have stable ID/version, sorted input and output types, effect class, timeout/resource limits, output schema, and a Cyberlogic contract.
- A result is not a fact by default. It becomes usable only through an explicit `tool |> φ`/evidence rule whose contract is checked against the call ID, arguments, result, tool identity, and policy snapshot.
- Separate pure deterministic tools from stateful, random, time, network, or side-effecting tools. Stateful calls need request nonces/idempotency and typed attestations.
- File values are immutable content-addressed references with digest, media type, size, owner/ACL, and storage locator. The proof binds the digest and tool contract; the file bytes move through a configured store.
- Define a storage adapter interface, then benchmark an interstellar/object-store implementation against conventional replicated object storage. Keep storage choice outside the kernel.
- Contract language is FOHH plus the chosen constraints and tool evidence forms. Unsupported contracts fail compilation or are marked trusted explicitly; they are never treated as silently proved.

### 7. Termination analyzer and runtime completion

The termination tool is both a static analyzer and a runtime search monitor. It must not make “search stopped” equivalent to “no proof exists.”

**Static analysis**

- Build a call graph across local predicates, delegated goals, and declared tool calls.
- Infer size-change relations over structural terms, list lengths, integer measures, and explicit user ranking annotations.
- Search for ranking functions by templates and bounded linear constraints where supported; emit the candidate function and a proof/checkable certificate that each recursive transition decreases it.
- Identify recursion requiring tabling, external well-foundedness assumptions, or user-supplied bounds.
- Report `terminates under assumptions`, `not established`, or `known nonterminating`; do not claim termination from heuristic success alone.

**Runtime completion**

- Track finite search scope, active branches, table dependencies, retries, outstanding remote requests, and bound exhaustion.
- Emit `SEARCH_COMPLETE` only when the declared finite scope and every required dependency have a valid completion record under pinned policy versions.
- Missing or unreachable agents remain pending/unknown. Retry limits and deadline expiry are operational outcomes, not proof of nonexistence.
- An assumed “all derivations finite” environment mode must be declared and authenticated in the query contract; it does not remove the need to detect unresolved remote work.

### 8. Distributed agent runtime

- Each agent has private local policy contexts, policy commitments and immutable versions, signing keys, local search worker pool, durable request ledger, and a proof-service endpoint.
- Use targeted requests when the goal identifies or can be indexed to relevant capabilities; use bounded/batched discovery when it cannot. Broadcast is a strategy with scope and budget, not the only execution model.
- Discovery records expose capabilities and protocol metadata without exposing policy clauses. Trust and authority are checked from policy/signature/status evidence, not registry presence.
- Return proof, explicit unsupported, or pending status with stable request ID and retry token. Support duplicate, delayed, out-of-order, and replayed messages safely.
- Compose proof-carrying subqueries with explicit imported assumptions and exact substitutions. Do not combine Linda spaces by blindly unioning service identities; namespace and cardinality rules must prevent duplicate singleton services such as nonce authorities.
- Use hierarchical federation: local agent groups, regional/domain directories, and global discovery checkpoints. Keep routing metadata separate from policy contents.
- Under partition, continue local derivations and use unexpired authenticated snapshots, but report uncertainty when remote premises or fresh status are required.

### 9. Policy identity, update, delegation, and revocation

- Every policy has an immutable version ID, commitment, owner principal, semantics/compiler identity, activation interval, and predecessor link.
- A request pins exact versions and a registry/status checkpoint. Never verify against “latest” without naming the checkpoint.
- PQ signatures authenticate policy publication, updates, delegations, status checkpoints, and agent identities. Key rotation issues a new identity/version link; revocation targets exact policy/key/delegation IDs.
- Maintain an append-only authenticated update log and a separate authenticated status map. Verify log consistency and status membership independently.
- Define historical-at-time, current-with-max-age, and historical-and-current checks. Stale status or unavailable status service is pending/unknown, with fail-closed application policy reported separately.
- Delegations are explicit, scoped, depth/width constrained where specified, version-bound, revocable capabilities. Avoid implicit general delegation.

### 10. Network setup, deployment, and monitoring tools

**Setup CLI and service**

- Create agent identity and key material; configure PQ signature algorithms and key rotation policy.
- Compile policies and contracts; run static and termination analysis; publish commitment/version manifests.
- Configure trust roots, policy registry, revocation/status source, discovery scope, routing adapters, file stores, tool endpoints, Yices limits, ZK backend, and privacy parameters.
- Validate configuration by generating a signed deployment manifest and running a synthetic proof handshake between test agents.
- Provide staged rollout, policy-version activation, rollback-by-new-version, and key/delegation revocation commands.

**Monitoring**

- Capture privacy-safe counters and timings: query counts, queue depth, response state, retries, remote availability, proof sizes, proving/verification latency, solver time/status, timeout/bound rate, version age, revocation freshness, and resource pressure.
- Correlation uses request IDs and opaque commitments. Do not log goals or clauses by default; treat substitutions and tool arguments as potentially sensitive too.
- Provide health checks for agent, registry, status, Yices, prover, verifier, and file-store services. Separate liveness from logical completion.
- Alert on invalid proofs, signature failures, policy-version mismatch, checkpoint rollback/inconsistency, stale status, repeated pending branches, overload, and ZK backend parameter drift.
- Maintain a local opt-in encrypted debug path for synthetic or explicitly authorized traces. Debug mode cannot alter proof semantics or switch to cleartext certificate transport.
- Export signed audit events for deployments, policy updates, key rotation, revocation, verifier decisions, and administrative actions without embedding private policy text.

**Operations UI**

- Show network topology and capability/routing health, not policy clauses.
- Show proof progress as a tree of opaque request IDs and status transitions; authorized owners may inspect their own local details.
- Support replay of public statement/evidence envelopes against a verifier and pinned checkpoints.
- Display `unknown/pending` reasons and unresolved dependencies distinctly from invalid or denied.

## Implementation sequence and gates

### Phase 0 — Interface freeze

Freeze grammar/version IDs, kernel judgments, proof-node schema, canonical encoding, policy identity, tool contract format, failure/status states, and C ABI. Record all trust assumptions. No backend or network service gets to invent new logical meaning.

**Exit:** schema docs and fixed examples can be independently decoded; all fields have versioning, bounds, and canonicalization rules.

### Phase 1 — Local C kernel

Implement parser/AST, sort checker, first-order terms and unifier, FOHH reference interpreter, proof DAG builder, and deterministic proof checker. Implement `KB_Q` and attestation rules. Add malformed scope and substitution rejection.

**Exit:** local proof fixtures produce checkable certificates; a second implementation or independent checker agrees on acceptance.

### Phase 2 — Constraints, tools, and contracts

Implement Yices C integration, sorted constraint encoding, tool declaration/contract checking, file references, and evidence adapters. Mark each adapter trusted or proof-checked explicitly.

**Exit:** SAT, UNSAT, unknown/error, tool mismatch, stale result, and file digest cases yield distinct expected verifier outcomes.

### Phase 3 — Hospital theorem, local and distributed

Promote the current bounded hospital relation into the canonical kernel proof format. Implement three agents A/B/C with private synthetic policies and asynchronous proof imports; pin policy versions and constraint evidence.

**Exit:** hospital root theorem verifies; altered version, invalid evidence, missing B/C response, contradictory constraints, duplicate replies, and wrong substitutions reject or remain pending as specified.

### Phase 4 — Termination and completion

Add static ranking analysis, tabling/cycle tracking, remote dependency tracking, finite-scope manifests, and completion evidence. Start with user-supplied ranking measures, then add synthesis.

**Exit:** each completion record is justified by a finite checked scope; interrupted or partitioned search never reports complete.

### Phase 5 — Private proof system

Implement backend adapter, prove the bounded checker relation, verify recursively composed imports, then increase coverage to all kernel rules. Benchmark proving/verifying and audit witness privacy.

**Exit:** no policy clause or policy-dependent proof detail crosses agent boundary in plaintext; statement/proof substitution tests fail; privacy and PQ assurance accepted for the exact mode.

### Phase 6 — Network operations suite

Implement setup CLI, registries and discovery, agent lifecycle, updates/revocation, status checkpoints, observability, health checks, alerts, and safe replay tools.

**Exit:** deployment of a synthetic three-agent network is repeatable from configuration; update/revocation and partition behavior match the pinned version/status contract; monitoring leaks no policy content.

### Phase 7 — Scale and protocol suite

Add hierarchical discovery/routing, backpressure, durable queues, regional federation, file-store replication, fairness, and load control. Then implement Dolev–Yao Needham–Schroeder with Eve’s `parts`/`analz`/`synth`, replay, and secrecy/correspondence claims.

**Exit:** measured service limits and failure behavior are documented; protocol adversary tests establish expected proof and counterexample behavior.

### Phase 8 — Production hardening

Independent security review, canonical-format fuzzing, kernel proof-rule review, ZK circuit review, post-quantum crypto migration tests, crash/restart and rollback tests, policy privacy audit, resource exhaustion testing, and reproducible builds.

**Exit:** security and operations owners approve the exact release artifacts, backend parameters, trust roots, and runbooks.

## Release milestones

1. **Local kernel alpha:** C parser, FOHH interpreter/checker, canonical derivations, Yices adapter.
2. **Distributed hospital alpha:** A/B/C async proof search, policy pinning, imports, unknown/pending behavior.
3. **Private-proof alpha:** ZK-backed certificates from the first network boundary, synthetic policies only.
4. **Operations beta:** setup CLI, policy registry/update/revocation, discovery, monitoring and audit.
5. **Protocol beta:** Dolev–Yao model, adversary and replay proofs, termination/status handling.
6. **Production candidate:** independently reviewed kernel, PQ signing, accepted privacy proof mode, scale and recovery evidence.

## Core invariants

- Only the kernel’s proof rules establish logical conclusions.
- A tool result, solver result, signature, status response, or completion message is typed evidence with a bound contract; it is never implicitly a Cyberlogic fact.
- Every remote proof is bound to query, substitution, request, policy commitment/version, semantics identity, and applicable status checkpoint.
- Policy clauses and derivation witnesses stay private across agents in development and production; test policies are synthetic.
- Positive proof may complete early; absence, timeout, unavailable service, or incomplete search remains unknown unless an authenticated finite scope proves the search itself complete.
- Policy changes create new versions. Revocation and current-status checks are explicit, time/checkpoint scoped evidence, not negation-as-failure.
- Discovery and monitoring reveal capabilities and operational state only to the extent declared by the privacy policy.
