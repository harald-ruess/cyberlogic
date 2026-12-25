# Cyberlogic interface contract, version 1

This document defines the version-1 boundary between the source compiler,
proof search, remote agents, and the independent verifier. It is the contract
for implementation work in this branch. Changes to proof meaning require a
new semantics ID; incompatible encodings require a wire-version increment.
It does not claim that the present prototype implements this contract yet.

## 1. Judgment and result states

The logical judgment is `Sigma; Gamma; Pi |- proof : Goal`:

- `Sigma` is the sorted signature and its digest.
- `Gamma` is the explicit, ordered local hypothesis context. Remote imports
  are added only by an `Import` proof node and carry their own scope.
- `Pi` is the exact policy snapshot: policy principal, immutable version,
  commitment, semantics ID, and authenticated registry checkpoint.
- `Goal` is a well-sorted FOHH formula.

The externally visible query states are `PROVEN`, `INVALID`, `UNSUPPORTED`,
and `UNKNOWN`. Search progress additionally uses `PENDING`. `INVALID` means
the received certificate or evidence fails checking; it does not mean that
search found no proof. Timeouts, partitions, missing agents, solver `unknown`,
and exhausted operational retry budgets remain `UNKNOWN` or `PENDING`.

## 2. Source and logical grammar

The semantic FOHH subset is:

```text
Clause ::= Atom
         | Goal => Atom
         | forall x:Sort. Clause

Goal   ::= true
         | Atom
         | Goal and Goal
         | Goal or Goal
         | Clause => Goal
         | forall x:Sort. Goal
         | exists x:Sort. Goal
```

Clause heads are atomic. `=>` in a goal extends the scoped hypothesis
context; a clause body is a goal and is searched under the caller context.
This version has no negation-as-failure rule. Cyberlogic attestation,
`KB_Q`, constraints, tool evidence, delegation, status evidence, and approved
sugar are typed extensions with separately identified proof constructors;
they must not be compiled into ordinary atoms without evidence.

Sorts are declared, not inferred from runtime values. The initial required
sort IDs are `PROP`, `PRINCIPAL`, `INT`, `CHAR`, `LIST(T)`, and user-declared
named sorts. Every symbol declaration has an arity, input sorts, result sort,
and a stable symbol ID. Identifiers in v1 are ASCII and case-sensitive. Source
locations are compiler metadata and are excluded from logical hashes.

Bound variables are alpha-equivalent. Canonical terms encode bound variables
by de Bruijn index; free variables encode `(scope_id, variable_id, sort)`.
Eigenvariables encode `(proof_scope_id, eigen_id, sort)` and may not escape
their introducing proof scope. Substitutions are finite, sorted maps from
free-variable identities to canonical terms; duplicate keys and cycles are
invalid.

## 3. Canonical envelope

The v1 binary encoding is a bounded canonical TLV format. All integers are
unsigned big-endian except signed integer term payloads, which use 64-bit
two's-complement big-endian. There are no optional padding bytes.

```text
Envelope := magic[4] version:u16 flags:u16 body_length:u32 body[body_length]
magic    := "CLPF"
version  := 1
flags    := 0 (all other bits are rejected)
```

The body is a sequence of records:

```text
Record := tag:u16 flags:u16 payload_length:u32 payload[payload_length]
```

Records occur exactly once in this order: `Statement`, `RequestBinding`,
`PolicyManifest`, `EvidenceManifest`, `Certificate`. Unknown tags, duplicate
records, nonzero flags, trailing bytes, noncanonical term encodings, and
length/count/depth violations are rejected before semantic checking. Lengths
are exact: no record may have ignored suffix bytes.

The public statement binds the conclusion, signature digest, semantics ID,
and verifier ID. Request binding contains the stable request ID, caller
principal, query nonce, scope digest, and pinned policy snapshot digest. The
policy manifest gives exact principal/version/commitment tuples and the
registry checkpoint used. Evidence entries identify evidence kind, contract
digest, provider/tool identity and version, request digest, result digest, and
typed evidence bytes or a commitment to private witness bytes.

The certificate is a canonical derivation tree. It is not an unordered set of
facts. Every child is nested in deterministic premise order. Shared subproofs
may be repeated in v1; cyclic references and forward references are invalid.
The tree includes explicit `Import` nodes for remote derivations and explicit
evidence nodes for attestations, constraints, tools, signatures, policy
status, and completion. A `RemoteProof` binds request ID, provider identity,
query digest, substitution digest, policy snapshot digest, semantics ID,
child certificate digest, and result status. A provider reply cannot be
rebound to a different query or snapshot.

The privacy boundary is the ZK certificate backend. A production or
development network response contains public statement/binding data and a
ZK certificate only. Policy clauses, private substitutions, and derivation
witnesses are not sent in cleartext. The transparent tree described above is
the relation/witness shape used inside the private proof, not a wire fallback.
Synthetic test policies use the same envelope and verifier path.

## 4. Limits and canonical rejection

The initial protocol constants are deliberately bounded:

| Item | v1 limit |
| --- | ---: |
| Envelope body | 16 MiB |
| Records | 5, exactly |
| Atom arity | 256 |
| Term nesting | 128 |
| Derivation nodes | 1,000,000 |
| Derivation depth | 4,096 |
| Principal and symbol identifier | 63 ASCII bytes |
| Policy manifest entries | 4,096 |
| Imported proofs | 65,536 |
| Substitution entries | 65,536 |

Implementations reject before allocation when a declared size exceeds a cap.
All additions and multiplications used to derive allocation sizes are checked
for overflow. Parsers consume the full input. A decoder never repairs,
normalizes, truncates, or guesses malformed data. Canonical encoding has one
byte representation for every accepted value.

## 5. Proof constructor inventory

The base kernel constructor IDs are stable in v1:

| ID | Constructor | Required check |
| ---: | --- | --- |
| 1 | `TrueI` | Conclusion is `true`. |
| 2 | `Assume` | Exact conclusion occurs in the active ordered context. |
| 3 | `AndI` | Two children prove the left and right conjunct. |
| 4 | `OrIL` | Child proves the left disjunct. |
| 5 | `OrIR` | Child proves the right disjunct. |
| 6 | `ImpI` | Extend context with antecedent and check consequent child. |
| 7 | `Clause` | Name a policy clause by stable ID and check its instance and body. |
| 8 | `ForallI` | Check the body under a fresh eigenvariable with no escape. |
| 9 | `ExistsI` | Check the body under the supplied sorted witness. |
| 10 | `Import` | Check child certificate binding and add only its declared assumption. |
| 11 | `Attest` | Check typed signature/ZK evidence against the pinned key and claim. |
| 12 | `Constraint` | Check solver evidence against exact canonical query and trusted Yices contract. |
| 13 | `Tool` | Check tool contract, call binding, result schema, and declared trust mode. |
| 14 | `Status` | Check policy/key/delegation status against the pinned checkpoint. |
| 15 | `SearchComplete` | Check a finite authenticated scope and all branch/dependency records. |

No constructor can assert a missing result, a solver outcome, a tool return,
or a service completion without checking its corresponding typed evidence.
An unauthenticated claim of finite derivations is not completion evidence.

## 6. Policy snapshot and revocation binding

Every request pins exact policy versions and a registry checkpoint before
search. Each policy record contains owner principal, version ID, commitment,
predecessor version, semantics/compiler identity, activation interval, and
publication signature. A policy update creates another immutable record.

Revocation status is a separate authenticated map at a named checkpoint.
Evidence states whether the request asks for historical-at-time,
current-with-max-age, or both. Unavailable or stale status is `UNKNOWN`;
application fail-closed behavior is reported separately from the logical
result. No verifier resolves `latest` implicitly.

## 7. External C boundary

The C ABI uses opaque handles and caller-owned bounded buffers. The first
frozen operations are:

```c
cl_status cl_compile(const uint8_t *source, size_t source_len,
                     cl_program **out_program, cl_diagnostics *out_diag);
cl_status cl_search_start(const cl_program *, const cl_query *,
                          cl_search **out_search);
cl_status cl_search_next(cl_search *, cl_search_event *out_event);
cl_status cl_verify(const uint8_t *envelope, size_t envelope_len,
                    const cl_verify_config *, cl_verify_result *out_result);
void cl_program_free(cl_program *);
void cl_search_free(cl_search *);
```

Every public struct begins with `struct_size` and `abi_version`; enums have
fixed-width integer representations. The library never retains caller buffer
pointers after a call unless the API explicitly transfers ownership. Status
codes are `OK`, `INVALID_ARGUMENT`, `MALFORMED`, `LIMIT`, `UNSUPPORTED`,
`OUT_OF_MEMORY`, `IO_ERROR`, `CRYPTO_ERROR`, and `INTERNAL_ERROR`. Logical
query states remain the distinct values in section 1.

The private prover/verifier backend interface passes the public statement,
private witness, proof bytes, verifier ID, and backend parameter ID as
separate length-bounded buffers. The verifier accepts only configured IDs and
parameters. C remains the reference trust boundary; Rust is an optional
replaceable implementation behind this ABI.

## 8. Trust assumptions

The C kernel and canonical decoder are trusted and independently reviewed.
Search, compiler optimizations, coordinators, directories, and remote agents
are untrusted. The project explicitly trusts the selected Yices build and
configured external tools under their declared contracts. Signatures,
registry/status checkpoints, time, ZK soundness, and file-store integrity are
trusted only through configured algorithms, identities, parameters, and
evidence checks. Availability is never inferred from a single responder.

## 9. Conformance fixtures

The test suite will keep source, canonical envelope, expected digest, expected
result, and mutation cases together under `tests/vectors/v1/`. Every decoder
must accept the valid vector and reject mutations for truncation, trailing
bytes, duplicate or reordered records, wrong version, unknown tags, invalid
sorts, noncanonical integers, variable escape, wrong substitutions, stale
policy versions, and invalid import bindings. Fixture bytes must not contain
real private policies or production key material.

## 10. Implementation status

This contract is specified before all corresponding code exists. Existing
prototype proof structs and wire formats are not v1-conforming. The compiler,
canonical envelope encoder/decoder, full FOHH proof checker, private proof
backend, policy registry, status proofs, and distributed import verifier are
still implementation work. Phase exit criteria in `IMPLEMENTATION_PLAN.md`
remain binding; documentation alone does not mark a phase complete.
