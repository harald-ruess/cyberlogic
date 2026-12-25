#ifndef CL_CHECKER_H
#define CL_CHECKER_H

#include <stdbool.h>
#include <stddef.h>
#include "cl_term.h"
#include "cl_sign_ipc.h"

/*
 * Explicit Evidential Proof Terms (Gamma |- c : psi)
 * Verified independently of proof search in <500 LOC.
 */
typedef enum {
    CL_PROOF_TRUE_I    = 1, /* () : True                                      */
    CL_PROOF_ASSUME    = 2, /* Local hypothesis index / matching axiom        */
    CL_PROOF_AND_I     = 3, /* (c1, c2) : phi1 /\ phi2                       */
    CL_PROOF_OR_IL     = 4, /* inl(c) : phi1 \/ phi2                         */
    CL_PROOF_OR_IR     = 5, /* inr(c) : phi1 \/ phi2                         */
    CL_PROOF_IMP_I     = 6, /* \u:D. c : (D => G)                            */
    CL_PROOF_CLAUSE_MP = 7, /* Backchained Horn/Harrop clause head <- body    */
    CL_PROOF_ATTEST_SIG= 8, /* Modal cut / cryptographic certificate K |> phi */
    CL_PROOF_FORALL_I  = 9, /* Eigenvariable introduction                      */
    CL_PROOF_EXISTS_I  = 10 /* Witness introduction                            */
} cl_proof_kind_t;

typedef struct cl_proof cl_proof_t;
struct cl_clause;

struct cl_proof {
    cl_proof_kind_t kind;
    const cl_term_t *proved_formula;
    union {
        struct {
            cl_proof_t *left;
            cl_proof_t *right;
        } pair;
        cl_proof_t *sub;
        struct {
            const cl_term_t *assumption;
            cl_proof_t      *body_proof;
        } imp;
        struct {
            uint8_t         clause_id[CL_HASH_BYTES];
            const cl_term_t *clause_head;
            const cl_term_t *clause_body; /* NULL for unit fact */
            cl_proof_t      *body_proof;  /* NULL for unit fact */
        } mp;
        struct {
            char           principal_name[64];
            cl_signature_t sig;
        } cert;
        struct {
            const cl_term_t *eigen;
            cl_proof_t *body_proof;
        } forall_i;
        struct {
            const cl_term_t *witness;
            cl_proof_t *body_proof;
        } exists_i;
    } u;
};

typedef struct {
    const cl_pubkey_t *keys;
    size_t             num_keys;
    const cl_term_t  **axioms;
    size_t             num_axioms;
    const struct cl_clause *clauses;
    size_t                    num_clauses;
} cl_trust_store_t;

bool cl_check_proof(const cl_trust_store_t *store,
                    const cl_term_t *const *hyps, size_t num_hyps,
                    const cl_proof_t *proof,
                    const cl_term_t *goal);

#endif /* CL_CHECKER_H */
