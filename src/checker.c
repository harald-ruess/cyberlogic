#include "cl_checker.h"
#include <string.h>

/*
 * Small, auditable trusted kernel for Cyberlogic proof certificates:
 * Checks Gamma |- proof : goal without invoking proof search or private policies.
 */

static const cl_pubkey_t *lookup_pubkey(const cl_trust_store_t *store, const char *name) {
    if (!store) return NULL;
    for (size_t i = 0; i < store->num_keys; ++i) {
        if (strcmp(store->keys[i].principal_name, name) == 0) {
            return &store->keys[i];
        }
    }
    return NULL;
}

static bool in_context(const cl_trust_store_t *store,
                       const cl_term_t *const *hyps, size_t num_hyps,
                       const cl_term_t *goal) {
    for (size_t i = 0; i < num_hyps; ++i) {
        if (cl_term_eq(hyps[i], goal)) return true;
    }
    if (store) {
        for (size_t i = 0; i < store->num_axioms; ++i) {
            if (cl_term_eq(store->axioms[i], goal)) return true;
        }
    }
    return false;
}

bool cl_check_proof(const cl_trust_store_t *store,
                    const cl_term_t *const *hyps, size_t num_hyps,
                    const cl_proof_t *proof,
                    const cl_term_t *goal) {
    goal = cl_deref_const(goal);
    if (!proof || !goal) {
        return false;
    }
    if (!cl_term_eq(proof->proved_formula, goal)) {
        return false;
    }

    switch (proof->kind) {
        case CL_PROOF_TRUE_I:
            return goal->kind == CL_TERM_TRUE;

        case CL_PROOF_ASSUME:
            return in_context(store, hyps, num_hyps, goal);

        case CL_PROOF_AND_I:
            if (goal->kind != CL_TERM_AND && goal->kind != CL_TERM_GUARD) {
                return false;
            }
            return cl_check_proof(store, hyps, num_hyps, proof->u.pair.left, goal->u.bin.lhs) &&
                   cl_check_proof(store, hyps, num_hyps, proof->u.pair.right, goal->u.bin.rhs);

        case CL_PROOF_OR_IL:
            if (goal->kind != CL_TERM_OR) return false;
            return cl_check_proof(store, hyps, num_hyps, proof->u.sub, goal->u.bin.lhs);

        case CL_PROOF_OR_IR:
            if (goal->kind != CL_TERM_OR) return false;
            return cl_check_proof(store, hyps, num_hyps, proof->u.sub, goal->u.bin.rhs);

        case CL_PROOF_IMP_I: {
            if (goal->kind != CL_TERM_IMP) return false;
            if (!cl_term_eq(proof->u.imp.assumption, goal->u.bin.lhs)) return false;
            if (num_hyps >= 128U) return false;
            const cl_term_t *ext_hyps[129];
            for (size_t i = 0; i < num_hyps; ++i) ext_hyps[i] = hyps[i];
            ext_hyps[num_hyps] = goal->u.bin.lhs;
            return cl_check_proof(store, ext_hyps, num_hyps + 1U,
                                  proof->u.imp.body_proof, goal->u.bin.rhs);
        }

        case CL_PROOF_CLAUSE_MP:
            if (!cl_term_eq(proof->u.mp.clause_head, goal)) return false;
            if (proof->u.mp.clause_body == NULL) {
                return proof->u.mp.body_proof == NULL;
            }
            return cl_check_proof(store, hyps, num_hyps,
                                  proof->u.mp.body_proof, proof->u.mp.clause_body);

        case CL_PROOF_ATTEST_SIG: {
            if (goal->kind != CL_TERM_ATTEST) return false;
            const cl_term_t *prin = cl_deref_const(goal->u.attest.principal);
            if (!prin || prin->kind != CL_TERM_CONST) return false;
            if (strcmp(prin->u.str_val, proof->u.cert.principal_name) != 0) {
                return false;
            }
            const cl_pubkey_t *pk = lookup_pubkey(store, prin->u.str_val);
            if (!pk) return false;
            return cl_default_signer_ops()->verify_claim(
                       pk, goal->u.attest.claim, &proof->u.cert.sig) == 0;
        }
    }
    return false;
}
