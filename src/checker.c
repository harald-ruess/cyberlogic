#include "cl_prover.h"
#include <string.h>

static bool contains_term(const cl_term_t *tree, const cl_term_t *needle) {
    tree = cl_deref_const(tree);
    needle = cl_deref_const(needle);
    if (!tree || !needle) return false;
    if (cl_term_eq(tree, needle)) return true;
    if (tree->kind == CL_TERM_APP) {
        for (uint16_t i = 0; i < tree->u.app.arity; ++i)
            if (contains_term(tree->u.app.args[i], needle)) return true;
    } else if (tree->kind == CL_TERM_AND || tree->kind == CL_TERM_OR ||
               tree->kind == CL_TERM_IMP || tree->kind == CL_TERM_GUARD) {
        return contains_term(tree->u.bin.lhs, needle) ||
               contains_term(tree->u.bin.rhs, needle);
    } else if (tree->kind == CL_TERM_ATTEST) {
        return contains_term(tree->u.attest.principal, needle) ||
               contains_term(tree->u.attest.claim, needle);
    } else if (tree->kind == CL_TERM_FORALL || tree->kind == CL_TERM_EXISTS) {
        return contains_term(tree->u.quant.body, needle);
    }
    return false;
}

static bool eigen_is_fresh(const cl_trust_store_t *store,
                           const cl_term_t *const *hyps, size_t num_hyps,
                           const cl_term_t *goal, const cl_term_t *eigen) {
    if (contains_term(goal, eigen)) return false;
    for (size_t i = 0; i < num_hyps; ++i)
        if (contains_term(hyps[i], eigen)) return false;
    if (store) {
        for (size_t i = 0; i < store->num_axioms; ++i)
            if (contains_term(store->axioms[i], eigen)) return false;
    }
    return true;
}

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

static bool match_clause(const cl_term_t *pattern, const cl_term_t *goal,
                         uint16_t num_vars, const cl_term_t **bindings,
                         uint32_t *var_scopes) {
    pattern = cl_deref_const(pattern);
    goal = cl_deref_const(goal);
    if (!pattern || !goal || pattern->sort != goal->sort) return false;
    if (pattern->kind == CL_TERM_VAR && pattern->u.var.var_id < num_vars) {
        size_t slot = pattern->u.var.var_id;
        if (bindings[slot])
            return var_scopes[slot] == pattern->u.var.scope_level &&
                   cl_term_eq(bindings[slot], goal);
        bindings[slot] = goal;
        var_scopes[slot] = pattern->u.var.scope_level;
        return true;
    }
    if (pattern->kind != goal->kind) return false;
    switch (pattern->kind) {
        case CL_TERM_CONST:
            return strcmp(pattern->u.str_val, goal->u.str_val) == 0;
        case CL_TERM_INT:
            return pattern->u.int_val == goal->u.int_val;
        case CL_TERM_VAR:
        case CL_TERM_EIGEN:
            return pattern->u.var.var_id == goal->u.var.var_id &&
                   pattern->u.var.scope_level == goal->u.var.scope_level;
        case CL_TERM_APP:
            if (pattern->u.app.arity != goal->u.app.arity ||
                strcmp(pattern->u.app.functor, goal->u.app.functor) != 0)
                return false;
            for (uint16_t i = 0; i < pattern->u.app.arity; ++i)
                if (!match_clause(pattern->u.app.args[i], goal->u.app.args[i],
                                  num_vars, bindings, var_scopes)) return false;
            return true;
        default:
            return cl_term_eq(pattern, goal);
    }
}

static const cl_clause_t *find_clause(const cl_trust_store_t *store,
                                      const uint8_t id[CL_HASH_BYTES]) {
    if (!store || (!store->clauses && store->num_clauses != 0U)) return NULL;
    for (size_t i = 0; i < store->num_clauses; ++i)
        if (memcmp(store->clauses[i].id, id, CL_HASH_BYTES) == 0)
            return &store->clauses[i];
    return NULL;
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

        case CL_PROOF_FORALL_I: {
            if (goal->kind != CL_TERM_FORALL || !proof->u.forall_i.eigen ||
                proof->u.forall_i.eigen->kind != CL_TERM_EIGEN ||
                proof->u.forall_i.eigen->sort != goal->u.quant.var_sort ||
                !eigen_is_fresh(store, hyps, num_hyps, goal,
                                proof->u.forall_i.eigen)) return false;
            cl_arena_t arena;
            cl_arena_init(&arena, 1024U);
            cl_term_t *body = cl_term_substitute_var(
                &arena, goal->u.quant.body, goal->u.quant.var_id,
                goal->u.quant.var_scope, proof->u.forall_i.eigen);
            bool ok = body && cl_check_proof(store, hyps, num_hyps,
                                             proof->u.forall_i.body_proof, body);
            cl_arena_destroy(&arena);
            return ok;
        }

        case CL_PROOF_EXISTS_I: {
            if (goal->kind != CL_TERM_EXISTS || !proof->u.exists_i.witness ||
                proof->u.exists_i.witness->sort != goal->u.quant.var_sort ||
                !cl_term_is_ground(proof->u.exists_i.witness)) return false;
            cl_arena_t arena;
            cl_arena_init(&arena, 1024U);
            cl_term_t *body = cl_term_substitute_var(
                &arena, goal->u.quant.body, goal->u.quant.var_id,
                goal->u.quant.var_scope, proof->u.exists_i.witness);
            bool ok = body && cl_check_proof(store, hyps, num_hyps,
                                             proof->u.exists_i.body_proof, body);
            cl_arena_destroy(&arena);
            return ok;
        }

        case CL_PROOF_CLAUSE_MP:
        {
            const cl_clause_t *clause = find_clause(store, proof->u.mp.clause_id);
            if (!clause || clause->num_vars > 32U ||
                !cl_term_eq(proof->u.mp.clause_head, goal)) return false;
            const cl_term_t *bindings[32] = {0};
            uint32_t var_scopes[32] = {0};
            if (!match_clause(clause->head, goal, clause->num_vars,
                              bindings, var_scopes))
                return false;
            if (!clause->body)
                return proof->u.mp.clause_body == NULL &&
                       proof->u.mp.body_proof == NULL;
            if (!proof->u.mp.clause_body || !proof->u.mp.body_proof ||
                !match_clause(clause->body, proof->u.mp.clause_body,
                              clause->num_vars, bindings, var_scopes)) return false;
            cl_arena_t arena;
            cl_arena_init(&arena, 1024U);
            cl_term_t *body = (cl_term_t *)(uintptr_t)clause->body;
            bool ok = true;
            for (uint16_t i = 0; i < clause->num_vars && ok; ++i) {
                if (!bindings[i]) continue;
                body = cl_term_substitute_var(
                    &arena, body, (uint32_t)i, var_scopes[i], bindings[i]);
                if (!body) ok = false;
            }
            if (ok && !cl_term_eq(body, proof->u.mp.clause_body)) ok = false;
            if (ok) ok = cl_check_proof(store, hyps, num_hyps,
                                        proof->u.mp.body_proof, body);
            cl_arena_destroy(&arena);
            return ok;
        }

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
