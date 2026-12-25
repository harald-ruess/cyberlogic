#include "cl_prover.h"
#include <string.h>

void cl_prover_init(cl_prover_t *p, cl_arena_t *arena,
                    const char *self_principal,
                    cl_local_signer_t *signer,
                    cl_trust_store_t *trust) {
    memset(p, 0, sizeof(*p));
    p->arena = arena;
    p->self_principal = self_principal;
    p->signer = signer;
    p->trust = trust;
    p->next_var_id = 1000U;
    p->scope_level = 0U;
}

int cl_prover_add_clause(cl_prover_t *p, cl_visibility_t vis,
                         uint16_t num_vars, cl_term_t *head, cl_term_t *body) {
    if (!p || !head || p->num_clauses >= CL_MAX_CLAUSES ||
        (vis != CL_VIS_EXPORT && vis != CL_VIS_PRIVATE) || num_vars > 32U ||
        head->sort != CL_SORT_PROP || (body && body->sort != CL_SORT_PROP)) return -1;
    uint8_t input[1U + 2U + 32U + 1U + 32U];
    uint8_t head_hash[CL_HASH_BYTES], body_hash[CL_HASH_BYTES] = {0};
    if (cl_term_hash(head, head_hash) != 0 ||
        (body && cl_term_hash(body, body_hash) != 0)) return -1;
    input[0] = (uint8_t)vis;
    input[1] = (uint8_t)(num_vars >> 8);
    input[2] = (uint8_t)num_vars;
    memcpy(input + 3U, head_hash, CL_HASH_BYTES);
    input[3U + CL_HASH_BYTES] = body ? 1U : 0U;
    memcpy(input + 4U + CL_HASH_BYTES, body_hash, CL_HASH_BYTES);
    cl_clause_t clause = {
        .vis = vis,
        .num_vars = num_vars,
        .head = head,
        .body = body
    };
    cl_sha256(input, sizeof(input), clause.id);
    p->clauses[p->num_clauses++] = clause;
    return 0;
}

static bool occurs_or_escapes(const cl_term_t *var, const cl_term_t *term) {
    term = cl_deref_const(term);
    if (!term) return false;
    if (term == var) return true;
    if (term->kind == CL_TERM_VAR && var->kind == CL_TERM_VAR &&
        term->u.var.var_id == var->u.var.var_id &&
        term->u.var.scope_level == var->u.var.scope_level) return true;
    if (term->kind == CL_TERM_EIGEN && term->u.var.scope_level > var->u.var.scope_level) {
        return true; /* Prevent GENERIC eigenvariable escaping outer existential */
    }
    if (term->kind == CL_TERM_APP) {
        for (uint16_t i = 0; i < term->u.app.arity; ++i) {
            if (occurs_or_escapes(var, term->u.app.args[i])) return true;
        }
    } else if (term->kind == CL_TERM_AND || term->kind == CL_TERM_OR ||
               term->kind == CL_TERM_IMP || term->kind == CL_TERM_GUARD) {
        return occurs_or_escapes(var, term->u.bin.lhs) ||
               occurs_or_escapes(var, term->u.bin.rhs);
    } else if (term->kind == CL_TERM_ATTEST) {
        return occurs_or_escapes(var, term->u.attest.principal) ||
               occurs_or_escapes(var, term->u.attest.claim);
    }
    return false;
}

static bool sort_compatible(cl_sort_t a, cl_sort_t b) {
    return a == b || a == CL_SORT_ANY || b == CL_SORT_ANY;
}

static bool bind_var(cl_prover_t *p, cl_term_t *var, cl_term_t *val) {
    if (!sort_compatible(var->sort, val->sort)) return false;
    if (occurs_or_escapes(var, val)) return false;
    if (p->trail_top >= CL_MAX_TRAIL) return false;
    var->u.var.binding = val;
    p->trail[p->trail_top++] = (cl_trail_entry_t){
        .kind = CL_TRAIL_VAR_BIND,
        .u.var = var
    };
    return true;
}

static bool unify_rec(cl_prover_t *p, cl_term_t *a, cl_term_t *b) {
    a = cl_deref(a);
    b = cl_deref(b);
    if (a == b) return true;
    if (!a || !b) return false;
    if (!sort_compatible(a->sort, b->sort)) return false;
    if (cl_term_eq(a, b)) return true;

    if (a->kind == CL_TERM_VAR) return bind_var(p, a, b);
    if (b->kind == CL_TERM_VAR) return bind_var(p, b, a);
    if (a->kind != b->kind) return false;

    switch (a->kind) {
        case CL_TERM_CONST:
            return strcmp(a->u.str_val, b->u.str_val) == 0;
        case CL_TERM_INT:
            return a->u.int_val == b->u.int_val;
        case CL_TERM_EIGEN:
            return a->u.var.var_id == b->u.var.var_id &&
                   a->u.var.scope_level == b->u.var.scope_level;
        case CL_TERM_APP:
            if (a->u.app.arity != b->u.app.arity ||
                strcmp(a->u.app.functor, b->u.app.functor) != 0) {
                return false;
            }
            for (uint16_t i = 0; i < a->u.app.arity; ++i) {
                if (!unify_rec(p, a->u.app.args[i], b->u.app.args[i])) return false;
            }
            return true;
        case CL_TERM_ATTEST:
            return unify_rec(p, a->u.attest.principal, b->u.attest.principal) &&
                   unify_rec(p, a->u.attest.claim, b->u.attest.claim);
        default:
            return cl_term_eq(a, b);
    }
}

bool cl_unify(cl_prover_t *p, cl_term_t *a, cl_term_t *b) {
    if (!p) return false;
    size_t mark = p->trail_top;
    if (unify_rec(p, a, b)) return true;
    cl_trail_unwind(p, mark);
    return false;
}

void cl_trail_unwind(cl_prover_t *p, size_t saved_top) {
    while (p->trail_top > saved_top) {
        cl_trail_entry_t e = p->trail[--p->trail_top];
        switch (e.kind) {
            case CL_TRAIL_VAR_BIND:
                e.u.var->u.var.binding = NULL;
                break;
            case CL_TRAIL_TOOL_POP:
                e.u.tool.ops->ctx_pop(e.u.tool.raw_ctx);
                break;
            case CL_TRAIL_COMPENSATE:
                e.u.comp.fn(e.u.comp.hold_ctx);
                break;
        }
    }
}

static cl_term_t *freshen_term(cl_prover_t *p, const cl_term_t *t,
                               cl_term_t **var_map, uint16_t num_vars) {
    if (!t) return NULL;
    switch (t->kind) {
        case CL_TERM_VAR:
            if (t->u.var.var_id < num_vars) {
                if (!var_map[t->u.var.var_id]) {
                    if (p->next_var_id == UINT32_MAX) return NULL;
                    var_map[t->u.var.var_id] = cl_mk_var(
                        p->arena, p->next_var_id++, p->scope_level, t->sort);
                }
                return var_map[t->u.var.var_id];
            }
            return (cl_term_t *)(uintptr_t)t;
        case CL_TERM_CONST:
            return cl_mk_const(p->arena, t->u.str_val, t->sort);
        case CL_TERM_INT:
            return cl_mk_int(p->arena, t->u.int_val);
        case CL_TERM_TRUE:
            return cl_mk_true(p->arena);
        case CL_TERM_APP: {
            uint16_t arity = t->u.app.arity;
            cl_term_t **args = NULL;
            if (arity != 0U) {
                args = (cl_term_t **)cl_arena_alloc(
                    p->arena, sizeof(*args) * arity, sizeof(void *));
                if (!args) return NULL;
            }
            for (uint16_t i = 0; i < arity; ++i) {
                args[i] = freshen_term(p, t->u.app.args[i], var_map, num_vars);
                if (!args[i]) return NULL;
            }
            return cl_mk_app(p->arena, t->u.app.functor, arity, args, t->sort);
        }
        case CL_TERM_AND:
        case CL_TERM_OR:
        case CL_TERM_IMP:
        case CL_TERM_GUARD:
            return cl_mk_bin(p->arena, t->kind,
                             freshen_term(p, t->u.bin.lhs, var_map, num_vars),
                             freshen_term(p, t->u.bin.rhs, var_map, num_vars));
        case CL_TERM_ATTEST:
            return cl_mk_attest(p->arena,
                                freshen_term(p, t->u.attest.principal, var_map, num_vars),
                                freshen_term(p, t->u.attest.claim, var_map, num_vars));
        case CL_TERM_FORALL:
        case CL_TERM_EXISTS: {
            uint32_t id = t->u.quant.var_id;
            uint32_t scope = t->u.quant.var_scope;
            if (id < num_vars) {
                if (!var_map[id]) {
                    if (p->next_var_id == UINT32_MAX) return NULL;
                    var_map[id] = cl_mk_var(p->arena, p->next_var_id++,
                                            p->scope_level,
                                            t->u.quant.var_sort);
                }
                if (!var_map[id]) return NULL;
                cl_term_t *fresh = var_map[id];
                id = fresh->u.var.var_id;
                scope = fresh->u.var.scope_level;
            }
            cl_term_t *body = freshen_term(p, t->u.quant.body, var_map, num_vars);
            if (!body) return NULL;
            return cl_mk_quant(p->arena, t->kind, t->u.quant.var_name, id,
                               scope, t->u.quant.var_sort, body);
        }
        default:
            return (cl_term_t *)(uintptr_t)t;
    }
}

static cl_proof_t *alloc_proof(cl_arena_t *a, cl_proof_kind_t kind, const cl_term_t *formula) {
    cl_proof_t *pr = (cl_proof_t *)cl_arena_alloc(a, sizeof(cl_proof_t), sizeof(void *));
    pr->kind = kind;
    pr->proved_formula = formula;
    return pr;
}

bool cl_prove(cl_prover_t *p, cl_term_t *goal, bool external_request,
              cl_proof_t **out_proof) {
    goal = cl_deref(goal);
    if (!goal) return false;

    /* 1. Right / Goal-Reduction Rules (Uniform Proof Search) */
    switch (goal->kind) {
        case CL_TERM_TRUE: {
            *out_proof = alloc_proof(p->arena, CL_PROOF_TRUE_I, goal);
            return true;
        }
        case CL_TERM_AND:
        case CL_TERM_GUARD: {
            /*
             * Sequential left-to-right evaluation:
             * For CL_TERM_GUARD (G_guard >> G_secret), rhs is strictly gated
             * until lhs succeeds, preventing backward abductive leakage.
             */
            size_t mark = p->trail_top;
            cl_proof_t *pl = NULL, *pr = NULL;
            if (cl_prove(p, goal->u.bin.lhs, external_request, &pl) &&
                cl_prove(p, goal->u.bin.rhs, external_request, &pr)) {
                cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_AND_I, goal);
                node->u.pair.left = pl;
                node->u.pair.right = pr;
                *out_proof = node;
                return true;
            }
            cl_trail_unwind(p, mark);
            return false;
        }
        case CL_TERM_OR: {
            size_t mark = p->trail_top;
            cl_proof_t *sub = NULL;
            if (cl_prove(p, goal->u.bin.lhs, external_request, &sub)) {
                cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_OR_IL, goal);
                node->u.sub = sub;
                *out_proof = node;
                return true;
            }
            cl_trail_unwind(p, mark);
            if (cl_prove(p, goal->u.bin.rhs, external_request, &sub)) {
                cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_OR_IR, goal);
                node->u.sub = sub;
                *out_proof = node;
                return true;
            }
            cl_trail_unwind(p, mark);
            return false;
        }
        case CL_TERM_IMP: {
            /* Hereditary Harrop AUGMENT: push lhs onto scoped hypothesis stack */
            if (p->num_hyps >= CL_MAX_HYPS) return false;
            size_t mark = p->trail_top;
            p->hyps[p->num_hyps++] = goal->u.bin.lhs;
            cl_proof_t *body_pr = NULL;
            bool ok = cl_prove(p, goal->u.bin.rhs, external_request, &body_pr);
            p->num_hyps--;
            if (ok) {
                cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_IMP_I, goal);
                node->u.imp.assumption = goal->u.bin.lhs;
                node->u.imp.body_proof = body_pr;
                *out_proof = node;
                return true;
            }
            cl_trail_unwind(p, mark);
            return false;
        }
        case CL_TERM_FORALL: {
            if (p->scope_level == UINT32_MAX || p->next_var_id == UINT32_MAX)
                return false;
            cl_term_t *eigen = cl_mk_eigen(
                p->arena, p->next_var_id++, p->scope_level + 1U,
                goal->u.quant.var_sort);
            cl_term_t *body = cl_term_substitute_var(
                p->arena, goal->u.quant.body, goal->u.quant.var_id,
                goal->u.quant.var_scope, eigen);
            if (!eigen || !body) return false;
            uint32_t saved_scope = p->scope_level;
            p->scope_level++;
            cl_proof_t *body_proof = NULL;
            bool proved = cl_prove(p, body, external_request, &body_proof);
            p->scope_level = saved_scope;
            if (!proved) return false;
            cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_FORALL_I, goal);
            node->u.forall_i.eigen = eigen;
            node->u.forall_i.body_proof = body_proof;
            *out_proof = node;
            return true;
        }
        case CL_TERM_EXISTS: {
            if (p->next_var_id == UINT32_MAX) return false;
            size_t mark = p->trail_top;
            cl_term_t *witness_var = cl_mk_var(
                p->arena, p->next_var_id++, p->scope_level,
                goal->u.quant.var_sort);
            cl_term_t *body = cl_term_substitute_var(
                p->arena, goal->u.quant.body, goal->u.quant.var_id,
                goal->u.quant.var_scope, witness_var);
            cl_proof_t *body_proof = NULL;
            if (witness_var && body &&
                cl_prove(p, body, external_request, &body_proof)) {
                cl_term_t *witness = cl_deref(witness_var);
                if (witness && witness->sort == goal->u.quant.var_sort &&
                    cl_term_is_ground(witness)) {
                    cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_EXISTS_I, goal);
                    node->u.exists_i.witness = witness;
                    node->u.exists_i.body_proof = body_proof;
                    *out_proof = node;
                    return true;
                }
            }
            cl_trail_unwind(p, mark);
            return false;
        }
        case CL_TERM_ATTEST: {
            /* Check dynamic assumptions & pre-verified axioms first */
            for (size_t i = 0; i < p->num_hyps; ++i) {
                size_t mark = p->trail_top;
                if (cl_unify(p, (cl_term_t *)(uintptr_t)p->hyps[i], goal)) {
                    *out_proof = alloc_proof(p->arena, CL_PROOF_ASSUME, goal);
                    return true;
                }
                cl_trail_unwind(p, mark);
            }
            if (p->trust) {
                for (size_t i = 0; i < p->trust->num_axioms; ++i) {
                    size_t mark = p->trail_top;
                    if (cl_unify(p, (cl_term_t *)(uintptr_t)p->trust->axioms[i], goal)) {
                        *out_proof = alloc_proof(p->arena, CL_PROOF_ASSUME, goal);
                        return true;
                    }
                    cl_trail_unwind(p, mark);
                }
            }

            /*
             * Modal Attestation Cut ("Policy-Hiding Opaque Collapse"):
             * If goal is (self |> phi), prove phi internally (allowing PRIVATE
             * clauses!), discard the internal derivation tree, and sign phi!
             */
            cl_term_t *prin = cl_deref(goal->u.attest.principal);
            if (prin && prin->kind == CL_TERM_CONST && p->self_principal &&
                strcmp(prin->u.str_val, p->self_principal) == 0 && p->signer) {
                size_t mark = p->trail_top;
                cl_proof_t *internal_discarded = NULL;
                if (cl_prove(p, goal->u.attest.claim, false, &internal_discarded) &&
                    cl_term_is_ground(goal->u.attest.claim)) {
                    cl_proof_t *cert = alloc_proof(p->arena, CL_PROOF_ATTEST_SIG, goal);
                    strncpy(cert->u.cert.principal_name, p->self_principal,
                            sizeof(cert->u.cert.principal_name) - 1U);
                    if (cl_default_signer_ops()->sign_claim(
                            p->signer, goal->u.attest.claim, &cert->u.cert.sig) == 0) {
                        *out_proof = cert;
                        return true;
                    }
                }
                cl_trail_unwind(p, mark);
            }
            return false;
        }
        default:
            break;
    }

    /* 2. Atomic Left / Focus Rules: Check AUGMENT hypotheses first */
    for (size_t i = 0; i < p->num_hyps; ++i) {
        size_t mark = p->trail_top;
        if (cl_unify(p, (cl_term_t *)(uintptr_t)p->hyps[i], goal)) {
            *out_proof = alloc_proof(p->arena, CL_PROOF_ASSUME, goal);
            return true;
        }
        cl_trail_unwind(p, mark);
    }

    /* 3. Backchain against program clauses (respecting EXPORT vs PRIVATE) */
    for (size_t i = 0; i < p->num_clauses; ++i) {
        const cl_clause_t *cl = &p->clauses[i];
        if (external_request && cl->vis == CL_VIS_PRIVATE) {
            continue; /* Block direct external probing of private clauses! */
        }
        size_t mark = p->trail_top;
        cl_term_t *var_map[32] = {0};
        uint16_t nv = cl->num_vars <= 32U ? cl->num_vars : 32U;
        cl_term_t *head_inst = freshen_term(p, cl->head, var_map, nv);

        if (cl_unify(p, head_inst, goal)) {
            if (cl->body == NULL) {
                cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_CLAUSE_MP, goal);
                memcpy(node->u.mp.clause_id, cl->id, CL_HASH_BYTES);
                node->u.mp.clause_head = head_inst;
                node->u.mp.clause_body = NULL;
                node->u.mp.body_proof = NULL;
                *out_proof = node;
                return true;
            } else {
                cl_term_t *body_inst = freshen_term(p, cl->body, var_map, nv);
                cl_proof_t *body_pr = NULL;
                if (cl_prove(p, body_inst, external_request, &body_pr)) {
                    cl_proof_t *node = alloc_proof(p->arena, CL_PROOF_CLAUSE_MP, goal);
                    memcpy(node->u.mp.clause_id, cl->id, CL_HASH_BYTES);
                    node->u.mp.clause_head = head_inst;
                    node->u.mp.clause_body = body_inst;
                    node->u.mp.body_proof = body_pr;
                    *out_proof = node;
                    return true;
                }
            }
        }
        cl_trail_unwind(p, mark);
    }

    return false;
}
