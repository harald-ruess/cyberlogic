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
    if (p->num_clauses >= CL_MAX_CLAUSES) return -1;
    p->clauses[p->num_clauses++] = (cl_clause_t){
        .vis = vis,
        .num_vars = num_vars,
        .head = head,
        .body = body
    };
    return 0;
}

static bool occurs_or_escapes(const cl_term_t *var, const cl_term_t *term) {
    term = cl_deref_const(term);
    if (!term) return false;
    if (term == var) return true;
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

static bool bind_var(cl_prover_t *p, cl_term_t *var, cl_term_t *val) {
    if (occurs_or_escapes(var, val)) return false;
    if (p->trail_top >= CL_MAX_TRAIL) return false;
    var->u.var.binding = val;
    p->trail[p->trail_top++] = (cl_trail_entry_t){
        .kind = CL_TRAIL_VAR_BIND,
        .u.var = var
    };
    return true;
}

bool cl_unify(cl_prover_t *p, cl_term_t *a, cl_term_t *b) {
    a = cl_deref(a);
    b = cl_deref(b);
    if (a == b) return true;
    if (!a || !b) return false;

    if (a->kind == CL_TERM_VAR) return bind_var(p, a, b);
    if (b->kind == CL_TERM_VAR) return bind_var(p, b, a);
    if (a->kind != b->kind) return false;

    switch (a->kind) {
        case CL_TERM_CONST:
            return strcmp(a->u.str_val, b->u.str_val) == 0;
        case CL_TERM_INT:
            return a->u.int_val == b->u.int_val;
        case CL_TERM_EIGEN:
            return a->u.var.var_id == b->u.var.var_id;
        case CL_TERM_APP:
            if (a->u.app.arity != b->u.app.arity ||
                strcmp(a->u.app.functor, b->u.app.functor) != 0) {
                return false;
            }
            for (uint16_t i = 0; i < a->u.app.arity; ++i) {
                if (!cl_unify(p, a->u.app.args[i], b->u.app.args[i])) return false;
            }
            return true;
        case CL_TERM_ATTEST:
            return cl_unify(p, a->u.attest.principal, b->u.attest.principal) &&
                   cl_unify(p, a->u.attest.claim, b->u.attest.claim);
        default:
            return cl_term_eq(a, b);
    }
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
            cl_term_t *args[16];
            uint16_t ar = t->u.app.arity <= 16U ? t->u.app.arity : 16U;
            for (uint16_t i = 0; i < ar; ++i) {
                args[i] = freshen_term(p, t->u.app.args[i], var_map, num_vars);
            }
            return cl_mk_app(p->arena, t->u.app.functor, ar, args, t->sort);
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
