#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "cl_term.h"
#include "cl_prover.h"
#include "cl_checker.h"
#include "cl_net.h"

static void test_policy_hiding_modal_cut(void) {
    cl_arena_t arena;
    cl_arena_init(&arena, 8192U);

    /* Bank B initializes its local signer */
    uint8_t bank_seed[32] = { 1, 2, 3, 4, 5 };
    cl_local_signer_t bank_signer;
    cl_local_signer_init(&bank_signer, "bank_b", bank_seed);

    cl_pubkey_t keys[1] = { bank_signer.pub };
    cl_trust_store_t trust = { .keys = keys, .num_keys = 1, .axioms = NULL, .num_axioms = 0 };

    cl_prover_t prover;
    cl_prover_init(&prover, &arena, "bank_b", &bank_signer, &trust);

    /*
     * Private policy inside bank_b:
     *   private vip_client(alice).
     *   private credit_tier_ok(alice, 500).
     *   private approve(X, Amt) :- vip_client(X) >> credit_tier_ok(X, Amt).
     */
    cl_term_t *alice = cl_mk_const(&arena, "alice", CL_SORT_PRINCIPAL);
    cl_term_t *amt500 = cl_mk_int(&arena, 500);

    cl_term_t *vip_alice = cl_mk_app(&arena, "vip_client", 1, &alice, CL_SORT_PROP);
    cl_prover_add_clause(&prover, CL_VIS_PRIVATE, 0, vip_alice, NULL);

    cl_term_t *tier_args[2] = { alice, amt500 };
    cl_term_t *tier_ok = cl_mk_app(&arena, "credit_tier_ok", 2, tier_args, CL_SORT_PROP);
    cl_prover_add_clause(&prover, CL_VIS_PRIVATE, 0, tier_ok, NULL);

    cl_term_t *v0 = cl_mk_var(&arena, 0, 0, CL_SORT_PRINCIPAL);
    cl_term_t *v1 = cl_mk_var(&arena, 1, 0, CL_SORT_INT);
    cl_term_t *app_args[2] = { v0, v1 };
    cl_term_t *head_approve = cl_mk_app(&arena, "approve", 2, app_args, CL_SORT_PROP);
    cl_term_t *body_guard = cl_mk_bin(
        &arena, CL_TERM_GUARD,
        cl_mk_app(&arena, "vip_client", 1, &v0, CL_SORT_PROP),
        cl_mk_app(&arena, "credit_tier_ok", 2, app_args, CL_SORT_PROP));
    cl_prover_add_clause(&prover, CL_VIS_PRIVATE, 2, head_approve, body_guard);

    /* 1. Direct external probe of private predicate approve(alice, 500) MUST fail */
    cl_term_t *q_args[2] = { alice, amt500 };
    cl_term_t *raw_goal = cl_mk_app(&arena, "approve", 2, q_args, CL_SORT_PROP);
    cl_proof_t *pr = NULL;
    assert(!cl_prove(&prover, raw_goal, true, &pr));

    /* 2. External query for attestation (bank_b |> approve(alice, 500)) SUCCEEDS
     *    and returns an opaque collapsed signature hiding bank_b's private rules! */
    cl_term_t *bank_b = cl_mk_const(&arena, "bank_b", CL_SORT_PRINCIPAL);
    cl_term_t *attest_goal = cl_mk_attest(&arena, bank_b, raw_goal);
    pr = NULL;
    assert(cl_prove(&prover, attest_goal, true, &pr));
    assert(pr != NULL && pr->kind == CL_PROOF_ATTEST_SIG);

    /* 3. Alice's independent <500-LOC proof checker verifies the certificate
     *    using ONLY bank_b's public key—zero knowledge of vip_client! */
    assert(cl_check_proof(&trust, NULL, 0, pr, attest_goal));

    /* 4. Hereditary Harrop implication (AUGMENT): (D => G) */
    cl_term_t *hyp_fact = cl_mk_app(&arena, "temp_token", 1, &alice, CL_SORT_PROP);
    cl_term_t *imp_goal = cl_mk_bin(&arena, CL_TERM_IMP, hyp_fact, hyp_fact);
    cl_proof_t *imp_pr = NULL;
    assert(cl_prove(&prover, imp_goal, true, &imp_pr));
    assert(cl_check_proof(&trust, NULL, 0, imp_pr, imp_goal));

    cl_arena_destroy(&arena);
    printf("[test_core] fohh prover + policy-hiding modal cut + proof checker OK\n");
}

typedef struct {
    int depth;
    int pushes;
    int pops;
    int asserts;
} mock_smt_t;

static void *mock_create(void) { return calloc(1, sizeof(mock_smt_t)); }
static void  mock_destroy(void *c) { free(c); }
static int   mock_push(void *c) { ((mock_smt_t *)c)->depth++; ((mock_smt_t *)c)->pushes++; return 0; }
static int   mock_pop(void *c) { ((mock_smt_t *)c)->depth--; ((mock_smt_t *)c)->pops++; return 0; }
static int   mock_assert(void *c, const cl_term_t *f) { (void)f; ((mock_smt_t *)c)->asserts++; return 0; }
static int   mock_check(void *c, const cl_ctx_node_t *t, bool *sat) { (void)c; (void)t; *sat = true; return 0; }

static const cl_stateful_tool_ops_t MOCK_SMT_OPS = {
    .tool_name     = "mock_smt",
    .ctx_create    = mock_create,
    .ctx_destroy   = mock_destroy,
    .ctx_push      = mock_push,
    .ctx_pop       = mock_pop,
    .ctx_assert    = mock_assert,
    .ctx_check_sat = mock_check
};

static void test_incremental_smt_lca_sync(void) {
    cl_arena_t arena;
    cl_arena_init(&arena, 4096U);

    mock_smt_t *raw = (mock_smt_t *)MOCK_SMT_OPS.ctx_create();
    cl_tool_session_t sess = { .ops = &MOCK_SMT_OPS, .raw_ctx = raw, .loaded_tip = NULL };

    /* Root -> Base -> BranchA vs Root -> Base -> BranchB */
    cl_ctx_node_t *base = cl_tool_dag_extend(&arena, NULL, cl_mk_const(&arena, "c_base", CL_SORT_PROP));
    cl_ctx_node_t *br_a = cl_tool_dag_extend(&arena, base, cl_mk_const(&arena, "c_fast", CL_SORT_PROP));
    cl_ctx_node_t *br_b = cl_tool_dag_extend(&arena, base, cl_mk_const(&arena, "c_slow", CL_SORT_PROP));

    assert(cl_tool_sync_lca(&sess, br_a) == 0);
    assert(raw->depth == 2 && raw->pushes == 2 && raw->pops == 0);

    /* Switching from Branch A to Branch B pops ONLY 1 level (to LCA=base) and pushes Branch B! */
    assert(cl_tool_sync_lca(&sess, br_b) == 0);
    assert(raw->depth == 2 && raw->pops == 1 && raw->pushes == 3);

    MOCK_SMT_OPS.ctx_destroy(raw);
    cl_arena_destroy(&arena);
    printf("[test_core] incremental tool persistent-DAG LCA push/pop sync OK\n");
}

static void test_capability_bloom(void) {
    uint8_t bloom[CL_BLOOM_BYTES];
    memset(bloom, 0, sizeof(bloom));
    cl_bloom_add(bloom, "settled", 4);
    assert(cl_bloom_may_contain(bloom, "settled", 4));
    assert(!cl_bloom_may_contain(bloom, "nuclear_launch", 1));
    printf("[test_core] 256-bit capability discovery Bloom filter OK\n");
}

int main(void) {
    test_policy_hiding_modal_cut();
    test_incremental_smt_lca_sync();
    test_capability_bloom();
    return 0;
}
