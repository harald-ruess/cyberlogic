#include "cl_prover.h"
#include "cl_sha256.h"
#include <stdlib.h>
#include <string.h>

/*
 * Persistent Assertion-DAG + Lowest-Common-Ancestor (LCA) Stack Sync
 * Allows stateful incremental tools (Yices 2 / Z3 / SQLite savepoints)
 * to execute in-place with push/pop/assert while remaining safe across
 * OR-backtracking and async network coroutine switches.
 */

cl_ctx_node_t *cl_tool_dag_extend(cl_arena_t *a, cl_ctx_node_t *parent,
                                  const cl_term_t *assertion) {
    cl_ctx_node_t *n = (cl_ctx_node_t *)cl_arena_alloc(a, sizeof(cl_ctx_node_t), sizeof(void *));
    n->parent = parent;
    n->depth = parent ? (parent->depth + 1U) : 1U;
    n->delta_assertion = assertion;

    uint8_t term_h[CL_HASH_BYTES];
    cl_term_hash(assertion, term_h);

    cl_sha256_ctx_t ctx;
    cl_sha256_init(&ctx);
    if (parent) {
        cl_sha256_update(&ctx, parent->merkle_id, CL_HASH_BYTES);
    }
    cl_sha256_update(&ctx, term_h, CL_HASH_BYTES);
    cl_sha256_final(&ctx, n->merkle_id);
    return n;
}

static const cl_ctx_node_t *find_lca(const cl_ctx_node_t *a, const cl_ctx_node_t *b) {
    while (a && b && a->depth > b->depth) a = a->parent;
    while (a && b && b->depth > a->depth) b = b->parent;
    while (a != b) {
        if (a) a = a->parent;
        if (b) b = b->parent;
    }
    return a;
}

int cl_tool_sync_lca(cl_tool_session_t *sess, const cl_ctx_node_t *target_tip) {
    const cl_ctx_node_t *cur = sess->loaded_tip;
    const cl_ctx_node_t *lca = find_lca(cur, target_tip);

    uint32_t cur_d = cur ? cur->depth : 0U;
    uint32_t lca_d = lca ? lca->depth : 0U;

    /* 1. Pop back to LCA */
    for (uint32_t i = 0; i < cur_d - lca_d; ++i) {
        if (sess->ops->ctx_pop(sess->raw_ctx) != 0) return -1;
    }

    /* 2. Replay incremental push + assert from LCA down to target_tip */
    uint32_t tgt_d = target_tip ? target_tip->depth : 0U;
    uint32_t steps = tgt_d - lca_d;
    if (steps > 0) {
        const cl_ctx_node_t *path[128];
        if (steps > 128U) return -1;
        const cl_ctx_node_t *walk = target_tip;
        for (uint32_t i = 0; i < steps; ++i) {
            path[steps - 1U - i] = walk;
            walk = walk->parent;
        }
        for (uint32_t i = 0; i < steps; ++i) {
            if (sess->ops->ctx_push(sess->raw_ctx) != 0) return -1;
            if (sess->ops->ctx_assert(sess->raw_ctx, path[i]->delta_assertion) != 0) {
                return -1;
            }
        }
    }

    sess->loaded_tip = target_tip;
    return 0;
}
