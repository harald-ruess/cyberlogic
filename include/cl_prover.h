#ifndef CL_PROVER_H
#define CL_PROVER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cl_term.h"
#include "cl_checker.h"
#include "cl_sign_ipc.h"

/* Clause visibility for policy hiding */
typedef enum {
    CL_VIS_EXPORT  = 0, /* Publicly visible & advertized in Bloom filter */
    CL_VIS_PRIVATE = 1  /* Hidden behind modal attestation cut K |> phi  */
} cl_visibility_t;

typedef struct cl_clause {
    cl_visibility_t vis;
    uint16_t        num_vars; /* Number of schematic variables to freshen */
    cl_term_t      *head;     /* Atomic predicate                         */
    cl_term_t      *body;     /* NULL for unit fact, or fohh Goal formula */
    uint8_t         id[CL_HASH_BYTES];
} cl_clause_t;

/* Persistent assertion-DAG node for incremental stateful tools (SMT, SQL) */
typedef struct cl_ctx_node {
    struct cl_ctx_node *parent;
    uint32_t            depth;
    const cl_term_t    *delta_assertion;
    uint8_t             merkle_id[CL_HASH_BYTES];
} cl_ctx_node_t;

typedef struct cl_stateful_tool_ops {
    const char *tool_name;
    void *(*ctx_create)(void);
    void  (*ctx_destroy)(void *raw_ctx);
    int   (*ctx_push)(void *raw_ctx);
    int   (*ctx_pop)(void *raw_ctx);
    int   (*ctx_assert)(void *raw_ctx, const cl_term_t *formula);
    int   (*ctx_check_sat)(void *raw_ctx, const cl_ctx_node_t *dag_tip,
                           bool *out_is_sat);
} cl_stateful_tool_ops_t;

typedef struct {
    const cl_stateful_tool_ops_t *ops;
    void                         *raw_ctx;
    const cl_ctx_node_t          *loaded_tip;
} cl_tool_session_t;

/* Synchronize live mutable solver stack to target persistent DAG tip via LCA */
int cl_tool_sync_lca(cl_tool_session_t *sess, const cl_ctx_node_t *target_tip);
cl_ctx_node_t *cl_tool_dag_extend(cl_arena_t *a, cl_ctx_node_t *parent,
                                  const cl_term_t *assertion);

/* Trail entries for backtracking variables, AUGMENT scopes, & compensations */
typedef enum {
    CL_TRAIL_VAR_BIND   = 1,
    CL_TRAIL_TOOL_POP   = 2,
    CL_TRAIL_COMPENSATE = 3
} cl_trail_kind_t;

typedef void (*cl_compensate_fn)(void *hold_ctx);

typedef struct {
    cl_trail_kind_t kind;
    union {
        cl_term_t *var;
        struct {
            const cl_stateful_tool_ops_t *ops;
            void                         *raw_ctx;
        } tool;
        struct {
            cl_compensate_fn fn;
            void            *hold_ctx;
        } comp;
    } u;
} cl_trail_entry_t;

#define CL_MAX_CLAUSES 256
#define CL_MAX_TRAIL   1024
#define CL_MAX_HYPS    128

typedef struct {
    cl_arena_t         *arena;
    const char         *self_principal;
    cl_local_signer_t  *signer;
    cl_trust_store_t   *trust;

    cl_clause_t         clauses[CL_MAX_CLAUSES];
    size_t              num_clauses;

    const cl_term_t    *hyps[CL_MAX_HYPS]; /* Dynamic AUGMENT context stack */
    size_t              num_hyps;

    cl_trail_entry_t    trail[CL_MAX_TRAIL];
    size_t              trail_top;
    uint32_t            next_var_id;
    uint32_t            scope_level;
} cl_prover_t;

void cl_prover_init(cl_prover_t *p, cl_arena_t *arena,
                    const char *self_principal,
                    cl_local_signer_t *signer,
                    cl_trust_store_t *trust);

int  cl_prover_add_clause(cl_prover_t *p, cl_visibility_t vis,
                          uint16_t num_vars, cl_term_t *head, cl_term_t *body);

bool cl_unify(cl_prover_t *p, cl_term_t *a, cl_term_t *b);
void cl_trail_unwind(cl_prover_t *p, size_t saved_top);

/*
 * Uniform proof search (fohh + K |> phi).
 * When external_request == true and goal is (self |> phi), private derivations
 * of phi are collapsed via modal attestation cut into an atomic signature!
 */
bool cl_prove(cl_prover_t *p, cl_term_t *goal, bool external_request,
              cl_proof_t **out_proof);

#endif /* CL_PROVER_H */
