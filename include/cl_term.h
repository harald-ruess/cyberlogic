#ifndef CL_TERM_H
#define CL_TERM_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cl_sha256.h"

/* Bump-pointer arena for deterministic, zero-fragmentation AST allocation */
typedef struct cl_arena_chunk {
    struct cl_arena_chunk *next;
    size_t                 cap;
    size_t                 used;
    uint8_t                data[];
} cl_arena_chunk_t;

typedef struct {
    cl_arena_chunk_t *head;
    size_t            default_chunk_size;
} cl_arena_t;

void  cl_arena_init(cl_arena_t *a, size_t chunk_size);
void *cl_arena_alloc(cl_arena_t *a, size_t size, size_t align);
char *cl_arena_strdup(cl_arena_t *a, const char *s);
void  cl_arena_destroy(cl_arena_t *a);

/* Multi-sorted Cyberlogic fohh AST */
typedef enum {
    CL_SORT_ANY       = 0,
    CL_SORT_PRINCIPAL = 1,
    CL_SORT_INT       = 2,
    CL_SORT_SYM       = 3,
    CL_SORT_PROP      = 4
} cl_sort_t;

typedef enum {
    CL_TERM_CONST   = 1, /* Ground symbol / principal ID                   */
    CL_TERM_INT     = 2, /* 64-bit signed integer literal                  */
    CL_TERM_VAR     = 3, /* Unification logic variable                     */
    CL_TERM_EIGEN   = 4, /* Scoped eigenvariable introduced by GENERIC     */
    CL_TERM_APP     = 5, /* f(t_1, ..., t_n) or atomic predicate p(...)    */
    CL_TERM_TRUE    = 6, /* Top                                            */
    CL_TERM_AND     = 7, /* phi /\ psi                                    */
    CL_TERM_OR      = 8, /* phi \/ psi                                    */
    CL_TERM_IMP     = 9, /* D => G (Hereditary Harrop AUGMENT)             */
    CL_TERM_GUARD   = 10,/* G_guard >> G_secret (trust-negotiation barrier)*/
    CL_TERM_FORALL  = 11,/* forall x:Sort. G                               */
    CL_TERM_EXISTS  = 12,/* exists x:Sort. G                               */
    CL_TERM_ATTEST  = 13 /* K |> phi (Cyberlogic lax attestation modality) */
} cl_term_kind_t;

typedef struct cl_term cl_term_t;

struct cl_term {
    cl_term_kind_t kind;
    cl_sort_t      sort;
    union {
        const char *str_val;
        int64_t     int_val;
        struct {
            uint32_t    var_id;
            uint32_t    scope_level; /* For occurs-check & GENERIC escape check */
            cl_term_t  *binding;     /* Dereferenced via trail                  */
        } var;
        struct {
            const char *functor;
            uint16_t    arity;
            cl_term_t **args;
        } app;
        struct {
            cl_term_t *lhs;
            cl_term_t *rhs;
        } bin;
        struct {
            const char *var_name;
            uint32_t    var_id;
            uint32_t    var_scope;
            cl_sort_t   var_sort;
            cl_term_t  *body;
        } quant;
        struct {
            cl_term_t *principal; /* Constant/Var of sort CL_SORT_PRINCIPAL */
            cl_term_t *claim;     /* Attested formula phi                   */
        } attest;
    } u;
};

/* Constructors */
cl_term_t *cl_mk_const(cl_arena_t *a, const char *name, cl_sort_t sort);
cl_term_t *cl_mk_int(cl_arena_t *a, int64_t val);
cl_term_t *cl_mk_var(cl_arena_t *a, uint32_t var_id, uint32_t scope_level, cl_sort_t sort);
cl_term_t *cl_mk_eigen(cl_arena_t *a, uint32_t eigen_id, uint32_t scope_level, cl_sort_t sort);
cl_term_t *cl_mk_app(cl_arena_t *a, const char *functor, uint16_t arity, cl_term_t *const *args, cl_sort_t sort);
cl_term_t *cl_mk_true(cl_arena_t *a);
cl_term_t *cl_mk_bin(cl_arena_t *a, cl_term_kind_t kind, cl_term_t *lhs, cl_term_t *rhs);
cl_term_t *cl_mk_attest(cl_arena_t *a, cl_term_t *principal, cl_term_t *claim);
cl_term_t *cl_mk_quant(cl_arena_t *a, cl_term_kind_t kind,
                       const char *var_name, uint32_t var_id,
                       uint32_t var_scope,
                       cl_sort_t var_sort, cl_term_t *body);
cl_term_t *cl_term_substitute_var(cl_arena_t *a, const cl_term_t *term,
                                  uint32_t var_id, uint32_t var_scope,
                                  const cl_term_t *replacement);

/* Dereference variable binding chain */
cl_term_t *cl_deref(cl_term_t *t);
const cl_term_t *cl_deref_const(const cl_term_t *t);
bool cl_term_eq(const cl_term_t *a, const cl_term_t *b);
bool cl_term_is_ground(const cl_term_t *t);

/* Deterministic canonical serialization & content hash (for signing & tabling) */
int  cl_term_serialize(const cl_term_t *t, uint8_t *buf, size_t cap, size_t *out_len);
int  cl_term_hash(const cl_term_t *t, uint8_t out_hash[CL_HASH_BYTES]);

#endif /* CL_TERM_H */
