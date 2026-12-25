#include "cl_term.h"
#include <stdlib.h>
#include <string.h>

void cl_arena_init(cl_arena_t *a, size_t chunk_size) {
    a->head = NULL;
    a->default_chunk_size = chunk_size >= 1024U ? chunk_size : 4096U;
}

void *cl_arena_alloc(cl_arena_t *a, size_t size, size_t align) {
    if (!a) return NULL;
    if (align == 0) {
        align = sizeof(void *);
    }
    if ((align & (align - 1U)) != 0U || align > _Alignof(max_align_t) ||
        size > SIZE_MAX - (align - 1U)) return NULL;
    cl_arena_chunk_t *c = a->head;
    if (c != NULL) {
        if (c->used > SIZE_MAX - (align - 1U)) return NULL;
        size_t aligned = (c->used + (align - 1U)) & ~(align - 1U);
        if (aligned <= c->cap && size <= c->cap - aligned) {
            void *ptr = c->data + aligned;
            c->used = aligned + size;
            memset(ptr, 0, size);
            return ptr;
        }
    }
    size_t cap = a->default_chunk_size;
    if (size > SIZE_MAX - align) return NULL;
    size_t needed = size + align;
    if (needed > cap) {
        cap = needed;
    }
    if (cap > SIZE_MAX - sizeof(cl_arena_chunk_t)) return NULL;
    cl_arena_chunk_t *nc = (cl_arena_chunk_t *)malloc(sizeof(cl_arena_chunk_t) + cap);
    if (!nc) {
        return NULL;
    }
    nc->next = a->head;
    nc->cap = cap;
    nc->used = size;
    memset(nc->data, 0, size);
    a->head = nc;
    return nc->data;
}

char *cl_arena_strdup(cl_arena_t *a, const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s) + 1U;
    char *dst = (char *)cl_arena_alloc(a, n, 1U);
    if (dst) {
        memcpy(dst, s, n);
    }
    return dst;
}

void cl_arena_destroy(cl_arena_t *a) {
    cl_arena_chunk_t *c = a->head;
    while (c) {
        cl_arena_chunk_t *next = c->next;
        free(c);
        c = next;
    }
    a->head = NULL;
}

cl_term_t *cl_mk_const(cl_arena_t *a, const char *name, cl_sort_t sort) {
    if (!a || !name) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = CL_TERM_CONST;
    t->sort = sort;
    t->u.str_val = cl_arena_strdup(a, name);
    if (!t->u.str_val) return NULL;
    return t;
}

cl_term_t *cl_mk_int(cl_arena_t *a, int64_t val) {
    if (!a) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = CL_TERM_INT;
    t->sort = CL_SORT_INT;
    t->u.int_val = val;
    return t;
}

cl_term_t *cl_mk_var(cl_arena_t *a, uint32_t var_id, uint32_t scope_level, cl_sort_t sort) {
    if (!a) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = CL_TERM_VAR;
    t->sort = sort;
    t->u.var.var_id = var_id;
    t->u.var.scope_level = scope_level;
    t->u.var.binding = NULL;
    return t;
}

cl_term_t *cl_mk_eigen(cl_arena_t *a, uint32_t eigen_id, uint32_t scope_level, cl_sort_t sort) {
    if (!a) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = CL_TERM_EIGEN;
    t->sort = sort;
    t->u.var.var_id = eigen_id;
    t->u.var.scope_level = scope_level;
    t->u.var.binding = NULL;
    return t;
}

cl_term_t *cl_mk_app(cl_arena_t *a, const char *functor, uint16_t arity,
                     cl_term_t *const *args, cl_sort_t sort) {
    if (!a || !functor || (arity != 0U && !args)) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = CL_TERM_APP;
    t->sort = sort;
    t->u.app.functor = cl_arena_strdup(a, functor);
    if (!t->u.app.functor) return NULL;
    t->u.app.arity = arity;
    if (arity > 0) {
        t->u.app.args = (cl_term_t **)cl_arena_alloc(a, sizeof(cl_term_t *) * arity, sizeof(void *));
        if (!t->u.app.args) return NULL;
        for (uint16_t i = 0; i < arity; ++i) {
            if (!args[i]) return NULL;
            t->u.app.args[i] = args[i];
        }
    }
    return t;
}

cl_term_t *cl_mk_true(cl_arena_t *a) {
    if (!a) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = CL_TERM_TRUE;
    t->sort = CL_SORT_PROP;
    return t;
}

cl_term_t *cl_mk_bin(cl_arena_t *a, cl_term_kind_t kind, cl_term_t *lhs, cl_term_t *rhs) {
    if (!a || !lhs || !rhs || (kind != CL_TERM_AND && kind != CL_TERM_OR &&
        kind != CL_TERM_IMP && kind != CL_TERM_GUARD)) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = kind;
    t->sort = CL_SORT_PROP;
    t->u.bin.lhs = lhs;
    t->u.bin.rhs = rhs;
    return t;
}

cl_term_t *cl_mk_attest(cl_arena_t *a, cl_term_t *principal, cl_term_t *claim) {
    if (!a || !principal || !claim) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    if (!t) return NULL;
    t->kind = CL_TERM_ATTEST;
    t->sort = CL_SORT_PROP;
    t->u.attest.principal = principal;
    t->u.attest.claim = claim;
    return t;
}

cl_term_t *cl_mk_quant(cl_arena_t *a, cl_term_kind_t kind,
                       const char *var_name, uint32_t var_id,
                       uint32_t var_scope,
                       cl_sort_t var_sort, cl_term_t *body) {
    if (!a || !var_name || !body ||
        (kind != CL_TERM_FORALL && kind != CL_TERM_EXISTS)) return NULL;
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(*t), sizeof(void *));
    if (!t) return NULL;
    t->kind = kind;
    t->sort = CL_SORT_PROP;
    t->u.quant.var_name = cl_arena_strdup(a, var_name);
    if (!t->u.quant.var_name) return NULL;
    t->u.quant.var_id = var_id;
    t->u.quant.var_scope = var_scope;
    t->u.quant.var_sort = var_sort;
    t->u.quant.body = body;
    return t;
}

cl_term_t *cl_term_substitute_var(cl_arena_t *a, const cl_term_t *term,
                                  uint32_t var_id, uint32_t var_scope,
                                  const cl_term_t *replacement) {
    if (!a || !term || !replacement) return NULL;
    term = cl_deref_const(term);
    replacement = cl_deref_const(replacement);
    if (!term || !replacement) return NULL;
    if (term->kind == CL_TERM_VAR && term->u.var.var_id == var_id &&
        term->u.var.scope_level == var_scope)
        return (cl_term_t *)(uintptr_t)replacement;
    switch (term->kind) {
        case CL_TERM_CONST:
            return cl_mk_const(a, term->u.str_val, term->sort);
        case CL_TERM_INT:
            return cl_mk_int(a, term->u.int_val);
        case CL_TERM_VAR:
            return cl_mk_var(a, term->u.var.var_id, term->u.var.scope_level,
                             term->sort);
        case CL_TERM_EIGEN:
            return cl_mk_eigen(a, term->u.var.var_id, term->u.var.scope_level,
                               term->sort);
        case CL_TERM_APP: {
            size_t n = term->u.app.arity;
            cl_term_t **args = (cl_term_t **)cl_arena_alloc(
                a, sizeof(*args) * n, sizeof(void *));
            if (n != 0U && !args) return NULL;
            for (size_t i = 0; i < n; ++i) {
                args[i] = cl_term_substitute_var(a, term->u.app.args[i],
                                                 var_id, var_scope, replacement);
                if (!args[i]) return NULL;
            }
            return cl_mk_app(a, term->u.app.functor, term->u.app.arity,
                             args, term->sort);
        }
        case CL_TERM_TRUE:
            return cl_mk_true(a);
        case CL_TERM_AND:
        case CL_TERM_OR:
        case CL_TERM_IMP:
        case CL_TERM_GUARD: {
            cl_term_t *lhs = cl_term_substitute_var(
                a, term->u.bin.lhs, var_id, var_scope, replacement);
            cl_term_t *rhs = cl_term_substitute_var(
                a, term->u.bin.rhs, var_id, var_scope, replacement);
            if (!lhs || !rhs) return NULL;
            return cl_mk_bin(a, term->kind, lhs, rhs);
        }
        case CL_TERM_ATTEST: {
            cl_term_t *principal = cl_term_substitute_var(
                a, term->u.attest.principal, var_id, var_scope, replacement);
            cl_term_t *claim = cl_term_substitute_var(
                a, term->u.attest.claim, var_id, var_scope, replacement);
            if (!principal || !claim) return NULL;
            return cl_mk_attest(a, principal, claim);
        }
        case CL_TERM_FORALL:
        case CL_TERM_EXISTS:
            if (term->u.quant.var_id == var_id &&
                term->u.quant.var_scope == var_scope)
                return (cl_term_t *)(uintptr_t)term;
            {
                cl_term_t *body = cl_term_substitute_var(
                    a, term->u.quant.body, var_id, var_scope, replacement);
                if (!body) return NULL;
                return cl_mk_quant(a, term->kind, term->u.quant.var_name,
                                   term->u.quant.var_id, term->u.quant.var_scope,
                                   term->u.quant.var_sort, body);
            }
        default:
            return NULL;
    }
}

cl_term_t *cl_deref(cl_term_t *t) {
    while (t && t->kind == CL_TERM_VAR && t->u.var.binding != NULL) {
        t = t->u.var.binding;
    }
    return t;
}

const cl_term_t *cl_deref_const(const cl_term_t *t) {
    while (t && t->kind == CL_TERM_VAR && t->u.var.binding != NULL) {
        t = t->u.var.binding;
    }
    return t;
}

bool cl_term_eq(const cl_term_t *a, const cl_term_t *b) {
    a = cl_deref_const(a);
    b = cl_deref_const(b);
    if (a == b) {
        return true;
    }
    if (!a || !b || a->kind != b->kind || a->sort != b->sort) {
        return false;
    }
    switch (a->kind) {
        case CL_TERM_CONST:
            return strcmp(a->u.str_val, b->u.str_val) == 0;
        case CL_TERM_INT:
            return a->u.int_val == b->u.int_val;
        case CL_TERM_VAR:
        case CL_TERM_EIGEN:
            return a->u.var.var_id == b->u.var.var_id &&
                   a->u.var.scope_level == b->u.var.scope_level;
        case CL_TERM_APP:
            if (a->u.app.arity != b->u.app.arity ||
                strcmp(a->u.app.functor, b->u.app.functor) != 0) {
                return false;
            }
            for (uint16_t i = 0; i < a->u.app.arity; ++i) {
                if (!cl_term_eq(a->u.app.args[i], b->u.app.args[i])) {
                    return false;
                }
            }
            return true;
        case CL_TERM_TRUE:
            return true;
        case CL_TERM_AND:
        case CL_TERM_OR:
        case CL_TERM_IMP:
        case CL_TERM_GUARD:
            return cl_term_eq(a->u.bin.lhs, b->u.bin.lhs) &&
                   cl_term_eq(a->u.bin.rhs, b->u.bin.rhs);
        case CL_TERM_ATTEST:
            return cl_term_eq(a->u.attest.principal, b->u.attest.principal) &&
                   cl_term_eq(a->u.attest.claim, b->u.attest.claim);
        case CL_TERM_FORALL:
        case CL_TERM_EXISTS:
            return a->u.quant.var_id == b->u.quant.var_id &&
                   a->u.quant.var_scope == b->u.quant.var_scope &&
                   a->u.quant.var_sort == b->u.quant.var_sort &&
                   cl_term_eq(a->u.quant.body, b->u.quant.body);
        default:
            return false;
    }
}

typedef struct {
    uint32_t id;
    uint32_t scope;
} bound_var_t;

static bool term_is_ground_rec(const cl_term_t *t,
                               const bound_var_t *bound_vars, size_t bound_count) {
    t = cl_deref_const(t);
    if (!t) return false;
    switch (t->kind) {
        case CL_TERM_CONST:
        case CL_TERM_INT:
        case CL_TERM_TRUE:
        case CL_TERM_EIGEN:
            return true;
        case CL_TERM_VAR:
            for (size_t i = 0; i < bound_count; ++i)
                if (bound_vars[i].id == t->u.var.var_id &&
                    bound_vars[i].scope == t->u.var.scope_level) return true;
            return false;
        case CL_TERM_APP:
            for (uint16_t i = 0; i < t->u.app.arity; ++i) {
                if (!term_is_ground_rec(t->u.app.args[i], bound_vars, bound_count))
                    return false;
            }
            return true;
        case CL_TERM_AND:
        case CL_TERM_OR:
        case CL_TERM_IMP:
        case CL_TERM_GUARD:
            return term_is_ground_rec(t->u.bin.lhs, bound_vars, bound_count) &&
                   term_is_ground_rec(t->u.bin.rhs, bound_vars, bound_count);
        case CL_TERM_ATTEST:
            return term_is_ground_rec(t->u.attest.principal, bound_vars, bound_count) &&
                   term_is_ground_rec(t->u.attest.claim, bound_vars, bound_count);
        case CL_TERM_FORALL:
        case CL_TERM_EXISTS: {
            bound_var_t next_bound[128];
            if (bound_count >= sizeof(next_bound) / sizeof(next_bound[0]))
                return false;
            for (size_t i = 0; i < bound_count; ++i) next_bound[i] = bound_vars[i];
            next_bound[bound_count].id = t->u.quant.var_id;
            next_bound[bound_count].scope = t->u.quant.var_scope;
            return term_is_ground_rec(t->u.quant.body, next_bound, bound_count + 1U);
        }
        default:
            return false;
    }
}

bool cl_term_is_ground(const cl_term_t *t) {
    return term_is_ground_rec(t, NULL, 0U);
}

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    bool     overflow;
} ser_buf_t;

static void ser_u8(ser_buf_t *s, uint8_t v) {
    if (s->pos >= s->cap) { s->overflow = true; return; }
    s->buf[s->pos++] = v;
}

static void ser_u32(ser_buf_t *s, uint32_t v) {
    if (s->pos > s->cap || s->cap - s->pos < 4U) {
        s->overflow = true;
        return;
    }
    s->buf[s->pos++] = (uint8_t)(v >> 24);
    s->buf[s->pos++] = (uint8_t)(v >> 16);
    s->buf[s->pos++] = (uint8_t)(v >> 8);
    s->buf[s->pos++] = (uint8_t)v;
}

static void ser_str(ser_buf_t *s, const char *str) {
    if (!str) { s->overflow = true; return; }
    size_t n = strlen(str);
    if (n > UINT32_MAX) { s->overflow = true; return; }
    uint32_t len = (uint32_t)n;
    ser_u32(s, len);
    if (s->pos > s->cap || (size_t)len > s->cap - s->pos) {
        s->overflow = true;
        return;
    }
    memcpy(s->buf + s->pos, str, len);
    s->pos += len;
}

static void ser_term_rec(ser_buf_t *s, const cl_term_t *t, unsigned depth) {
    if (depth > 128U) { s->overflow = true; return; }
    t = cl_deref_const(t);
    if (!t) { ser_u8(s, 0); return; }
    ser_u8(s, (uint8_t)t->kind);
    ser_u8(s, (uint8_t)t->sort);
    switch (t->kind) {
        case CL_TERM_CONST:
            ser_str(s, t->u.str_val);
            break;
        case CL_TERM_INT: {
            uint64_t u = (uint64_t)t->u.int_val;
            ser_u32(s, (uint32_t)(u >> 32));
            ser_u32(s, (uint32_t)(u & 0xFFFFFFFFULL));
            break;
        }
        case CL_TERM_VAR:
        case CL_TERM_EIGEN:
            ser_u32(s, t->u.var.var_id);
            ser_u32(s, t->u.var.scope_level);
            break;
        case CL_TERM_APP:
            ser_str(s, t->u.app.functor);
            ser_u32(s, t->u.app.arity);
            for (uint16_t i = 0; i < t->u.app.arity; ++i) {
                ser_term_rec(s, t->u.app.args[i], depth + 1U);
            }
            break;
        case CL_TERM_TRUE:
            break;
        case CL_TERM_AND:
        case CL_TERM_OR:
        case CL_TERM_IMP:
        case CL_TERM_GUARD:
            ser_term_rec(s, t->u.bin.lhs, depth + 1U);
            ser_term_rec(s, t->u.bin.rhs, depth + 1U);
            break;
        case CL_TERM_ATTEST:
            ser_term_rec(s, t->u.attest.principal, depth + 1U);
            ser_term_rec(s, t->u.attest.claim, depth + 1U);
            break;
        case CL_TERM_FORALL:
        case CL_TERM_EXISTS:
            ser_str(s, t->u.quant.var_name);
            ser_u32(s, t->u.quant.var_id);
            ser_u32(s, t->u.quant.var_scope);
            ser_u8(s, (uint8_t)t->u.quant.var_sort);
            ser_term_rec(s, t->u.quant.body, depth + 1U);
            break;
        default:
            break;
    }
}

int cl_term_serialize(const cl_term_t *t, uint8_t *buf, size_t cap, size_t *out_len) {
    if (!buf) return -1;
    ser_buf_t s = { buf, cap, 0, false };
    ser_term_rec(&s, t, 0U);
    if (s.overflow) return -1;
    if (out_len) *out_len = s.pos;
    return 0;
}

int cl_term_hash(const cl_term_t *t, uint8_t out_hash[CL_HASH_BYTES]) {
    if (!out_hash) return -1;
    uint8_t scratch[4096];
    size_t len = 0;
    if (cl_term_serialize(t, scratch, sizeof(scratch), &len) != 0) {
        return -1;
    }
    cl_sha256(scratch, len, out_hash);
    return 0;
}
