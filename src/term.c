#include "cl_term.h"
#include <stdlib.h>
#include <string.h>

void cl_arena_init(cl_arena_t *a, size_t chunk_size) {
    a->head = NULL;
    a->default_chunk_size = chunk_size >= 1024U ? chunk_size : 4096U;
}

void *cl_arena_alloc(cl_arena_t *a, size_t size, size_t align) {
    if (align == 0) {
        align = sizeof(void *);
    }
    cl_arena_chunk_t *c = a->head;
    if (c != NULL) {
        size_t aligned = (c->used + (align - 1U)) & ~(align - 1U);
        if (aligned + size <= c->cap) {
            void *ptr = c->data + aligned;
            c->used = aligned + size;
            memset(ptr, 0, size);
            return ptr;
        }
    }
    size_t cap = a->default_chunk_size;
    if (size + align > cap) {
        cap = size + align;
    }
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
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = CL_TERM_CONST;
    t->sort = sort;
    t->u.str_val = cl_arena_strdup(a, name);
    return t;
}

cl_term_t *cl_mk_int(cl_arena_t *a, int64_t val) {
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = CL_TERM_INT;
    t->sort = CL_SORT_INT;
    t->u.int_val = val;
    return t;
}

cl_term_t *cl_mk_var(cl_arena_t *a, uint32_t var_id, uint32_t scope_level, cl_sort_t sort) {
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = CL_TERM_VAR;
    t->sort = sort;
    t->u.var.var_id = var_id;
    t->u.var.scope_level = scope_level;
    t->u.var.binding = NULL;
    return t;
}

cl_term_t *cl_mk_eigen(cl_arena_t *a, uint32_t eigen_id, uint32_t scope_level, cl_sort_t sort) {
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = CL_TERM_EIGEN;
    t->sort = sort;
    t->u.var.var_id = eigen_id;
    t->u.var.scope_level = scope_level;
    t->u.var.binding = NULL;
    return t;
}

cl_term_t *cl_mk_app(cl_arena_t *a, const char *functor, uint16_t arity,
                     cl_term_t *const *args, cl_sort_t sort) {
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = CL_TERM_APP;
    t->sort = sort;
    t->u.app.functor = cl_arena_strdup(a, functor);
    t->u.app.arity = arity;
    if (arity > 0) {
        t->u.app.args = (cl_term_t **)cl_arena_alloc(a, sizeof(cl_term_t *) * arity, sizeof(void *));
        for (uint16_t i = 0; i < arity; ++i) {
            t->u.app.args[i] = args[i];
        }
    }
    return t;
}

cl_term_t *cl_mk_true(cl_arena_t *a) {
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = CL_TERM_TRUE;
    t->sort = CL_SORT_PROP;
    return t;
}

cl_term_t *cl_mk_bin(cl_arena_t *a, cl_term_kind_t kind, cl_term_t *lhs, cl_term_t *rhs) {
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = kind;
    t->sort = CL_SORT_PROP;
    t->u.bin.lhs = lhs;
    t->u.bin.rhs = rhs;
    return t;
}

cl_term_t *cl_mk_attest(cl_arena_t *a, cl_term_t *principal, cl_term_t *claim) {
    cl_term_t *t = (cl_term_t *)cl_arena_alloc(a, sizeof(cl_term_t), sizeof(void *));
    t->kind = CL_TERM_ATTEST;
    t->sort = CL_SORT_PROP;
    t->u.attest.principal = principal;
    t->u.attest.claim = claim;
    return t;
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
    if (!a || !b || a->kind != b->kind) {
        return false;
    }
    switch (a->kind) {
        case CL_TERM_CONST:
            return strcmp(a->u.str_val, b->u.str_val) == 0;
        case CL_TERM_INT:
            return a->u.int_val == b->u.int_val;
        case CL_TERM_VAR:
        case CL_TERM_EIGEN:
            return a->u.var.var_id == b->u.var.var_id;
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
        default:
            return false;
    }
}

bool cl_term_is_ground(const cl_term_t *t) {
    t = cl_deref_const(t);
    if (!t) return false;
    switch (t->kind) {
        case CL_TERM_CONST:
        case CL_TERM_INT:
        case CL_TERM_TRUE:
        case CL_TERM_EIGEN:
            return true;
        case CL_TERM_VAR:
            return false;
        case CL_TERM_APP:
            for (uint16_t i = 0; i < t->u.app.arity; ++i) {
                if (!cl_term_is_ground(t->u.app.args[i])) return false;
            }
            return true;
        case CL_TERM_AND:
        case CL_TERM_OR:
        case CL_TERM_IMP:
        case CL_TERM_GUARD:
            return cl_term_is_ground(t->u.bin.lhs) && cl_term_is_ground(t->u.bin.rhs);
        case CL_TERM_ATTEST:
            return cl_term_is_ground(t->u.attest.principal) &&
                   cl_term_is_ground(t->u.attest.claim);
        default:
            return false;
    }
}

typedef struct {
    uint8_t *buf;
    size_t   cap;
    size_t   pos;
    bool     overflow;
} ser_buf_t;

static void ser_u8(ser_buf_t *s, uint8_t v) {
    if (s->pos + 1U > s->cap) { s->overflow = true; return; }
    s->buf[s->pos++] = v;
}

static void ser_u32(ser_buf_t *s, uint32_t v) {
    if (s->pos + 4U > s->cap) { s->overflow = true; return; }
    s->buf[s->pos++] = (uint8_t)(v >> 24);
    s->buf[s->pos++] = (uint8_t)(v >> 16);
    s->buf[s->pos++] = (uint8_t)(v >> 8);
    s->buf[s->pos++] = (uint8_t)v;
}

static void ser_str(ser_buf_t *s, const char *str) {
    uint32_t len = (uint32_t)strlen(str);
    ser_u32(s, len);
    if (s->pos + len > s->cap) { s->overflow = true; return; }
    memcpy(s->buf + s->pos, str, len);
    s->pos += len;
}

static void ser_term_rec(ser_buf_t *s, const cl_term_t *t) {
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
            break;
        case CL_TERM_APP:
            ser_str(s, t->u.app.functor);
            ser_u32(s, t->u.app.arity);
            for (uint16_t i = 0; i < t->u.app.arity; ++i) {
                ser_term_rec(s, t->u.app.args[i]);
            }
            break;
        case CL_TERM_TRUE:
            break;
        case CL_TERM_AND:
        case CL_TERM_OR:
        case CL_TERM_IMP:
        case CL_TERM_GUARD:
            ser_term_rec(s, t->u.bin.lhs);
            ser_term_rec(s, t->u.bin.rhs);
            break;
        case CL_TERM_ATTEST:
            ser_term_rec(s, t->u.attest.principal);
            ser_term_rec(s, t->u.attest.claim);
            break;
        default:
            break;
    }
}

int cl_term_serialize(const cl_term_t *t, uint8_t *buf, size_t cap, size_t *out_len) {
    ser_buf_t s = { buf, cap, 0, false };
    ser_term_rec(&s, t);
    if (s.overflow) return -1;
    if (out_len) *out_len = s.pos;
    return 0;
}

int cl_term_hash(const cl_term_t *t, uint8_t out_hash[CL_HASH_BYTES]) {
    uint8_t scratch[4096];
    size_t len = 0;
    if (cl_term_serialize(t, scratch, sizeof(scratch), &len) != 0) {
        return -1;
    }
    cl_sha256(scratch, len, out_hash);
    return 0;
}
