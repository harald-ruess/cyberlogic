#include "cl_time.h"

#include <string.h>
#include <time.h>

static int bounded_cstr_len(const char *s, size_t cap, size_t *out_len) {
    if (!s || !out_len) return 0;
    for (size_t i=0;i<cap;i++) {
        if (s[i]=='\0') { *out_len=i; return i>0; }
    }
    return 0;
}

int cl_time_system_clock(void *ctx, int64_t *seconds, uint32_t *nanoseconds) {
    (void)ctx;
    if (!seconds || !nanoseconds) return -1;
    struct timespec ts;
    if (clock_gettime(CLOCK_REALTIME,&ts)!=0 || ts.tv_sec<0 ||
        ts.tv_nsec<0 || ts.tv_nsec>=1000000000L) return -1;
    *seconds=(int64_t)ts.tv_sec;
    if ((time_t)*seconds!=ts.tv_sec) return -1;
    *nanoseconds=(uint32_t)ts.tv_nsec;
    return 0;
}

cl_time_status_t cl_time_service_init(cl_time_service_t *service,
                                      const char *principal,
                                      const cl_signer_ops_t *signer_ops,
                                      void *signer_ctx,
                                      cl_time_clock_fn clock_now,
                                      void *clock_ctx) {
    size_t n=0;
    if (!service || !bounded_cstr_len(principal,CL_TIME_PRINCIPAL_BYTES,&n) ||
        !signer_ops || !signer_ops->export_pubkey || !signer_ops->sign_claim ||
        !signer_ops->verify_claim || !clock_now) return CL_TIME_INVALID_ARGUMENT;
    cl_pubkey_t public_key;
    memset(&public_key,0,sizeof(public_key));
    size_t key_name_len=0;
    if (signer_ops->export_pubkey(signer_ctx,&public_key)!=0 ||
        public_key.pk_len==0 || public_key.pk_len>sizeof(public_key.pk) ||
        !bounded_cstr_len(public_key.principal_name,
                          sizeof(public_key.principal_name),&key_name_len) ||
        key_name_len!=n || memcmp(public_key.principal_name,principal,n)!=0)
        return CL_TIME_INVALID_ARGUMENT;
    memset(service,0,sizeof(*service));
    memcpy(service->principal,principal,n+1U);
    service->signer_ops=signer_ops;
    service->signer_ctx=signer_ctx;
    service->clock_now=clock_now;
    service->clock_ctx=clock_ctx;
    return CL_TIME_OK;
}

static cl_term_t *term_alloc(cl_arena_t *arena, cl_term_kind_t kind,
                             cl_sort_t sort) {
    cl_term_t *t=(cl_term_t *)cl_arena_alloc(arena,sizeof(*t),sizeof(void *));
    if (!t) return NULL;
    t->kind=kind;
    t->sort=sort;
    return t;
}

static cl_term_t *claim_term(cl_arena_t *arena,
                             const cl_time_attestation_t *a) {
    static const char hex[]="0123456789abcdef";
    char nonce_hex[CL_TIME_NONCE_BYTES*2U+1U];
    for (size_t i=0;i<CL_TIME_NONCE_BYTES;i++) {
        nonce_hex[2U*i]=hex[a->nonce[i]>>4];
        nonce_hex[2U*i+1U]=hex[a->nonce[i]&0x0fU];
    }
    nonce_hex[sizeof(nonce_hex)-1U]='\0';

    cl_term_t *principal=term_alloc(arena,CL_TERM_CONST,CL_SORT_PRINCIPAL);
    cl_term_t *nonce=term_alloc(arena,CL_TERM_CONST,CL_SORT_SYM);
    cl_term_t *sec=term_alloc(arena,CL_TERM_INT,CL_SORT_INT);
    cl_term_t *nsec=term_alloc(arena,CL_TERM_INT,CL_SORT_INT);
    cl_term_t *seq=term_alloc(arena,CL_TERM_INT,CL_SORT_INT);
    cl_term_t *claim=term_alloc(arena,CL_TERM_APP,CL_SORT_PROP);
    if (!principal || !nonce || !sec || !nsec || !seq || !claim) return NULL;

    principal->u.str_val=cl_arena_strdup(arena,a->principal);
    nonce->u.str_val=cl_arena_strdup(arena,nonce_hex);
    if (!principal->u.str_val || !nonce->u.str_val) return NULL;
    sec->u.int_val=a->unix_seconds;
    nsec->u.int_val=(int64_t)a->nanoseconds;
    seq->u.int_val=(int64_t)a->sequence;
    cl_term_t **args=(cl_term_t **)cl_arena_alloc(arena,5U*sizeof(*args),
                                                  sizeof(void *));
    if (!args) return NULL;
    args[0]=principal; args[1]=nonce; args[2]=sec; args[3]=nsec; args[4]=seq;
    claim->u.app.functor=cl_arena_strdup(arena,"cl_time_attestation_v1");
    if (!claim->u.app.functor) return NULL;
    claim->u.app.arity=5;
    claim->u.app.args=args;
    return claim;
}

static cl_time_status_t sign_or_verify_claim(const cl_signer_ops_t *ops,
                                              void *signer_ctx,
                                              const cl_pubkey_t *pub,
                                              cl_time_attestation_t *a,
                                              int do_sign) {
    cl_arena_t arena;
    cl_arena_init(&arena,1024U);
    cl_term_t *claim=claim_term(&arena,a);
    if (!claim) { cl_arena_destroy(&arena); return do_sign?CL_TIME_SIGN_ERROR:CL_TIME_VERIFY_ERROR; }
    int rc;
    if (do_sign) {
        rc=ops->sign_claim(signer_ctx,claim,&a->signature);
        if (rc!=0 || a->signature.len==0 || a->signature.len>sizeof(a->signature.bytes)) {
            cl_arena_destroy(&arena); return CL_TIME_SIGN_ERROR;
        }
    } else {
        if (!pub) { cl_arena_destroy(&arena); return CL_TIME_INVALID_ARGUMENT; }
        rc=ops->verify_claim(pub,claim,&a->signature);
        if (rc!=0) { cl_arena_destroy(&arena); return CL_TIME_VERIFY_ERROR; }
    }
    cl_arena_destroy(&arena);
    return CL_TIME_OK;
}

cl_time_status_t cl_time_issue(cl_time_service_t *service,
                               const uint8_t nonce[CL_TIME_NONCE_BYTES],
                               cl_time_attestation_t *out) {
    if (!service || !nonce || !out || !service->clock_now ||
        !service->signer_ops || !service->signer_ops->sign_claim)
        return CL_TIME_INVALID_ARGUMENT;
    if (service->last_sequence==UINT64_MAX || service->last_sequence>=INT64_MAX)
        return CL_TIME_SEQUENCE_EXHAUSTED;
    memset(out,0,sizeof(*out));
    int64_t seconds=0;
    uint32_t nanoseconds=0;
    if (service->clock_now(service->clock_ctx,&seconds,&nanoseconds)!=0 ||
        seconds<0 || nanoseconds>=1000000000U) return CL_TIME_CLOCK_ERROR;
    memcpy(out->principal,service->principal,sizeof(out->principal));
    memcpy(out->nonce,nonce,CL_TIME_NONCE_BYTES);
    out->unix_seconds=seconds;
    out->nanoseconds=nanoseconds;
    out->sequence=service->last_sequence+1U;
    cl_time_status_t status=sign_or_verify_claim(service->signer_ops,
                                                 service->signer_ctx,NULL,
                                                 out,1);
    if (status!=CL_TIME_OK) {
        memset(out,0,sizeof(*out));
        return status;
    }
    service->last_sequence=out->sequence;
    return CL_TIME_OK;
}

cl_time_status_t cl_time_verify(const cl_pubkey_t *public_key,
                                const cl_signer_ops_t *signer_ops,
                                const uint8_t expected_nonce[CL_TIME_NONCE_BYTES],
                                const cl_time_attestation_t *attestation) {
    size_t principal_len=0, key_name_len=0;
    if (!public_key || !signer_ops || !signer_ops->verify_claim ||
        !expected_nonce || !attestation ||
        public_key->pk_len==0 || public_key->pk_len>sizeof(public_key->pk) ||
        !bounded_cstr_len(attestation->principal,sizeof(attestation->principal),
                          &principal_len) ||
        !bounded_cstr_len(public_key->principal_name,
                          sizeof(public_key->principal_name),&key_name_len) ||
        attestation->nanoseconds>=1000000000U || attestation->unix_seconds<0 ||
        attestation->sequence==0 || attestation->sequence>(uint64_t)INT64_MAX ||
        attestation->signature.len==0 ||
        attestation->signature.len>sizeof(attestation->signature.bytes))
        return CL_TIME_INVALID_ARGUMENT;
    if (memcmp(expected_nonce,attestation->nonce,CL_TIME_NONCE_BYTES)!=0 ||
        principal_len!=key_name_len ||
        memcmp(public_key->principal_name,attestation->principal,principal_len)!=0)
        return CL_TIME_VERIFY_ERROR;
    cl_time_attestation_t copy=*attestation;
    return sign_or_verify_claim(signer_ops,NULL,public_key,&copy,0);
}
