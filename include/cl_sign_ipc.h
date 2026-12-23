#ifndef CL_SIGN_IPC_H
#define CL_SIGN_IPC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include "cl_term.h"

/*
 * Sized for FIPS 204 ML-DSA-65 (pk = 1952 bytes, sig = 3309 bytes).
 * When CL_CRYPTO_STUB=1 (before wiring vendor/mldsa-native), a deterministic
 * domain-separated HMAC-SHA256 test envelope occupies the prefix bytes.
 */
#define CL_MLDSA65_PK_BYTES  1952
#define CL_MLDSA65_SIG_BYTES 3309
#define CL_DOMAIN_SEP        "CYBERLOGIC-ATTEST-V1"

typedef struct {
    char    principal_name[64];
    uint8_t pk[CL_MLDSA65_PK_BYTES];
    size_t  pk_len;
} cl_pubkey_t;

typedef struct {
    uint8_t bytes[CL_MLDSA65_SIG_BYTES];
    size_t  len;
} cl_signature_t;

typedef struct cl_signer_ops {
    int (*export_pubkey)(void *ctx, cl_pubkey_t *out_pk);
    int (*sign_claim)(void *ctx, const cl_term_t *claim, cl_signature_t *out_sig);
    int (*verify_claim)(const cl_pubkey_t *pk, const cl_term_t *claim,
                        const cl_signature_t *sig);
} cl_signer_ops_t;

/* Local stub / IPC client initialization */
typedef struct {
    char            principal_name[64];
    uint8_t         secret_seed[32];
    cl_pubkey_t     pub;
    int             ipc_sock_fd; /* >= 0 when backed by out-of-process daemon */
} cl_local_signer_t;

int cl_local_signer_init(cl_local_signer_t *s, const char *principal_name,
                         const uint8_t seed[32]);
const cl_signer_ops_t *cl_default_signer_ops(void);

#endif /* CL_SIGN_IPC_H */
