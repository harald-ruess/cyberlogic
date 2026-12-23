#include "cl_sign_ipc.h"
#include "cl_sha256.h"
#include <string.h>

/*
 * Signer Vtable Implementation:
 * - When compiled with CL_CRYPTO_STUB=1 (zero external dependencies), derives a
 *   deterministic public verification token from the secret seed and produces
 *   domain-separated signatures so all prover/checker/IPC workflows compile and
 *   execute out of the box.
 * - Drop-in replacement point for vendor/mldsa-native (ML-DSA-65).
 */

int cl_local_signer_init(cl_local_signer_t *s, const char *principal_name,
                         const uint8_t seed[32]) {
    memset(s, 0, sizeof(*s));
    strncpy(s->principal_name, principal_name, sizeof(s->principal_name) - 1U);
    memcpy(s->secret_seed, seed, 32U);
    s->ipc_sock_fd = -1;

    strncpy(s->pub.principal_name, principal_name, sizeof(s->pub.principal_name) - 1U);
#if defined(CL_CRYPTO_STUB)
    /* Derive verification key deterministically for stub mode */
    cl_hmac_sha256(seed, 32U, (const uint8_t *)"CYBL-PK-DERIVE", 14U, s->pub.pk);
    s->pub.pk_len = CL_HASH_BYTES;
#endif
    return 0;
}

static int stub_export_pubkey(void *ctx, cl_pubkey_t *out_pk) {
    const cl_local_signer_t *s = (const cl_local_signer_t *)ctx;
    *out_pk = s->pub;
    return 0;
}

static int stub_sign_claim(void *ctx, const cl_term_t *claim, cl_signature_t *out_sig) {
    const cl_local_signer_t *s = (const cl_local_signer_t *)ctx;
    if (!cl_term_is_ground(claim)) {
        return -1; /* Never sign uninstantiated logic variables */
    }
    uint8_t claim_hash[CL_HASH_BYTES];
    if (cl_term_hash(claim, claim_hash) != 0) {
        return -1;
    }
    uint8_t msg[64];
    size_t dlen = strlen(CL_DOMAIN_SEP);
    memcpy(msg, CL_DOMAIN_SEP, dlen);
    memcpy(msg + dlen, claim_hash, CL_HASH_BYTES);

    memset(out_sig, 0, sizeof(*out_sig));
    /* Sign using derived key material so public verifier checks deterministically */
    cl_hmac_sha256(s->pub.pk, CL_HASH_BYTES, msg, dlen + CL_HASH_BYTES, out_sig->bytes);
    out_sig->len = CL_HASH_BYTES;
    return 0;
}

static int stub_verify_claim(const cl_pubkey_t *pk, const cl_term_t *claim,
                             const cl_signature_t *sig) {
    if (!pk || !claim || !sig || sig->len != CL_HASH_BYTES) {
        return -1;
    }
    uint8_t claim_hash[CL_HASH_BYTES];
    if (cl_term_hash(claim, claim_hash) != 0) {
        return -1;
    }
    uint8_t msg[64];
    size_t dlen = strlen(CL_DOMAIN_SEP);
    memcpy(msg, CL_DOMAIN_SEP, dlen);
    memcpy(msg + dlen, claim_hash, CL_HASH_BYTES);

    uint8_t expected[CL_HASH_BYTES];
    cl_hmac_sha256(pk->pk, CL_HASH_BYTES, msg, dlen + CL_HASH_BYTES, expected);

    uint8_t diff = 0;
    for (size_t i = 0; i < CL_HASH_BYTES; ++i) {
        diff |= (uint8_t)(expected[i] ^ sig->bytes[i]);
    }
    return diff == 0 ? 0 : -1;
}

static const cl_signer_ops_t DEFAULT_OPS = {
    .export_pubkey = stub_export_pubkey,
    .sign_claim    = stub_sign_claim,
    .verify_claim  = stub_verify_claim
};

const cl_signer_ops_t *cl_default_signer_ops(void) {
    return &DEFAULT_OPS;
}
