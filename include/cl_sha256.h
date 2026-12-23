#ifndef CL_SHA256_H
#define CL_SHA256_H

#include <stddef.h>
#include <stdint.h>

#define CL_HASH_BYTES 32

typedef struct {
    uint32_t state[8];
    uint64_t bitcount;
    uint8_t  buffer[64];
} cl_sha256_ctx_t;

void cl_sha256_init(cl_sha256_ctx_t *ctx);
void cl_sha256_update(cl_sha256_ctx_t *ctx, const uint8_t *data, size_t len);
void cl_sha256_final(cl_sha256_ctx_t *ctx, uint8_t out[CL_HASH_BYTES]);
void cl_sha256(const uint8_t *data, size_t len, uint8_t out[CL_HASH_BYTES]);
void cl_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *msg, size_t msg_len,
                    uint8_t out[CL_HASH_BYTES]);

#endif /* CL_SHA256_H */
