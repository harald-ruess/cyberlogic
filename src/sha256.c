#include "cl_sha256.h"
#include <string.h>

static const uint32_t K256[64] = {
    0x428a2f98U, 0x71374491U, 0xb5c0fbcfU, 0xe9b5dba5U,
    0x3956c25bU, 0x59f111f1U, 0x923f82a4U, 0xab1c5ed5U,
    0xd807aa98U, 0x12835b01U, 0x243185beU, 0x550c7dc3U,
    0x72be5d74U, 0x80deb1feU, 0x9bdc06a7U, 0xc19bf174U,
    0xe49b69c1U, 0xefbe4786U, 0x0fc19dc6U, 0x240ca1ccU,
    0x2de92c6fU, 0x4a7484aaU, 0x5cb0a9dcU, 0x76f988daU,
    0x983e5152U, 0xa831c66dU, 0xb00327c8U, 0xbf597fc7U,
    0xc6e00bf3U, 0xd5a79147U, 0x06ca6351U, 0x14292967U,
    0x27b70a85U, 0x2e1b2138U, 0x4d2c6dfcU, 0x53380d13U,
    0x650a7354U, 0x766a0abbU, 0x81c2c92eU, 0x92722c85U,
    0xa2bfe8a1U, 0xa81a664bU, 0xc24b8b70U, 0xc76c51a3U,
    0xd192e819U, 0xd6990624U, 0xf40e3585U, 0x106aa070U,
    0x19a4c116U, 0x1e376c08U, 0x2748774cU, 0x34b0bcb5U,
    0x391c0cb3U, 0x4ed8aa4aU, 0x5b9cca4fU, 0x682e6ff3U,
    0x748f82eeU, 0x78a5636fU, 0x84c87814U, 0x8cc70208U,
    0x90befffaU, 0xa4506cebU, 0xbef9a3f7U, 0xc67178f2U
};

static inline uint32_t rotr32(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32U - n));
}

static void sha256_transform(uint32_t state[8], const uint8_t block[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; ++i) {
        w[i] = ((uint32_t)block[i * 4] << 24)
             | ((uint32_t)block[i * 4 + 1] << 16)
             | ((uint32_t)block[i * 4 + 2] << 8)
             | ((uint32_t)block[i * 4 + 3]);
    }
    for (int i = 16; i < 64; ++i) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
    uint32_t e = state[4], f = state[5], g = state[6], h = state[7];

    for (int i = 0; i < 64; ++i) {
        uint32_t S1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t temp1 = h + S1 + ch + K256[i] + w[i];
        uint32_t S0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t temp2 = S0 + maj;

        h = g; g = f; f = e; e = d + temp1;
        d = c; c = b; b = a; a = temp1 + temp2;
    }

    state[0] += a; state[1] += b; state[2] += c; state[3] += d;
    state[4] += e; state[5] += f; state[6] += g; state[7] += h;
}

void cl_sha256_init(cl_sha256_ctx_t *ctx) {
    ctx->state[0] = 0x6a09e667U;
    ctx->state[1] = 0xbb67ae85U;
    ctx->state[2] = 0x3c6ef372U;
    ctx->state[3] = 0xa54ff53aU;
    ctx->state[4] = 0x510e527fU;
    ctx->state[5] = 0x9b05688cU;
    ctx->state[6] = 0x1f83d9abU;
    ctx->state[7] = 0x5be0cd19U;
    ctx->bitcount = 0;
    memset(ctx->buffer, 0, sizeof(ctx->buffer));
}

void cl_sha256_update(cl_sha256_ctx_t *ctx, const uint8_t *data, size_t len) {
    size_t idx = (size_t)((ctx->bitcount >> 3) & 0x3FU);
    ctx->bitcount += (uint64_t)len << 3;

    size_t i = 0;
    if (idx > 0) {
        size_t fill = 64U - idx;
        if (len < fill) {
            memcpy(ctx->buffer + idx, data, len);
            return;
        }
        memcpy(ctx->buffer + idx, data, fill);
        sha256_transform(ctx->state, ctx->buffer);
        i += fill;
    }
    for (; i + 64U <= len; i += 64U) {
        sha256_transform(ctx->state, data + i);
    }
    if (i < len) {
        memcpy(ctx->buffer, data + i, len - i);
    }
}

void cl_sha256_final(cl_sha256_ctx_t *ctx, uint8_t out[CL_HASH_BYTES]) {
    size_t idx = (size_t)((ctx->bitcount >> 3) & 0x3FU);
    ctx->buffer[idx++] = 0x80U;
    if (idx > 56U) {
        memset(ctx->buffer + idx, 0, 64U - idx);
        sha256_transform(ctx->state, ctx->buffer);
        idx = 0;
    }
    memset(ctx->buffer + idx, 0, 56U - idx);
    for (int i = 0; i < 8; ++i) {
        ctx->buffer[56 + i] = (uint8_t)(ctx->bitcount >> (56 - i * 8));
    }
    sha256_transform(ctx->state, ctx->buffer);

    for (int i = 0; i < 8; ++i) {
        out[i * 4]     = (uint8_t)(ctx->state[i] >> 24);
        out[i * 4 + 1] = (uint8_t)(ctx->state[i] >> 16);
        out[i * 4 + 2] = (uint8_t)(ctx->state[i] >> 8);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i]);
    }
}

void cl_sha256(const uint8_t *data, size_t len, uint8_t out[CL_HASH_BYTES]) {
    cl_sha256_ctx_t ctx;
    cl_sha256_init(&ctx);
    if (len > 0) {
        cl_sha256_update(&ctx, data, len);
    }
    cl_sha256_final(&ctx, out);
}

void cl_hmac_sha256(const uint8_t *key, size_t key_len,
                    const uint8_t *msg, size_t msg_len,
                    uint8_t out[CL_HASH_BYTES]) {
    uint8_t k_pad[64];
    uint8_t tk[CL_HASH_BYTES];
    if (key_len > 64U) {
        cl_sha256(key, key_len, tk);
        key = tk;
        key_len = CL_HASH_BYTES;
    }
    memset(k_pad, 0x36U, sizeof(k_pad));
    for (size_t i = 0; i < key_len; ++i) {
        k_pad[i] ^= key[i];
    }

    cl_sha256_ctx_t inner;
    uint8_t inner_hash[CL_HASH_BYTES];
    cl_sha256_init(&inner);
    cl_sha256_update(&inner, k_pad, sizeof(k_pad));
    if (msg_len > 0) {
        cl_sha256_update(&inner, msg, msg_len);
    }
    cl_sha256_final(&inner, inner_hash);

    memset(k_pad, 0x5cU, sizeof(k_pad));
    for (size_t i = 0; i < key_len; ++i) {
        k_pad[i] ^= key[i];
    }

    cl_sha256_ctx_t outer;
    cl_sha256_init(&outer);
    cl_sha256_update(&outer, k_pad, sizeof(k_pad));
    cl_sha256_update(&outer, inner_hash, sizeof(inner_hash));
    cl_sha256_final(&outer, out);
}
