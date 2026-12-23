#include "cl_net.h"
#include "cl_sha256.h"
#include <stdio.h>

void cl_bloom_add(uint8_t bloom[CL_BLOOM_BYTES], const char *pred, uint16_t arity) {
    uint8_t buf[128];
    int n = snprintf((char *)buf, sizeof(buf), "%s/%u", pred, (unsigned)arity);
    if (n <= 0) return;
    uint8_t h[CL_HASH_BYTES];
    cl_sha256(buf, (size_t)n, h);
    for (int k = 0; k < 3; ++k) {
        uint8_t bit = h[k];
        bloom[bit >> 3] |= (uint8_t)(1U << (bit & 7U));
    }
}

bool cl_bloom_may_contain(const uint8_t bloom[CL_BLOOM_BYTES],
                          const char *pred, uint16_t arity) {
    uint8_t buf[128];
    int n = snprintf((char *)buf, sizeof(buf), "%s/%u", pred, (unsigned)arity);
    if (n <= 0) return false;
    uint8_t h[CL_HASH_BYTES];
    cl_sha256(buf, (size_t)n, h);
    for (int k = 0; k < 3; ++k) {
        uint8_t bit = h[k];
        if ((bloom[bit >> 3] & (uint8_t)(1U << (bit & 7U))) == 0) {
            return false;
        }
    }
    return true;
}
