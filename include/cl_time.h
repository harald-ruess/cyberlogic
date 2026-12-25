#ifndef CL_TIME_H
#define CL_TIME_H

#include <stddef.h>
#include <stdint.h>
#include "cl_sign_ipc.h"

#define CL_TIME_NONCE_BYTES 32U
#define CL_TIME_PRINCIPAL_BYTES 64U

typedef struct cl_time_attestation {
    char principal[CL_TIME_PRINCIPAL_BYTES];
    uint8_t nonce[CL_TIME_NONCE_BYTES];
    int64_t unix_seconds;
    uint32_t nanoseconds;
    uint64_t sequence;
    cl_signature_t signature;
} cl_time_attestation_t;

typedef int (*cl_time_clock_fn)(void *ctx, int64_t *seconds,
                                uint32_t *nanoseconds);

typedef struct cl_time_service {
    char principal[CL_TIME_PRINCIPAL_BYTES];
    uint64_t last_sequence;
    const cl_signer_ops_t *signer_ops;
    void *signer_ctx;
    cl_time_clock_fn clock_now;
    void *clock_ctx;
} cl_time_service_t;

typedef enum cl_time_status {
    CL_TIME_OK = 0,
    CL_TIME_INVALID_ARGUMENT = 1,
    CL_TIME_CLOCK_ERROR = 2,
    CL_TIME_SIGN_ERROR = 3,
    CL_TIME_VERIFY_ERROR = 4,
    CL_TIME_SEQUENCE_EXHAUSTED = 5
} cl_time_status_t;

/* Initialize one serialized time service. Callers sharing a service across
   threads must serialize issue calls to preserve sequence ordering. */
cl_time_status_t cl_time_service_init(cl_time_service_t *service,
                                      const char *principal,
                                      const cl_signer_ops_t *signer_ops,
                                      void *signer_ctx,
                                      cl_time_clock_fn clock_now,
                                      void *clock_ctx);

cl_time_status_t cl_time_issue(cl_time_service_t *service,
                               const uint8_t nonce[CL_TIME_NONCE_BYTES],
                               cl_time_attestation_t *out);

/* Verify signature and exact request nonce. Freshness and replay-window policy
   remain the caller's responsibility; nonce tracking is per request origin. */
cl_time_status_t cl_time_verify(const cl_pubkey_t *public_key,
                                const cl_signer_ops_t *signer_ops,
                                const uint8_t expected_nonce[CL_TIME_NONCE_BYTES],
                                const cl_time_attestation_t *attestation);

/* System wall clock adapter, based on CLOCK_REALTIME. */
int cl_time_system_clock(void *ctx, int64_t *seconds, uint32_t *nanoseconds);

#endif
