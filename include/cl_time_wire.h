#ifndef CL_TIME_WIRE_H
#define CL_TIME_WIRE_H

#include "cl_time.h"

#define CL_TIME_WIRE_VERSION 1U
#define CL_TIME_REQUEST_BODY_BYTES 37U
#define CL_TIME_RESPONSE_FIXED_BYTES 91U
#define CL_TIME_RESPONSE_MAX_BYTES (CL_TIME_RESPONSE_FIXED_BYTES + CL_MLDSA65_SIG_BYTES)

/* One framed request/response per already-connected TCP socket. A frame is
   uint32 BE body length followed by the exact body bytes. */
cl_time_status_t cl_time_wire_serve_once(int fd, cl_time_service_t *service,
                                         uint32_t timeout_ms);
cl_time_status_t cl_time_wire_request_once(int fd,
                                           const uint8_t nonce[CL_TIME_NONCE_BYTES],
                                           cl_time_attestation_t *out,
                                           uint32_t timeout_ms);

#endif
