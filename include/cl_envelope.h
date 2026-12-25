#ifndef CL_ENVELOPE_H
#define CL_ENVELOPE_H

#include <stddef.h>
#include <stdint.h>

#define CL_ENVELOPE_HEADER_BYTES 12U
#define CL_ENVELOPE_RECORD_HEADER_BYTES 8U
#define CL_ENVELOPE_RECORD_COUNT 5U
#define CL_ENVELOPE_MAX_BODY_BYTES (16U * 1024U * 1024U)

typedef enum {
    CL_ENVELOPE_OK = 0,
    CL_ENVELOPE_INVALID_ARGUMENT = 1,
    CL_ENVELOPE_MALFORMED = 2,
    CL_ENVELOPE_LIMIT = 3,
    CL_ENVELOPE_UNSUPPORTED = 4
} cl_envelope_status_t;

typedef struct {
    uint16_t tag;
    const uint8_t *payload;
    uint32_t payload_len;
} cl_envelope_record_view_t;

/* Views refer to the input buffer and remain valid only while it does. */
typedef struct {
    uint16_t version;
    uint32_t body_len;
    cl_envelope_record_view_t records[CL_ENVELOPE_RECORD_COUNT];
} cl_envelope_view_t;

/* Validate the canonical v1 outer envelope and exact record order/bounds. */
cl_envelope_status_t cl_envelope_validate(const uint8_t *bytes, size_t len,
                                           cl_envelope_view_t *out_view);

/* Also validate the fixed Statement and RequestBinding payload layouts. */
cl_envelope_status_t cl_envelope_validate_bindings(
    const uint8_t *bytes, size_t len, cl_envelope_view_t *out_view);

#endif
