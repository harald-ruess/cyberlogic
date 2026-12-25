#include "cl_envelope.h"

#include <string.h>

static uint16_t read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | (uint16_t)p[1]);
}

static uint32_t read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8) | (uint32_t)p[3];
}

cl_envelope_status_t cl_envelope_validate(const uint8_t *bytes, size_t len,
                                           cl_envelope_view_t *out_view) {
    if (!bytes || !out_view) return CL_ENVELOPE_INVALID_ARGUMENT;
    memset(out_view, 0, sizeof(*out_view));
    if (len < CL_ENVELOPE_HEADER_BYTES) return CL_ENVELOPE_MALFORMED;
    if (memcmp(bytes, "CLPF", 4U) != 0) return CL_ENVELOPE_MALFORMED;

    uint16_t version = read_u16(bytes + 4U);
    uint16_t flags = read_u16(bytes + 6U);
    uint32_t body_len = read_u32(bytes + 8U);
    if (version != 1U) return CL_ENVELOPE_UNSUPPORTED;
    if (flags != 0U) return CL_ENVELOPE_MALFORMED;
    if (body_len > CL_ENVELOPE_MAX_BODY_BYTES) return CL_ENVELOPE_LIMIT;
    if ((size_t)body_len != len - CL_ENVELOPE_HEADER_BYTES)
        return CL_ENVELOPE_MALFORMED;

    size_t offset = CL_ENVELOPE_HEADER_BYTES;
    for (size_t i = 0; i < CL_ENVELOPE_RECORD_COUNT; ++i) {
        if (len - offset < CL_ENVELOPE_RECORD_HEADER_BYTES)
            return CL_ENVELOPE_MALFORMED;
        const uint8_t *header = bytes + offset;
        uint16_t tag = read_u16(header);
        uint16_t record_flags = read_u16(header + 2U);
        uint32_t payload_len = read_u32(header + 4U);
        if (tag != (uint16_t)(i + 1U) || record_flags != 0U)
            return CL_ENVELOPE_MALFORMED;
        offset += CL_ENVELOPE_RECORD_HEADER_BYTES;
        if (payload_len == 0U || (size_t)payload_len > len - offset)
            return CL_ENVELOPE_MALFORMED;
        out_view->records[i].tag = tag;
        out_view->records[i].payload = bytes + offset;
        out_view->records[i].payload_len = payload_len;
        offset += (size_t)payload_len;
    }
    if (offset != len) return CL_ENVELOPE_MALFORMED;
    out_view->version = version;
    out_view->body_len = body_len;
    return CL_ENVELOPE_OK;
}
