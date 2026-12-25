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

static int valid_principal(const uint8_t *name, size_t len) {
    if (len == 0U || len > 63U) return 0;
    for (size_t i = 0; i < len; ++i) {
        uint8_t c = name[i];
        if (!((c >= (uint8_t)'a' && c <= (uint8_t)'z') ||
              (c >= (uint8_t)'A' && c <= (uint8_t)'Z') ||
              (c >= (uint8_t)'0' && c <= (uint8_t)'9') || c == (uint8_t)'.' ||
              c == (uint8_t)'_' || c == (uint8_t)'-')) return 0;
    }
    return 1;
}

cl_envelope_status_t cl_envelope_validate_bindings(
    const uint8_t *bytes, size_t len, cl_envelope_view_t *out_view) {
    cl_envelope_view_t local;
    cl_envelope_view_t *view = out_view ? out_view : &local;
    cl_envelope_status_t st = cl_envelope_validate(bytes, len, view);
    if (st != CL_ENVELOPE_OK) return st;
    const cl_envelope_record_view_t *statement = &view->records[0];
    if (statement->payload_len < 101U ||
        read_u32(statement->payload + 96U) != statement->payload_len - 100U)
        return CL_ENVELOPE_MALFORMED;
    const cl_envelope_record_view_t *binding = &view->records[1];
    if (binding->payload_len < 130U) return CL_ENVELOPE_MALFORMED;
    size_t principal_len = binding->payload[32U];
    if (principal_len > (size_t)binding->payload_len - 129U ||
        binding->payload_len != 129U + principal_len ||
        !valid_principal(binding->payload + 33U, principal_len))
        return CL_ENVELOPE_MALFORMED;
    return CL_ENVELOPE_OK;
}
