#include "cl_envelope.h"

#include <stdio.h>
#include <string.h>

static void write_u16(uint8_t *p, uint16_t n) {
    p[0] = (uint8_t)(n >> 8);
    p[1] = (uint8_t)n;
}

static void write_u32(uint8_t *p, uint32_t n) {
    p[0] = (uint8_t)(n >> 24);
    p[1] = (uint8_t)(n >> 16);
    p[2] = (uint8_t)(n >> 8);
    p[3] = (uint8_t)n;
}

static size_t make_valid(uint8_t *buf, size_t cap) {
    const uint32_t payload_lens[CL_ENVELOPE_RECORD_COUNT] = {101U, 130U, 4U, 4U, 1U};
    size_t body_len = 0U;
    for (size_t i = 0; i < CL_ENVELOPE_RECORD_COUNT; ++i)
        body_len += CL_ENVELOPE_RECORD_HEADER_BYTES + payload_lens[i];
    const size_t total = CL_ENVELOPE_HEADER_BYTES + body_len;
    if (cap < total) return 0U;
    memset(buf, 0, total);
    memcpy(buf, "CLPF", 4U);
    write_u16(buf + 4U, 1U);
    write_u32(buf + 8U, (uint32_t)body_len);
    size_t off = CL_ENVELOPE_HEADER_BYTES;
    for (uint16_t tag = 1U; tag <= CL_ENVELOPE_RECORD_COUNT; ++tag) {
        uint32_t payload_len = payload_lens[tag - 1U];
        write_u16(buf + off, tag);
        write_u32(buf + off + 4U, payload_len);
        uint8_t *payload = buf + off + CL_ENVELOPE_RECORD_HEADER_BYTES;
        if (tag == 1U) {
            write_u32(payload + 96U, 1U);
        } else if (tag == 2U) {
            payload[32U] = 1U;
            payload[33U] = (uint8_t)'a';
        } else if (tag == 5U) {
            payload[0] = (uint8_t)tag;
        }
        off += CL_ENVELOPE_RECORD_HEADER_BYTES + payload_len;
    }
    return total;
}

static int check(int yes, const char *name) {
    if (!yes) {
        (void)fprintf(stderr, "[test_envelope] FAIL: %s\n", name);
        return 0;
    }
    (void)printf("[test_envelope] PASS: %s\n", name);
    return 1;
}

int main(void) {
    uint8_t bytes[512];
    size_t len = make_valid(bytes, sizeof(bytes));
    cl_envelope_view_t view;
    int ok = 1;
    ok &= check(len != 0U && cl_envelope_validate(bytes, len, &view) ==
                CL_ENVELOPE_OK && view.version == 1U &&
                view.records[4].tag == 5U && view.records[4].payload[0] == 5U,
                "accept canonical envelope and expose bounded record views");
    ok &= check(cl_envelope_validate_bindings(bytes, len, &view) ==
                CL_ENVELOPE_OK,
                "accept exact statement and request-binding layouts");

    int prefixes_rejected = len != 0U;
    for (size_t n = 0; n < len; ++n) {
        if (cl_envelope_validate(bytes, n, &view) != CL_ENVELOPE_MALFORMED) {
            prefixes_rejected = 0;
            break;
        }
    }
    ok &= check(prefixes_rejected, "reject every strict prefix of a valid envelope");

    int byte_mutations_safe = 1;
    for (size_t i = 0; i < len; ++i) {
        uint8_t mutated[sizeof(bytes)];
        memcpy(mutated, bytes, len);
        mutated[i] ^= 0x80U;
        cl_envelope_status_t mutated_status =
            cl_envelope_validate(mutated, len, &view);
        if (mutated_status > CL_ENVELOPE_UNSUPPORTED) {
            byte_mutations_safe = 0;
            break;
        }
    }
    ok &= check(byte_mutations_safe, "bound-check single-byte header and record mutations");

    uint8_t saved = bytes[0];
    bytes[0] = (uint8_t)'X';
    ok &= check(cl_envelope_validate(bytes, len, &view) == CL_ENVELOPE_MALFORMED,
                "reject wrong magic");
    bytes[0] = saved;

    write_u32(bytes + CL_ENVELOPE_HEADER_BYTES + CL_ENVELOPE_RECORD_HEADER_BYTES +
              96U, 2U);
    ok &= check(cl_envelope_validate_bindings(bytes, len, &view) ==
                CL_ENVELOPE_MALFORMED,
                "reject statement conclusion length mismatch");
    write_u32(bytes + CL_ENVELOPE_HEADER_BYTES + CL_ENVELOPE_RECORD_HEADER_BYTES +
              96U, 1U);

    size_t binding_name = CL_ENVELOPE_HEADER_BYTES +
                          CL_ENVELOPE_RECORD_HEADER_BYTES + 101U +
                          CL_ENVELOPE_RECORD_HEADER_BYTES + 33U;
    bytes[binding_name] = (uint8_t)'?';
    ok &= check(cl_envelope_validate_bindings(bytes, len, &view) ==
                CL_ENVELOPE_MALFORMED,
                "reject malformed principal identifier");
    bytes[binding_name] = (uint8_t)'a';

    write_u16(bytes + 4U, 2U);
    ok &= check(cl_envelope_validate(bytes, len, &view) == CL_ENVELOPE_UNSUPPORTED,
                "reject unsupported version distinctly");
    write_u16(bytes + 4U, 1U);

    write_u16(bytes + 6U, 1U);
    ok &= check(cl_envelope_validate(bytes, len, &view) == CL_ENVELOPE_MALFORMED,
                "reject nonzero envelope flags");
    write_u16(bytes + 6U, 0U);

    ok &= check(cl_envelope_validate(bytes, len - 1U, &view) ==
                CL_ENVELOPE_MALFORMED,
                "reject truncated envelope");
    ok &= check(cl_envelope_validate(bytes, len + 1U, &view) ==
                CL_ENVELOPE_MALFORMED,
                "reject trailing bytes");

    write_u16(bytes + CL_ENVELOPE_HEADER_BYTES, 2U);
    ok &= check(cl_envelope_validate(bytes, len, &view) == CL_ENVELOPE_MALFORMED,
                "reject reordered or duplicate records");
    write_u16(bytes + CL_ENVELOPE_HEADER_BYTES, 1U);

    write_u16(bytes + CL_ENVELOPE_HEADER_BYTES + 2U, 1U);
    ok &= check(cl_envelope_validate(bytes, len, &view) == CL_ENVELOPE_MALFORMED,
                "reject nonzero record flags");
    write_u16(bytes + CL_ENVELOPE_HEADER_BYTES + 2U, 0U);

    write_u32(bytes + CL_ENVELOPE_HEADER_BYTES + 4U, UINT32_MAX);
    ok &= check(cl_envelope_validate(bytes, len, &view) == CL_ENVELOPE_MALFORMED,
                "reject record length beyond remaining input");
    write_u32(bytes + CL_ENVELOPE_HEADER_BYTES + 4U, 1U);

    write_u32(bytes + 8U, CL_ENVELOPE_MAX_BODY_BYTES + 1U);
    ok &= check(cl_envelope_validate(bytes, len, &view) == CL_ENVELOPE_LIMIT,
                "reject oversized body before record traversal");

    ok &= check(cl_envelope_validate(NULL, len, &view) ==
                CL_ENVELOPE_INVALID_ARGUMENT &&
                cl_envelope_validate(bytes, len, NULL) == CL_ENVELOPE_INVALID_ARGUMENT,
                "reject null API arguments");
    return ok ? 0 : 1;
}
