#include "cl_time.h"

#include <limits.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int64_t seconds;
    uint32_t nanoseconds;
    int fail;
} fake_clock_t;

static int fake_clock(void *ctx, int64_t *seconds, uint32_t *nanoseconds) {
    fake_clock_t *clock=(fake_clock_t *)ctx;
    if (!clock || clock->fail) return -1;
    *seconds=clock->seconds;
    *nanoseconds=clock->nanoseconds;
    return 0;
}

static int fail_sign(void *ctx, const cl_term_t *claim, cl_signature_t *out) {
    (void)ctx; (void)claim; (void)out;
    return -1;
}

static int check(int cond, const char *name) {
    if (!cond) {
        fprintf(stderr,"[test_time] FAIL: %s\n",name);
        return 0;
    }
    printf("[test_time] PASS: %s\n",name);
    return 1;
}

int main(void) {
    uint8_t seed[32];
    uint8_t nonce[CL_TIME_NONCE_BYTES];
    memset(seed,0x43,sizeof(seed));
    memset(nonce,0x17,sizeof(nonce));
    cl_local_signer_t signer;
    int ok=check(cl_local_signer_init(&signer,"time_alpha",seed)==0,
                 "initialize test signer");

    fake_clock_t fake={1700000000,123456789,0};
    cl_time_service_t service;
    ok &= check(cl_time_service_init(&service,"time_alpha",
                    cl_default_signer_ops(),&signer,fake_clock,&fake)==CL_TIME_OK,
                "initialize bounded time service");
    ok &= check(cl_time_service_init(&service,"time_beta",
                    cl_default_signer_ops(),&signer,fake_clock,&fake)==
                    CL_TIME_INVALID_ARGUMENT,
                "reject signer/principal identity mismatch");
    (void)cl_time_service_init(&service,"time_alpha",cl_default_signer_ops(),
                               &signer,fake_clock,&fake);
    cl_time_attestation_t attestation;
    ok &= check(cl_time_issue(&service,nonce,&attestation)==CL_TIME_OK,
                "issue signed timestamp for request nonce");
    ok &= check(attestation.unix_seconds==fake.seconds &&
                attestation.nanoseconds==fake.nanoseconds &&
                attestation.sequence==1U &&
                memcmp(attestation.nonce,nonce,sizeof(nonce))==0,
                "response binds clock value, nonce, and first sequence");
    ok &= check(cl_time_verify(&signer.pub,cl_default_signer_ops(),nonce,
                               &attestation)==CL_TIME_OK,
                "verify signed timestamp and matching nonce");
    int64_t system_seconds=0;
    uint32_t system_nanoseconds=0;
    ok &= check(cl_time_system_clock(NULL,&system_seconds,&system_nanoseconds)==0 &&
                system_seconds>0 && system_nanoseconds<1000000000U,
                "read bounded system realtime clock");

    uint8_t other_nonce[CL_TIME_NONCE_BYTES];
    memcpy(other_nonce,nonce,sizeof(nonce)); other_nonce[0]^=1U;
    ok &= check(cl_time_verify(&signer.pub,cl_default_signer_ops(),other_nonce,
                               &attestation)==CL_TIME_VERIFY_ERROR,
                "reject replay under another request nonce");
    cl_time_attestation_t tampered=attestation;
    tampered.unix_seconds++;
    ok &= check(cl_time_verify(&signer.pub,cl_default_signer_ops(),nonce,
                               &tampered)==CL_TIME_VERIFY_ERROR,
                "reject modified timestamp");
    tampered=attestation; tampered.nanoseconds=1000000000U;
    ok &= check(cl_time_verify(&signer.pub,cl_default_signer_ops(),nonce,
                               &tampered)==CL_TIME_INVALID_ARGUMENT,
                "reject out-of-range nanoseconds");
    cl_pubkey_t wrong_key=signer.pub;
    memcpy(wrong_key.principal_name,"time_other",11U);
    ok &= check(cl_time_verify(&wrong_key,cl_default_signer_ops(),nonce,
                               &attestation)==CL_TIME_VERIFY_ERROR,
                "reject key registered to another principal");
    wrong_key=signer.pub; wrong_key.pk_len=sizeof(wrong_key.pk)+1U;
    ok &= check(cl_time_verify(&wrong_key,cl_default_signer_ops(),nonce,
                               &attestation)==CL_TIME_INVALID_ARGUMENT,
                "reject malformed public-key length");

    fake.seconds++;
    ok &= check(cl_time_issue(&service,nonce,&attestation)==CL_TIME_OK &&
                attestation.sequence==2U && attestation.unix_seconds==fake.seconds,
                "advance sequence across successful responses");
    fake.fail=1;
    memset(&attestation,0xa5,sizeof(attestation));
    ok &= check(cl_time_issue(&service,nonce,&attestation)==CL_TIME_CLOCK_ERROR &&
                service.last_sequence==2U && attestation.signature.len==0,
                "clock failure does not issue or consume a sequence");
    fake.fail=0;
    fake.nanoseconds=1000000000U;
    ok &= check(cl_time_issue(&service,nonce,&attestation)==CL_TIME_CLOCK_ERROR &&
                service.last_sequence==2U,
                "reject malformed clock nanoseconds without sequence consumption");
    fake.nanoseconds=123456789U;
    cl_signer_ops_t failing_ops=*cl_default_signer_ops();
    failing_ops.sign_claim=fail_sign;
    cl_time_service_t failing_service;
    ok &= check(cl_time_service_init(&failing_service,"time_alpha",&failing_ops,
                    &signer,fake_clock,&fake)==CL_TIME_OK,
                "initialize service with injected failing signer");
    memset(&attestation,0xa5,sizeof(attestation));
    ok &= check(cl_time_issue(&failing_service,nonce,&attestation)==CL_TIME_SIGN_ERROR &&
                failing_service.last_sequence==0U && attestation.signature.len==0,
                "signing failure does not issue or consume a sequence");
    service.last_sequence=(uint64_t)INT64_MAX;
    ok &= check(cl_time_issue(&service,nonce,&attestation)==CL_TIME_SEQUENCE_EXHAUSTED,
                "reject sequence values not representable in signed proof terms");

    char too_long[CL_TIME_PRINCIPAL_BYTES+1U];
    memset(too_long,'x',sizeof(too_long)); too_long[sizeof(too_long)-1U]='\0';
    ok &= check(cl_time_service_init(&service,too_long,cl_default_signer_ops(),
                    &signer,fake_clock,&fake)==CL_TIME_INVALID_ARGUMENT,
                "reject overlong principal without truncation");
    return ok?0:1;
}
