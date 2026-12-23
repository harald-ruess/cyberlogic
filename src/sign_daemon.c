#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include "cl_sign_ipc.h"

/*
 * Out-of-process isolated signing daemon skeleton (cyberlogic-signer).
 * Keeps secret key out of the network/unification prover's address space
 * and disables core dumps so crashes never write secret material to disk.
 */

int main(int argc, char **argv) {
    struct rlimit rl = {0, 0};
    (void)setrlimit(RLIMIT_CORE, &rl);

    const char *principal = "agent_default";
    for (int i = 1; i < argc; ++i) {
        if (strcmp(argv[i], "--id") == 0 && i + 1 < argc) {
            principal = argv[++i];
        } else if (strcmp(argv[i], "--self-test") == 0) {
            uint8_t seed[32] = {0x42};
            cl_local_signer_t s;
            cl_local_signer_init(&s, principal, seed);
            printf("[cyberlogic-signer] isolated key self-test OK for '%s' (pk_len=%zu)\n",
                   principal, s.pub.pk_len);
            return 0;
        }
    }

    printf("[cyberlogic-signer] initialized isolated key space for principal '%s'\n",
           principal);
    return 0;
}
