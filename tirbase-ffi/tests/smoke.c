#include <stdio.h>
#include <stdlib.h>
#include "tirbase_ffi.h"

int main(void) {
    if (tirbase_abi_version() == 0) {
        fprintf(stderr, "bad abi version\n");
        return 1;
    }
    TirbaseVerifier *v = tirbase_verifier_new(NULL, 0);
    if (!v) {
        fprintf(stderr, "verifier_new failed\n");
        return 1;
    }
    TirbaseResult res = {0, NULL};
    int rc = tirbase_verifier_verify(v, NULL, 0, &res);
    if (rc != 0 || res.status != 0) {
        fprintf(stderr, "verify failed\n");
        tirbase_verifier_free(v);
        return 1;
    }
    tirbase_verifier_free(v);

    TirbaseGuardClient *g = tirbase_guard_client_new((const unsigned char *)"localhost", 9);
    if (!g) {
        fprintf(stderr, "guard_client_new failed\n");
        return 1;
    }
    TirbasePermit permit = {0};
    rc = tirbase_guard_client_authorize(g, NULL, 0, &permit);
    if (rc != 0 || !permit.allowed) {
        fprintf(stderr, "authorize failed\n");
        tirbase_guard_client_free(g);
        return 1;
    }
    rc = tirbase_guard_client_audit(g, NULL, 0);
    if (rc != 0) {
        fprintf(stderr, "audit failed\n");
        tirbase_guard_client_free(g);
        return 1;
    }
    tirbase_guard_client_free(g);
    printf("smoke ok\n");
    return 0;
}
