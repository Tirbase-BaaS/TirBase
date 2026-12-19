#include <stdio.h>
#include <stdlib.h>

#include "tirbase_ffi.h"

static int bounded_setpoint(int raw) {
    if (raw < 0) return 0;
    if (raw > 100) return 100;
    return raw;
}

int main(void) {
    unsigned char frame[16];
    for (int i = 0; i < 16; i++) frame[i] = (unsigned char)(i + 1);

    TirbaseVerifier *verifier = tirbase_verifier_new((const unsigned char *)"{\"min\":0,\"max\":100}", 18);
    if (!verifier) {
        fprintf(stderr, "verifier_new failed\n");
        return 1;
    }

    TirbaseResult result = {0, NULL};
    int rc = tirbase_verifier_verify(verifier, frame, sizeof(frame), &result);
    if (rc != 0 || result.status != 0) {
        fprintf(stderr, "verify failed (rc=%d status=%d)\n", rc, result.status);
        tirbase_verifier_free(verifier);
        return 1;
    }
    tirbase_verifier_free(verifier);

    TirbaseGuardClient *guard = tirbase_guard_client_new((const unsigned char *)"local", 5);
    if (!guard) {
        fprintf(stderr, "guard_client_new failed\n");
        return 1;
    }

    TirbasePermit permit = {0};
    rc = tirbase_guard_client_authorize(guard, frame, sizeof(frame), &permit);
    if (rc != 0 || !permit.allowed) {
        fprintf(stderr, "authorize failed (rc=%d allowed=%d)\n", rc, permit.allowed);
        tirbase_guard_client_free(guard);
        return 1;
    }

    rc = tirbase_guard_client_audit(guard, frame, sizeof(frame));
    if (rc != 0) {
        fprintf(stderr, "audit failed (rc=%d)\n", rc);
        tirbase_guard_client_free(guard);
        return 1;
    }
    tirbase_guard_client_free(guard);

    int raw_setpoint = 150; /* example requested value */
    int applied = bounded_setpoint(raw_setpoint);
    printf("verified and authorized; applied setpoint=%d (raw=%d)\n", applied, raw_setpoint);
    return 0;
}
