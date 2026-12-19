#include <stdarg.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>

#define TIRBASE_ABI_VERSION_MAJOR 0

#define TIRBASE_ABI_VERSION_MINOR 1

#define OK 0

#define INVALID_ARGUMENT 1

#define OUT_OF_MEMORY 2

#define NOT_INITIALIZED 3

#define VERSION_MISMATCH 4

#define SERIALIZATION 5

#define TIMEOUT 6

#define UNAUTHORIZED 7

#define UNKNOWN 8

#define INTERNAL 9

typedef struct TirbaseVerifier {
  uint8_t _private[0];
} TirbaseVerifier;

typedef struct TirbaseResult {
  int32_t status;
  char *detail;
} TirbaseResult;

typedef struct TirbaseGuardClient {
  uint8_t _private[0];
} TirbaseGuardClient;

typedef struct TirbasePermit {
  uint8_t entry_id[16];
  int32_t allowed;
} TirbasePermit;

typedef struct TirbaseBuffer {
  uint8_t *data;
  uintptr_t len;
} TirbaseBuffer;

int32_t tirbase_abi_version(void);

const char *tirbase_last_error_message(void);

struct TirbaseVerifier *tirbase_verifier_new(const uint8_t *config_json, uintptr_t config_len);

void tirbase_verifier_free(struct TirbaseVerifier *v);

int32_t tirbase_verifier_verify(struct TirbaseVerifier *v,
                                const uint8_t *frame,
                                uintptr_t frame_len,
                                struct TirbaseResult *out);

struct TirbaseGuardClient *tirbase_guard_client_new(const uint8_t *endpoint,
                                                    uintptr_t endpoint_len);

void tirbase_guard_client_free(struct TirbaseGuardClient *g);

int32_t tirbase_guard_client_authorize(struct TirbaseGuardClient *g,
                                       const uint8_t *command,
                                       uintptr_t command_len,
                                       struct TirbasePermit *out);

int32_t tirbase_guard_client_audit(struct TirbaseGuardClient *g,
                                   const uint8_t *record,
                                   uintptr_t record_len);

void tirbase_string_free(char *s);

void tirbase_buffer_free(struct TirbaseBuffer *b);
