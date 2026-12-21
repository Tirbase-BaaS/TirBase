# Design Note — C ABI for Firmware Integration (UNVERIFIED DRAFT)

Status: design note only. No code. This note proposes a C-compatible interface
so firmware written in C or C++ can call the TirBase verifier and guard client.

## Context

TirBase core is Rust and AGPL-3.0-only. Firmware teams often write in C or C++.
A C ABI lets those teams call the verifier and the guard client without linking
Rust crates directly. The ABI must be safe across the language boundary: no
panics, clear ownership, stable error codes, and a versioning scheme.

## Ownership and lifetimes

- Rust owns all objects created by the ABI. C holds only opaque pointers.
- Every object created by a `tirbase_*_new` function must be released by the
  matching `tirbase_*_free` function. No other free function may be used.
- Input strings and buffers are borrowed for the duration of the call. The
  caller keeps ownership. Rust copies what it needs.
- Output strings and buffers are allocated by Rust and returned to the caller.
  The caller must release them with `tirbase_string_free` or
  `tirbase_buffer_free`. Rust does not reclaim them after the call returns.
- Null pointers are rejected with an error code. Rust never dereferences a null
  pointer from C.
- Objects are not thread-safe unless stated. See "Thread safety".

## Error codes

All functions return a signed 32-bit integer. Zero means success. Non-zero
means an error. The caller can read the last error message with
`tirbase_last_error_message()`.

| Code | Name | Meaning |
| --- | --- | --- |
| 0 | OK | Success |
| 1 | INVALID_ARGUMENT | A null or invalid pointer or argument |
| 2 | OUT_OF_MEMORY | Allocation failed |
| 3 | NOT_INITIALIZED | The handle is not initialised |
| 4 | VERSION_MISMATCH | ABI version mismatch |
| 5 | SERIALIZATION | Encode or decode failed |
| 6 | TIMEOUT | Operation exceeded the deadline |
| 7 | UNAUTHORIZED | Permit or role check failed |
| 8 | UNKNOWN | Result is Unknown, not Complete |
| 9 | INTERNAL | Unexpected internal error |

No panic crosses the boundary. Rust catches panics at the FFI boundary and
returns `INTERNAL`.

## Thread safety

- A handle is not thread-safe by default. One thread owns it at a time.
- Functions marked `thread_safe` may be called from any thread. These are read
  only and take an immutable handle.
- Mutable operations require exclusive access. The caller must serialise them.
- The ABI provides no locks. Locking is the caller's job.
- Callbacks from C into Rust are not supported in the first version.

## Versioning

- The ABI has a major and minor version. The header file defines
  `TIRBASE_ABI_VERSION_MAJOR` and `TIRBASE_ABI_VERSION_MINOR`.
- `tirbase_abi_version()` returns the runtime version. The caller must check it
  before use. A mismatch returns `VERSION_MISMATCH`.
- Breaking changes bump the major version. Additive changes bump the minor
  version.
- Deprecated functions stay for one major version, then are removed.
- The ABI is not part of the AGPL core's public Rust API. It is a separate
  boundary.

## Function list (proposed)

### Version and errors

- `int32_t tirbase_abi_version(void);`
- `const char *tirbase_last_error_message(void);`

### Verifier

- `tirbase_verifier_t *tirbase_verifier_new(const char *config_json, size_t config_len);`
- `void tirbase_verifier_free(tirbase_verifier_t *v);`
- `int32_t tirbase_verifier_verify(tirbase_verifier_t *v, const uint8_t *frame, size_t frame_len, tirbase_result_t *out);`

### Guard client

- `tirbase_guard_client_t *tirbase_guard_client_new(const char *endpoint, size_t endpoint_len);`
- `void tirbase_guard_client_free(tirbase_guard_client_t *g);`
- `int32_t tirbase_guard_client_authorize(tirbase_guard_client_t *g, const uint8_t *command, size_t command_len, tirbase_permit_t *out);`
- `int32_t tirbase_guard_client_audit(tirbase_guard_client_t *g, const uint8_t *record, size_t record_len);`

### Memory helpers

- `void tirbase_string_free(char *s);`
- `void tirbase_buffer_free(tirbase_buffer_t *b);`

### Types

- `tirbase_verifier_t`, `tirbase_guard_client_t`: opaque handles.
- `tirbase_result_t`: struct with `int32_t status`, `char *detail`.
- `tirbase_permit_t`: struct with `uint8_t entry_id[16]`, `int32_t allowed`.
- `tirbase_buffer_t`: struct with `uint8_t *data`, `size_t len`.

## Unsupported in the first version

- Callbacks from C into Rust.
- Async operations.
- Direct access to Rust types.
- Thread-safe handles by default.

## Notes

- The ABI must not expose AGPL-licensed implementation details beyond the
  boundary. Linking rules follow the licence of the shipped artefact.
- All protocol details remain UNVERIFIED until checked against the standards.
