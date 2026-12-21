# tirbase-oidc

Apache-2.0 OIDC verifier adapter for TirBase operator identity.

## Offline and unreachable IdP behavior

- The verifier always performs discovery and JWKS fetch over HTTP.
- If the IdP is unreachable, discovery or JWKS fetch fails and verification fails closed.
- There is no silent fallback to cached keys beyond the configured cache TTL.
- Cached JWKS is used only while it is younger than `jwks_cache_ttl_secs`.
- After the cache expires, a refresh is attempted; if the IdP is unreachable, verification fails.
- Cached keys are not used to admit tokens once the cache has expired.
- Nonce, issuer, audience, expiry (`exp`), and not-before (`nbf`) checks are always applied.
