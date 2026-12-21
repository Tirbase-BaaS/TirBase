// SPDX-License-Identifier: Apache-2.0

//! OIDC configuration.

use serde::{Deserialize, Serialize};

use crate::error::OidcError;

/// OIDC verifier configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OidcConfig {
    /// Issuer URL (https). Discovery is fetched from `{issuer}/.well-known/openid-configuration`.
    pub issuer: String,
    /// Expected audience (aud claim).
    pub audience: String,
    /// JWKS cache TTL in seconds.
    #[serde(default = "default_ttl")]
    pub jwks_cache_ttl_secs: u64,
    /// Allow http for loopback issuers (development only).
    #[serde(default)]
    pub allow_insecure_loopback: bool,
    /// Optional expected nonce. If set, token must carry matching nonce.
    #[serde(default)]
    pub expected_nonce: Option<String>,
}

fn default_ttl() -> u64 {
    300
}

impl OidcConfig {
    /// Validate configuration.
    pub fn validate(&self) -> Result<(), OidcError> {
        use crate::error::OidcError;
        if self.issuer.trim().is_empty() {
            return Err(OidcError::new("issuer must not be empty"));
        }
        if !self.issuer.starts_with("https://")
            && !(self.allow_insecure_loopback
                && (self.issuer.starts_with("http://127.0.0.1")
                    || self.issuer.starts_with("http://localhost")))
        {
            return Err(OidcError::new(
                "issuer must use https (or loopback http with opt-in)",
            ));
        }
        if self.audience.trim().is_empty() {
            return Err(OidcError::new("audience must not be empty"));
        }
        if self.jwks_cache_ttl_secs == 0 {
            return Err(OidcError::new("jwks_cache_ttl_secs must be > 0"));
        }
        Ok(())
    }
}
