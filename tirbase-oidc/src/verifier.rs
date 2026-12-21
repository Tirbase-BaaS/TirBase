// SPDX-License-Identifier: Apache-2.0

//! OIDC verifier.

use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use ring::signature;

use crate::config::OidcConfig;
use crate::error::OidcError;
use crate::jwk::{Jwk, Jwks};

/// Verified OIDC claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcClaims {
    /// Issuer.
    pub issuer: String,
    /// Subject.
    pub subject: String,
    /// Audience.
    pub audience: Option<String>,
}

/// OIDC verifier.
pub struct OidcVerifier {
    config: OidcConfig,
    http: reqwest::blocking::Client,
    cache: Mutex<Cache>,
}

struct Cache {
    jwks_uri: Option<String>,
    jwks: Option<Jwks>,
    fetched_at: i64,
}

impl OidcVerifier {
    /// Create a verifier.
    pub fn new(config: OidcConfig) -> Result<Self, OidcError> {
        config.validate()?;
        Ok(Self {
            config,
            http: reqwest::blocking::Client::builder()
                .timeout(std::time::Duration::from_secs(10))
                .build()
                .map_err(|e| OidcError::new(format!("http client: {e}")))?,
            cache: Mutex::new(Cache {
                jwks_uri: None,
                jwks: None,
                fetched_at: 0,
            }),
        })
    }

    /// Verify a token.
    pub fn verify(&self, token: &str, now_secs: i64) -> Result<OidcClaims, OidcError> {
        let parts: Vec<&str> = token.split('.').collect();
        if parts.len() != 3 {
            return Err(OidcError::new("malformed jwt: expected 3 parts"));
        }
        let header_bytes = b64url_decode(parts[0])?;
        let payload_bytes = b64url_decode(parts[1])?;
        let sig_bytes = b64url_decode(parts[2])?;

        let header: serde_json::Value = serde_json::from_slice(&header_bytes)
            .map_err(|e| OidcError::new(format!("header: {e}")))?;
        let claims: serde_json::Value = serde_json::from_slice(&payload_bytes)
            .map_err(|e| OidcError::new(format!("claims: {e}")))?;

        let alg = header.get("alg").and_then(|v| v.as_str()).unwrap_or("");
        if alg != "RS256" {
            return Err(OidcError::new(format!("unsupported alg {alg}")));
        }

        let kid = header.get("kid").and_then(|v| v.as_str());

        // Get JWKS, refreshing if needed.
        let mut jwks = self.get_jwks(now_secs, false)?;
        let mut key = find_key(&jwks, kid);
        if key.is_none() && kid.is_some() {
            jwks = self.get_jwks(now_secs, true)?;
            key = find_key(&jwks, kid);
        }
        let jwk = key.ok_or_else(|| OidcError::new("no matching jwk"))?;

        let n = b64url_decode(
            jwk.n
                .as_deref()
                .ok_or_else(|| OidcError::new("missing n"))?,
        )?;
        let e = b64url_decode(
            jwk.e
                .as_deref()
                .ok_or_else(|| OidcError::new("missing e"))?,
        )?;
        let components = signature::RsaPublicKeyComponents { n: &n, e: &e };
        let signed_input = format!("{}.{}", parts[0], parts[1]);
        components
            .verify(
                &signature::RSA_PKCS1_2048_8192_SHA256,
                signed_input.as_bytes(),
                &sig_bytes,
            )
            .map_err(|_| OidcError::new("signature verification failed"))?;

        // Validate claims.
        let iss = claims
            .get("iss")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OidcError::new("missing iss"))?;
        if iss != self.config.issuer {
            return Err(OidcError::new("issuer mismatch"));
        }
        let sub = claims
            .get("sub")
            .and_then(|v| v.as_str())
            .ok_or_else(|| OidcError::new("missing sub"))?;

        let aud_ok = match claims.get("aud") {
            Some(serde_json::Value::String(s)) => s == &self.config.audience,
            Some(serde_json::Value::Array(arr)) => arr
                .iter()
                .any(|v| v.as_str() == Some(self.config.audience.as_str())),
            _ => false,
        };
        if !aud_ok {
            return Err(OidcError::new("audience mismatch"));
        }

        let exp = claims
            .get("exp")
            .and_then(|v| v.as_i64())
            .ok_or_else(|| OidcError::new("missing exp"))?;
        if now_secs >= exp {
            return Err(OidcError::new("token expired"));
        }
        if let Some(nbf) = claims.get("nbf").and_then(|v| v.as_i64()) {
            if now_secs < nbf {
                return Err(OidcError::new("token not yet valid"));
            }
        }
        if let Some(expected) = &self.config.expected_nonce {
            let nonce = claims.get("nonce").and_then(|v| v.as_str()).unwrap_or("");
            if nonce != expected {
                return Err(OidcError::new("nonce mismatch"));
            }
        }

        Ok(OidcClaims {
            issuer: iss.to_string(),
            subject: sub.to_string(),
            audience: Some(self.config.audience.clone()),
        })
    }

    fn get_jwks(&self, now_secs: i64, force: bool) -> Result<Jwks, OidcError> {
        // Cache check.
        {
            let cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if !force
                && cache.jwks.is_some()
                && now_secs.saturating_sub(cache.fetched_at)
                    < self.config.jwks_cache_ttl_secs as i64
            {
                return Ok(cache.jwks.clone().unwrap());
            }
        }

        // Fetch discovery if needed.
        let jwks_uri = {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            if force || cache.jwks_uri.is_none() {
                let url = format!(
                    "{}/.well-known/openid-configuration",
                    self.config.issuer.trim_end_matches('/')
                );
                let resp = self
                    .http
                    .get(&url)
                    .send()
                    .map_err(|e| OidcError::new(format!("discovery request failed: {e}")))?;
                if !resp.status().is_success() {
                    return Err(OidcError::new(format!(
                        "discovery returned {}",
                        resp.status()
                    )));
                }
                let doc: serde_json::Value = resp
                    .json()
                    .map_err(|e| OidcError::new(format!("discovery parse: {e}")))?;
                let uri = doc
                    .get("jwks_uri")
                    .and_then(|v| v.as_str())
                    .ok_or_else(|| OidcError::new("discovery missing jwks_uri"))?
                    .to_string();
                cache.jwks_uri = Some(uri.clone());
                uri
            } else {
                cache.jwks_uri.clone().unwrap()
            }
        };

        // Fetch JWKS.
        let resp = self
            .http
            .get(&jwks_uri)
            .send()
            .map_err(|e| OidcError::new(format!("jwks request failed: {e}")))?;
        if !resp.status().is_success() {
            return Err(OidcError::new(format!("jwks returned {}", resp.status())));
        }
        let jwks: Jwks = resp
            .json()
            .map_err(|e| OidcError::new(format!("jwks parse: {e}")))?;

        // Update cache.
        {
            let mut cache = self.cache.lock().unwrap_or_else(|e| e.into_inner());
            cache.jwks = Some(jwks.clone());
            cache.fetched_at = now_secs;
        }
        Ok(jwks)
    }
}

fn find_key<'a>(jwks: &'a Jwks, kid: Option<&str>) -> Option<&'a Jwk> {
    if let Some(kid) = kid {
        jwks.keys.iter().find(|k| k.kid.as_deref() == Some(kid))
    } else {
        jwks.keys.first()
    }
}

fn b64url_decode(input: &str) -> Result<Vec<u8>, OidcError> {
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(input)
        .map_err(|e| OidcError::new(format!("base64: {e}")))
}

// Avoid unused import warning for SystemTime.
#[allow(dead_code)]
fn _now() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
