// SPDX-License-Identifier: Apache-2.0
//! Generic HTTP plumbing used by closed connectors.

use std::collections::BTreeMap;
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};

/// One outbound HTTP request.
#[derive(Debug, Clone)]
pub struct HttpRequest {
    /// HTTP method.
    pub method: String,
    /// Target URL.
    pub url: String,
    /// Request headers.
    pub headers: BTreeMap<String, String>,
    /// Request body.
    pub body: String,
}

impl HttpRequest {
    /// Build a form-encoded POST request.
    pub fn post_form(url: impl Into<String>, body: impl AsRef<[u8]>) -> Self {
        let body = String::from_utf8_lossy(body.as_ref()).into_owned();
        let mut headers = BTreeMap::new();
        headers.insert(
            "content-type".to_string(),
            "application/x-www-form-urlencoded".to_string(),
        );
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers,
            body,
        }
    }

    /// Build a JSON POST request.
    pub fn post_json(url: impl Into<String>, body: impl AsRef<[u8]>) -> Self {
        let body = String::from_utf8_lossy(body.as_ref()).into_owned();
        let mut headers = BTreeMap::new();
        headers.insert("content-type".to_string(), "application/json".to_string());
        Self {
            method: "POST".to_string(),
            url: url.into(),
            headers,
            body,
        }
    }

    /// Add a header.
    pub fn with_header(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.headers.insert(name.into(), value.into());
        self
    }

    /// Override HTTP method.
    pub fn with_method(mut self, method: impl Into<String>) -> Self {
        self.method = method.into();
        self
    }
}

impl HttpResponse {
    /// Create a response.
    pub fn new(status: u16, body: impl AsRef<str>) -> Self {
        let body = body.as_ref().to_string();
        Self {
            status,
            body,
            retry_after_secs: None,
        }
    }
}

/// One downstream HTTP response.
#[derive(Debug, Clone)]
pub struct HttpResponse {
    /// HTTP status code.
    pub status: u16,
    /// Response body.
    pub body: String,
    /// Parsed retry-after value, if any.
    pub retry_after_secs: Option<u64>,
}

/// Why a transport could not complete a request.
#[derive(Debug, Clone)]
pub struct TransportError(pub String);

impl std::fmt::Display for TransportError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for TransportError {}

/// Transport seam.
pub trait Transport: Send + Sync {
    /// Execute a request.
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError>;
}

/// Blocking reqwest transport.
#[derive(Debug, Clone)]
pub struct ReqwestTransport {
    timeout_secs: u64,
}

impl ReqwestTransport {
    /// Create a transport with the given timeout.
    pub fn new(timeout_secs: u64) -> Result<Self, TransportError> {
        Ok(Self { timeout_secs })
    }
}

impl Transport for ReqwestTransport {
    fn execute(&self, request: &HttpRequest) -> Result<HttpResponse, TransportError> {
        let method = reqwest::Method::from_bytes(request.method.as_bytes())
            .map_err(|e| TransportError(e.to_string()))?;
        let client = reqwest::blocking::Client::builder()
            .timeout(Duration::from_secs(self.timeout_secs))
            .build()
            .map_err(|e| TransportError(e.to_string()))?;
        let mut req = client.request(method, &request.url);
        for (k, v) in &request.headers {
            req = req.header(k, v);
        }
        if !request.body.is_empty() {
            req = req.body(request.body.clone());
        }
        let resp = req.send().map_err(|e| TransportError(e.to_string()))?;
        let status = resp.status().as_u16();
        let retry_after_secs = resp
            .headers()
            .get("retry-after")
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<u64>().ok());
        let body = resp.text().unwrap_or_default();
        Ok(HttpResponse {
            status,
            body,
            retry_after_secs,
        })
    }
}

/// Domain-separated idempotency key.
pub fn idempotency_key(context: &str, parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(context.as_bytes());
    for part in parts {
        hasher.update(b"\0");
        hasher.update(part.as_bytes());
    }
    hex::encode(hasher.finalize())
}

/// Replay guard.
#[derive(Debug, Default)]
pub struct ReplayLedger {
    capacity: usize,
    delivered: std::sync::Mutex<std::collections::BTreeMap<String, String>>,
}

impl ReplayLedger {
    /// Create a ledger.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity: capacity.max(16),
            delivered: std::sync::Mutex::new(std::collections::BTreeMap::new()),
        }
    }

    /// Previous provider id, if any.
    pub fn previous(&self, key: &str) -> Option<String> {
        self.delivered.lock().ok().and_then(|m| m.get(key).cloned())
    }

    /// Record a delivery.
    pub fn record(&self, key: &str, _outcome: impl std::fmt::Debug) {
        if let Ok(mut m) = self.delivered.lock() {
            if m.len() >= self.capacity {
                if let Some(first) = m.keys().next().cloned() {
                    m.remove(&first);
                }
            }
            m.insert(key.to_string(), key.to_string());
        }
    }
}

/// Sandbox configuration from environment.
#[derive(Debug, Clone)]
pub struct Sandbox {
    /// Base URL.
    pub base_url: String,
}

impl Sandbox {
    /// Read a sandbox from an environment variable.
    pub fn from_env(name: &str) -> Option<Self> {
        let value = std::env::var(name).ok()?;
        if value.trim().is_empty() {
            return None;
        }
        Some(Self { base_url: value })
    }

    /// Read a credential from an environment variable.
    pub fn credential(name: &str) -> Option<crate::SecretString> {
        let value = std::env::var(name).ok()?;
        if value.trim().is_empty() {
            None
        } else {
            Some(crate::SecretString::new(value))
        }
    }
}

// Keep Serialize import used.
#[allow(dead_code)]
fn _use_serialize<T: Serialize>(_v: &T) {}
