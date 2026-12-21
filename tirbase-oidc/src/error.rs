// SPDX-License-Identifier: Apache-2.0

//! OIDC errors.

/// OIDC verification error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OidcError {
    /// Short, secret-free explanation.
    pub detail: String,
}

impl OidcError {
    /// Build an error.
    pub fn new(detail: impl Into<String>) -> Self {
        Self {
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.detail)
    }
}

impl std::error::Error for OidcError {}
