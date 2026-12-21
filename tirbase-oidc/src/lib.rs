// SPDX-License-Identifier: Apache-2.0

//! Production OIDC verifier adapter.
//!
//! Apache-2.0. Links no AGPL runtime. Provides discovery, JWKS fetching with
//! caching and key rotation, and JWT validation (issuer, audience, expiry,
//! nonce). Unreachable IdPs fail closed.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod config;
pub mod error;
pub mod jwk;
pub mod verifier;

pub use config::OidcConfig;
pub use error::OidcError;
pub use verifier::{OidcClaims, OidcVerifier};
