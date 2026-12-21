// SPDX-License-Identifier: AGPL-3.0-only

//! F-03 operator identity production caller for the gateway.
//!
//! Provides capability-based operator authorization checks wired into admin
//! dispatch when an operator identity store and authority keys are configured.

use std::sync::Arc;

use tirbase_core::operator_auth::service::{
    AcceptingMfaHook, AuthorizationRequest, LockoutPolicy, OidcClaims as CoreOidcClaims,
    OidcVerifier as CoreOidcVerifier, OperatorAuthService, SessionPolicy,
};
use tirbase_core::operator_auth::store::OperatorIdentityStore;
use tirbase_oidc::config::OidcConfig as OidcAdapterConfig;
use tirbase_oidc::verifier::OidcVerifier as OidcAdapterVerifier;
use tirbase_types::identity::{
    OperatorPermission, OperatorRole, TenantLevel, TenantPath, TenantSegment, Vertical,
};

/// Build an [`OperatorAuthService`] from configured paths/keys.
///
/// This is a production helper used by gateway admin wiring to load operator
/// identity state for authorization decisions.
pub fn load_operator_auth_service(
    store_path: &std::path::Path,
    authority_private_key_hex: &str,
    authority_public_key_hex: &str,
) -> Result<Arc<OperatorAuthService>, String> {
    let store = OperatorIdentityStore::load_or_create(store_path)
        .map_err(|e| format!("load operator identity store: {e}"))?;
    let private_key = hex::decode(authority_private_key_hex.trim())
        .map_err(|e| format!("decode operator authority private key: {e}"))?;
    let public_key = hex::decode(authority_public_key_hex.trim())
        .map_err(|e| format!("decode operator authority public key: {e}"))?;
    Ok(Arc::new(OperatorAuthService::new(
        store,
        private_key,
        public_key,
        SessionPolicy::default(),
        LockoutPolicy::default(),
        Arc::new(AcceptingMfaHook),
        None,
    )))
}

/// Adapter bridging the Apache-2.0 OIDC verifier into the AGPL core trait.
pub struct OidcVerifierAdapter {
    inner: OidcAdapterVerifier,
}

impl std::fmt::Debug for OidcVerifierAdapter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcVerifierAdapter")
            .finish_non_exhaustive()
    }
}

impl OidcVerifierAdapter {
    pub fn new(config: OidcAdapterConfig) -> Result<Self, String> {
        let inner = OidcAdapterVerifier::new(config).map_err(|e| e.to_string())?;
        Ok(Self { inner })
    }
}

impl CoreOidcVerifier for OidcVerifierAdapter {
    fn verify(
        &self,
        token: &str,
        now_secs: i64,
    ) -> Result<CoreOidcClaims, tirbase_core::errors::TirBaseError> {
        let claims = self.inner.verify(token, now_secs).map_err(|e| {
            tirbase_core::errors::TirBaseError::AuthorisationFailed {
                reason: format!("oidc verify failed: {e}"),
            }
        })?;
        Ok(CoreOidcClaims {
            issuer: claims.issuer,
            subject: claims.subject,
            audience: claims.audience,
        })
    }
}

/// Build an [`OperatorAuthService`] with an optional production OIDC verifier.
pub fn load_operator_auth_service_with_oidc(
    store_path: &std::path::Path,
    authority_private_key_hex: &str,
    authority_public_key_hex: &str,
    oidc_config: Option<OidcAdapterConfig>,
) -> Result<Arc<OperatorAuthService>, String> {
    let store = OperatorIdentityStore::load_or_create(store_path)
        .map_err(|e| format!("load operator identity store: {e}"))?;
    let private_key = hex::decode(authority_private_key_hex.trim())
        .map_err(|e| format!("decode operator authority private key: {e}"))?;
    let public_key = hex::decode(authority_public_key_hex.trim())
        .map_err(|e| format!("decode operator authority public key: {e}"))?;
    let verifier: Option<Arc<dyn CoreOidcVerifier>> = match oidc_config {
        Some(cfg) => Some(Arc::new(OidcVerifierAdapter::new(cfg)?)),
        None => None,
    };
    Ok(Arc::new(OperatorAuthService::new(
        store,
        private_key,
        public_key,
        SessionPolicy::default(),
        LockoutPolicy::default(),
        Arc::new(AcceptingMfaHook),
        verifier,
    )))
}

/// Authorize an operator capability token for a tenant-scoped permission.
///
/// Production caller used by admin dispatch (`operator-authorize`) to enforce
/// tenant boundaries, role/vertical matrix, and revocation on the next request.
pub fn authorize_operator_capability(
    service: &OperatorAuthService,
    capability_token_hex: &str,
    role: OperatorRole,
    vertical: Vertical,
    tenant: &TenantPath,
    permission: OperatorPermission,
    now_est: i64,
) -> serde_json::Value {
    let token = match hex::decode(capability_token_hex.trim()) {
        Ok(t) => t,
        Err(e) => {
            return serde_json::json!({
                "status": 400,
                "error": format!("capability_token_hex: {e}")
            })
        }
    };
    let verified = match service.verify_capability(&token, now_est) {
        Ok(v) => v,
        Err(e) => {
            return serde_json::json!({
                "status": 403,
                "error": e.to_string(),
                "decision": "deny"
            })
        }
    };
    let decision = service.authorize(&AuthorizationRequest {
        principal_id: verified.capability.subject.id.clone(),
        role,
        vertical,
        target_tenant: tenant.clone(),
        permission,
        scope: verified.capability.scope,
    });
    serde_json::json!({
        "status": if decision.allowed { 200 } else { 403 },
        "decision": if decision.allowed { "allow" } else { "deny" },
        "reason": decision.reason,
        "principal_id": verified.capability.subject.id,
        "capability_id": verified.capability.capability_id,
    })
}

/// Parse a simple tenant path from segments `[{level,id}, ...]`.
pub fn parse_tenant_path(value: &serde_json::Value) -> Result<TenantPath, String> {
    let arr = value
        .as_array()
        .ok_or_else(|| "tenant must be an array of {level,id} segments".to_string())?;
    let mut segments = Vec::with_capacity(arr.len());
    for seg in arr {
        let level_str = seg
            .get("level")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "tenant segment missing level".to_string())?;
        let id = seg
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or_else(|| "tenant segment missing id".to_string())?;
        let level = match level_str {
            "Organisation" | "organisation" | "org" => TenantLevel::Organisation,
            "Site" | "site" => TenantLevel::Site,
            "Store" | "store" => TenantLevel::Store,
            "Venue" | "venue" => TenantLevel::Venue,
            "Zone" | "zone" => TenantLevel::Zone,
            "Gate" | "gate" => TenantLevel::Gate,
            "ColdRoom" | "cold_room" | "cold-room" => TenantLevel::ColdRoom,
            other => return Err(format!("unknown tenant level {other}")),
        };
        segments.push(TenantSegment::new(level, id));
    }
    Ok(TenantPath::new(segments))
}

/// Parse operator role string.
pub fn parse_operator_role(value: &str) -> Result<OperatorRole, String> {
    value
        .parse::<OperatorRole>()
        .map_err(|_| format!("unknown operator role {value}"))
}

/// Parse vertical string.
pub fn parse_vertical(value: &str) -> Result<Vertical, String> {
    value
        .parse::<Vertical>()
        .map_err(|_| format!("unknown vertical {value}"))
}

/// Parse permission string.
pub fn parse_permission(value: &str) -> Result<OperatorPermission, String> {
    value
        .parse::<OperatorPermission>()
        .map_err(|_| format!("unknown operator permission {value}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use tirbase_core::operator_auth::service::{AcceptingMfaHook, LockoutPolicy, SessionPolicy};
    use tirbase_core::operator_auth::store::OperatorIdentityStore;
    use tirbase_types::identity::{
        CapabilityScope, DelegationConstraints, OperatorCapability, OperatorPermission,
        OperatorRole, PrincipalId, PrincipalKind, TenantLevel, TenantPath, TenantSegment, Vertical,
    };

    fn tenant() -> TenantPath {
        TenantPath::new(vec![
            TenantSegment::new(TenantLevel::Organisation, "acme"),
            TenantSegment::new(TenantLevel::Site, "s1"),
        ])
    }

    #[test]
    fn f03_gateway_operator_authorize_production_caller_denies_cross_tenant() {
        let dir = std::env::temp_dir().join(format!(
            "tirbase-f03-gw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store.json");
        let store = OperatorIdentityStore::load_or_create(&store_path).unwrap();
        let kp = biscuit_auth::KeyPair::new();
        let svc = Arc::new(OperatorAuthService::new(
            store,
            kp.private().to_bytes().to_vec(),
            kp.public().to_bytes().to_vec(),
            SessionPolicy::default(),
            LockoutPolicy::default(),
            Arc::new(AcceptingMfaHook),
            None,
        ));
        let cap = OperatorCapability {
            subject: PrincipalId::new("u1", PrincipalKind::User, tenant()),
            role: OperatorRole::Operator,
            scope: CapabilityScope::new(
                tenant(),
                vec![OperatorPermission::Read],
                Some(Vertical::Retail),
                10_000,
            ),
            delegation: DelegationConstraints {
                delegatable: false,
                max_depth: 0,
            },
            issuer: "a".into(),
            capability_id: "c1".into(),
            issued_at: 1,
        };
        let tok = hex::encode(svc.issue_capability(&cap).unwrap());
        let other = TenantPath::new(vec![
            TenantSegment::new(TenantLevel::Organisation, "acme"),
            TenantSegment::new(TenantLevel::Site, "s2"),
        ]);
        let denied = authorize_operator_capability(
            &svc,
            &tok,
            OperatorRole::Operator,
            Vertical::Retail,
            &other,
            OperatorPermission::Read,
            100,
        );
        assert_eq!(denied["decision"], "deny");
        let allowed = authorize_operator_capability(
            &svc,
            &tok,
            OperatorRole::Operator,
            Vertical::Retail,
            &tenant(),
            OperatorPermission::Read,
            100,
        );
        assert_eq!(allowed["decision"], "allow");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn ns4_gateway_oidc_end_to_end_mock_idp() {
        use std::io::{Read, Write};
        use std::net::TcpListener;
        use std::thread;
        use tirbase_core::operator_auth::store::{
            MfaSetting, OidcIdentity, OperatorIdentityStore, OperatorPrincipalRecord,
        };
        use tirbase_oidc::config::OidcConfig;
        use tirbase_types::identity::{
            AuthMethod, PrincipalId, PrincipalKind, TenantLevel, TenantPath, TenantSegment,
        };

        const N: &str = "njoXxW_f3LxG20ul83QXxUkoXv-w41Kkgygzshkom3oVwuihOuW9yZybZldCURfye5Ug_XnYTV4Avn1yKGq5Dy4oztP7zKQB7AwNDBVfewcVytHAijWoj1mtkZ6dkd_0613LCMwDXj1R0XvzcpjiE4lA-VJQqlaxkP8s9_SJfe5Va5SgRojQJY2GEyAwWcotU0se6C1PlA6Fia02VtLEM5E1kSPZ1cbn8Io2SqRFlvrY168B4Y_CC3pXA7zYHCPFGRkheRWjARSYTDPp6ilyZRwM85fZ3bXDXQulK9kex8D6wdGLg7KgMkE_F7qImcLU-0zfH1D7VQUuYYJ2eyd5pw";
        const E: &str = "AQAB";
        const JWT: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwOi8vMTI3LjAuMC4xOjgxMjMiLCJzdWIiOiJzdWItMSIsImF1ZCI6InRpcmJhc2UiLCJleHAiOjk5OTk5OTk5OTksImlhdCI6MX0.FoanAWcXFV2oD5mUN3XVnbulUEIHHsRdHZwpx5qX5-7ajn5oqHZjzVoKITZbC--r9Gk946lO1J808tvTF_W3JDCd5yJEllm3D5o3VoPz51YAOUX1Xe5Nt0DOmpqIs5j-9b3MLqau_8P8Bi90wp7xQaYR9rmIYoI0SYirDO0VLGNljw_WwwT7gzpMMmdZa5I83wzhnt75TkCNluMhL3M3sRI8jUbl8ArEbufEgqSGfX6UEPPHIeEI936qukVLDNGfscfMahqs_LC2Js49rO2DbjS2Rw5BhgeKf1SCDPPwBckCqoPw6MH3x6y_AUCPxVcKpTJnURq_85Ix-imR6VjlzQ";

        let listener = TcpListener::bind("127.0.0.1:8123").unwrap();
        let handle = thread::spawn(move || {
            for _ in 0..2 {
                let (mut stream, _) = listener.accept().unwrap();
                let mut buf = [0u8; 4096];
                let n = stream.read(&mut buf).unwrap_or(0);
                let req = String::from_utf8_lossy(&buf[..n]);
                let body = if req.contains("/.well-known/openid-configuration") {
                    r#"{"jwks_uri":"http://127.0.0.1:8123/jwks"}"#.to_string()
                } else {
                    format!(
                        r#"{{"keys":[{{"kty":"RSA","kid":"k1","alg":"RS256","n":"{}","e":"{}"}}]}}"#,
                        N, E
                    )
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    body.len(),
                    body
                );
                let _ = stream.write_all(resp.as_bytes());
            }
        });

        let dir = std::env::temp_dir().join(format!(
            "tirbase-ns4-gw-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let store_path = dir.join("store.json");
        let mut store = OperatorIdentityStore::load_or_create(&store_path).unwrap();
        let tenant = TenantPath::new(vec![
            TenantSegment::new(TenantLevel::Organisation, "acme"),
            TenantSegment::new(TenantLevel::Site, "s1"),
        ]);
        let principal = PrincipalId::new("user-oidc", PrincipalKind::User, tenant.clone());
        store
            .upsert_principal(OperatorPrincipalRecord {
                principal: principal.clone(),
                role: OperatorRole::Operator,
                enabled: true,
                mfa: MfaSetting::NotRequired,
                allowed_auth: vec![AuthMethod::Oidc],
            })
            .unwrap();
        store
            .upsert_oidc_identity(OidcIdentity {
                principal_id: "user-oidc".to_string(),
                issuer: "http://127.0.0.1:8123".to_string(),
                subject: "sub-1".to_string(),
                audience: Some("tirbase".to_string()),
            })
            .unwrap();

        let kp = biscuit_auth::KeyPair::new();
        let cfg = OidcConfig {
            issuer: "http://127.0.0.1:8123".to_string(),
            audience: "tirbase".to_string(),
            jwks_cache_ttl_secs: 60,
            allow_insecure_loopback: true,
            expected_nonce: None,
        };
        let svc = load_operator_auth_service_with_oidc(
            &store_path,
            &hex::encode(kp.private().to_bytes()),
            &hex::encode(kp.public().to_bytes()),
            Some(cfg),
        )
        .unwrap();
        let s = svc
            .authenticate_oidc("user-oidc", JWT, None, 1000, "oidc-sess")
            .unwrap();
        assert_eq!(s.auth_method, "oidc");
        let _ = handle.join();
        let _ = std::fs::remove_dir_all(dir);
    }
}
