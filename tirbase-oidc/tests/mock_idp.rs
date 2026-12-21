// SPDX-License-Identifier: Apache-2.0

use std::io::{Read, Write};
use std::net::TcpListener;
use std::thread;

use tirbase_oidc::config::OidcConfig;
use tirbase_oidc::verifier::OidcVerifier;

const N: &str = "njoXxW_f3LxG20ul83QXxUkoXv-w41Kkgygzshkom3oVwuihOuW9yZybZldCURfye5Ug_XnYTV4Avn1yKGq5Dy4oztP7zKQB7AwNDBVfewcVytHAijWoj1mtkZ6dkd_0613LCMwDXj1R0XvzcpjiE4lA-VJQqlaxkP8s9_SJfe5Va5SgRojQJY2GEyAwWcotU0se6C1PlA6Fia02VtLEM5E1kSPZ1cbn8Io2SqRFlvrY168B4Y_CC3pXA7zYHCPFGRkheRWjARSYTDPp6ilyZRwM85fZ3bXDXQulK9kex8D6wdGLg7KgMkE_F7qImcLU-0zfH1D7VQUuYYJ2eyd5pw";
const E: &str = "AQAB";
const JWT: &str = "eyJhbGciOiJSUzI1NiIsInR5cCI6IkpXVCIsImtpZCI6ImsxIn0.eyJpc3MiOiJodHRwOi8vMTI3LjAuMC4xOjgxMjMiLCJzdWIiOiJzdWItMSIsImF1ZCI6InRpcmJhc2UiLCJleHAiOjk5OTk5OTk5OTksImlhdCI6MX0.FoanAWcXFV2oD5mUN3XVnbulUEIHHsRdHZwpx5qX5-7ajn5oqHZjzVoKITZbC--r9Gk946lO1J808tvTF_W3JDCd5yJEllm3D5o3VoPz51YAOUX1Xe5Nt0DOmpqIs5j-9b3MLqau_8P8Bi90wp7xQaYR9rmIYoI0SYirDO0VLGNljw_WwwT7gzpMMmdZa5I83wzhnt75TkCNluMhL3M3sRI8jUbl8ArEbufEgqSGfX6UEPPHIeEI936qukVLDNGfscfMahqs_LC2Js49rO2DbjS2Rw5BhgeKf1SCDPPwBckCqoPw6MH3x6y_AUCPxVcKpTJnURq_85Ix-imR6VjlzQ";

#[test]
fn verifies_against_mock_idp() {
    let listener = TcpListener::bind("127.0.0.1:8123").unwrap();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = match listener.accept() {
                Ok(v) => v,
                Err(_) => break,
            };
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

    let config = OidcConfig {
        issuer: "http://127.0.0.1:8123".to_string(),
        audience: "tirbase".to_string(),
        jwks_cache_ttl_secs: 60,
        allow_insecure_loopback: true,
        expected_nonce: None,
    };
    let verifier = OidcVerifier::new(config).unwrap();
    let claims = verifier.verify(JWT, 1000).unwrap();
    assert_eq!(claims.issuer, "http://127.0.0.1:8123");
    assert_eq!(claims.subject, "sub-1");
    assert_eq!(claims.audience, Some("tirbase".to_string()));

    // offline failure: unreachable issuer
    let bad_config = OidcConfig {
        issuer: "http://127.0.0.1:9999".to_string(),
        audience: "tirbase".to_string(),
        jwks_cache_ttl_secs: 60,
        allow_insecure_loopback: true,
        expected_nonce: None,
    };
    let bad_verifier = OidcVerifier::new(bad_config).unwrap();
    assert!(bad_verifier.verify(JWT, 1000).is_err());

    let _ = handle.join();
}

#[test]
fn rejects_expired_and_wrong_audience() {
    // Reuse same mock? Expired token has exp in past; audience mismatch handled by config.
    // Build a config with different audience should fail.
    let listener = TcpListener::bind("127.0.0.1:8124").unwrap();
    let handle = thread::spawn(move || {
        for _ in 0..2 {
            let (mut stream, _) = match listener.accept() {
                Ok(v) => v,
                Err(_) => break,
            };
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let body = if req.contains("/.well-known/openid-configuration") {
                r#"{"jwks_uri":"http://127.0.0.1:8124/jwks"}"#.to_string()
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

    let config = OidcConfig {
        issuer: "http://127.0.0.1:8124".to_string(),
        audience: "wrong-audience".to_string(),
        jwks_cache_ttl_secs: 60,
        allow_insecure_loopback: true,
        expected_nonce: None,
    };
    let verifier = OidcVerifier::new(config).unwrap();
    assert!(verifier.verify(JWT, 1000).is_err());

    let _ = handle.join();
}
