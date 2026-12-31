//! Minimal OpenID Connect client for the console.
//!
//! The site OIDC gate runs on the data plane; the console flow lives entirely
//! in the control plane. This module only implements discovery, authorization
//! code exchange and ID-token validation. State, nonce and PKCE bookkeeping
//! live in `api::oidc_login` because they are tied to the browser handshake.

use std::time::Duration;

use jsonwebtoken::jwk::{
    Jwk, JwkSet, KeyAlgorithm, KeyOperations, PublicKeyUse,
};
use jsonwebtoken::{decode, decode_header, Algorithm, DecodingKey, Validation};
use serde::Deserialize;
use serde_json::Value;
use url::Url;

use crate::models::console_oidc_provider;

/// Discovery document subset we use.
#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    #[serde(default)]
    pub end_session_endpoint: Option<String>,
}

/// The provider settings needed by the OIDC client, independent of which
/// table the provider was loaded from (console or site authentication).
#[derive(Clone)]
pub struct OidcClientConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub allow_insecure_http: bool,
    /// When true, plain HTTP endpoints are accepted only on loopback hosts even
    /// if `allow_insecure_http` is enabled. Used by the legacy unified-auth
    /// portal; Console and auth-center keep their explicit insecure-HTTP
    /// escape hatch for non-loopback hosts.
    pub loopback_only_http: bool,
    /// Allows DNS answers in private/loopback ranges while still rejecting
    /// link-local/metadata and special addresses at connection time.
    pub allow_private_network: bool,
}

impl std::fmt::Debug for OidcClientConfig {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("OidcClientConfig")
            .field("issuer", &self.issuer)
            .field("client_id", &self.client_id)
            .field("client_secret", &"<redacted>")
            .field("allow_insecure_http", &self.allow_insecure_http)
            .field("loopback_only_http", &self.loopback_only_http)
            .field("allow_private_network", &self.allow_private_network)
            .finish()
    }
}

impl From<&console_oidc_provider::Model> for OidcClientConfig {
    fn from(provider: &console_oidc_provider::Model) -> Self {
        Self {
            issuer: provider.issuer.clone(),
            client_id: provider.client_id.clone(),
            client_secret: provider.client_secret.clone(),
            allow_insecure_http: provider.allow_insecure_http,
            loopback_only_http: false,
            allow_private_network: provider.allow_private_network,
        }
    }
}

#[derive(Debug)]
pub struct OidcError(pub String);

impl std::fmt::Display for OidcError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for OidcError {}

impl From<reqwest::Error> for OidcError {
    fn from(err: reqwest::Error) -> Self {
        Self(format!("OIDC request failed: {err}"))
    }
}

impl From<jsonwebtoken::errors::Error> for OidcError {
    fn from(err: jsonwebtoken::errors::Error) -> Self {
        Self(format!("OIDC token rejected: {err}"))
    }
}

fn client(allow_private: bool) -> Result<reqwest::Client, OidcError> {
    crate::net_policy::build_http_client(allow_private, Duration::from_secs(10))
        .map_err(OidcError)
}

async fn bounded_body(
    mut response: reqwest::Response,
) -> Result<Vec<u8>, OidcError> {
    let mut body = Vec::new();
    while let Some(chunk) = response.chunk().await? {
        if body.len().saturating_add(chunk.len()) > 1_048_576 {
            return Err(OidcError("response is too large".into()));
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

fn endpoint_ok(
    raw: &str,
    allow_insecure: bool,
    allow_private: bool,
    loopback_only_http: bool,
    label: &str,
) -> Result<Url, OidcError> {
    let url = Url::parse(raw)
        .map_err(|_| OidcError(format!("OIDC {label} is not a valid URL")))?;
    if url.scheme() == "http" {
        if !allow_insecure {
            return Err(OidcError(format!(
                "OIDC {label} must use HTTPS (HTTP requires allow_insecure_http)"
            )));
        }
        if loopback_only_http
            && !url
                .host_str()
                .is_some_and(crate::auth_center::settings::is_loopback_host)
        {
            return Err(OidcError(format!(
                "OIDC {label} must use loopback HTTP when loopback-only HTTP is enforced"
            )));
        }
    } else if url.scheme() != "https" {
        return Err(OidcError(format!(
            "OIDC {label} must use HTTPS (HTTP requires allow_insecure_http)"
        )));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(OidcError(format!(
            "OIDC {label} must not include credentials"
        )));
    }
    let host = url
        .host_str()
        .ok_or_else(|| OidcError(format!("OIDC {label} has no host")))?;
    crate::net_policy::validate_host_literal(host, allow_private, label)
        .map_err(|message| OidcError(format!("OIDC {message}")))?;
    Ok(url)
}

pub(crate) fn validate_discovery_endpoints(
    config: &OidcClientConfig,
    discovery: &Discovery,
) -> Result<(), OidcError> {
    endpoint_ok(
        &discovery.authorization_endpoint,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "authorization_endpoint",
    )?;
    endpoint_ok(
        &discovery.token_endpoint,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "token_endpoint",
    )?;
    endpoint_ok(
        &discovery.jwks_uri,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "jwks_uri",
    )?;
    Ok(())
}

/// Fetches and validates the provider discovery document.
pub async fn discover(
    provider: &console_oidc_provider::Model,
) -> Result<Discovery, OidcError> {
    discover_config(&OidcClientConfig::from(provider)).await
}

pub async fn discover_config(
    config: &OidcClientConfig,
) -> Result<Discovery, OidcError> {
    let issuer = config.issuer.trim_end_matches('/');
    endpoint_ok(
        issuer,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "issuer",
    )?;
    let url = format!("{issuer}/.well-known/openid-configuration");
    let response = client(config.allow_private_network)?
        .get(&url)
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(OidcError(format!(
            "discovery returned HTTP {}",
            response.status()
        )));
    }
    let bytes = bounded_body(response).await?;
    if bytes.len() > 1_048_576 {
        return Err(OidcError("discovery document is too large".into()));
    }
    let discovery: Discovery =
        serde_json::from_slice(&bytes).map_err(|err| {
            OidcError(format!("invalid discovery document: {err}"))
        })?;
    if discovery.issuer.trim_end_matches('/') != issuer {
        return Err(OidcError(
            "discovery issuer does not match the configured issuer".into(),
        ));
    }
    validate_discovery_endpoints(config, &discovery)?;
    Ok(discovery)
}
/// Exchanges an authorization code for tokens.
pub async fn exchange_code(
    provider: &console_oidc_provider::Model,
    discovery: &Discovery,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<Value, OidcError> {
    exchange_code_config(
        &OidcClientConfig::from(provider),
        discovery,
        code,
        redirect_uri,
        code_verifier,
    )
    .await
}

pub async fn exchange_code_config(
    config: &OidcClientConfig,
    discovery: &Discovery,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
) -> Result<Value, OidcError> {
    let form = vec![
        ("grant_type", "authorization_code"),
        ("code", code),
        ("redirect_uri", redirect_uri),
        ("code_verifier", code_verifier),
        ("client_id", config.client_id.as_str()),
    ];
    let token_url = endpoint_ok(
        &discovery.token_endpoint,
        config.allow_insecure_http,
        config.allow_private_network,
        config.loopback_only_http,
        "token_endpoint",
    )?;
    let http = client(config.allow_private_network)?;
    let response = if config.client_secret.is_empty() {
        http.post(token_url.as_str()).form(&form).send().await?
    } else {
        // RFC 6749 §2.3.1: HTTP Basic is the standard confidential-client
        // authentication. Some providers only accept the form field, so a
        // failed Basic attempt is retried once with client_secret in the body.
        let basic = http
            .post(token_url.as_str())
            .basic_auth(&config.client_id, Some(&config.client_secret))
            .form(&form)
            .send()
            .await?;
        if basic.status().is_success() {
            basic
        } else {
            let mut form = form.clone();
            form.push(("client_secret", config.client_secret.as_str()));
            http.post(token_url.as_str()).form(&form).send().await?
        }
    };
    if !response.status().is_success() {
        return Err(OidcError(format!(
            "token endpoint returned HTTP {}",
            response.status()
        )));
    }
    let bytes = bounded_body(response).await?;
    if bytes.len() > 1_048_576 {
        return Err(OidcError("token response is too large".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| OidcError(format!("invalid token response: {err}")))
}
/// Fetches the provider JWKS.
pub async fn jwks(
    provider: &console_oidc_provider::Model,
    discovery: &Discovery,
) -> Result<JwkSet, OidcError> {
    fetch_jwks(
        discovery,
        provider.allow_private_network,
        provider.allow_insecure_http,
        false,
    )
    .await
}

pub async fn fetch_jwks(
    discovery: &Discovery,
    allow_private_network: bool,
    allow_insecure_http: bool,
    loopback_only_http: bool,
) -> Result<JwkSet, OidcError> {
    let jwks_url = endpoint_ok(
        &discovery.jwks_uri,
        allow_insecure_http,
        allow_private_network,
        loopback_only_http,
        "jwks_uri",
    )?;
    let response = client(allow_private_network)?
        .get(jwks_url.as_str())
        .send()
        .await?;
    if !response.status().is_success() {
        return Err(OidcError(format!(
            "JWKS endpoint returned HTTP {}",
            response.status()
        )));
    }
    let bytes = bounded_body(response).await?;
    if bytes.len() > 1_048_576 {
        return Err(OidcError("JWKS document is too large".into()));
    }
    serde_json::from_slice(&bytes)
        .map_err(|err| OidcError(format!("invalid JWKS: {err}")))
}
fn allowed_algorithm(alg: Algorithm) -> bool {
    matches!(alg, Algorithm::RS256 | Algorithm::ES256 | Algorithm::PS256)
}

/// Validates the ID token and returns its claims.
pub fn validate_id_token(
    provider: &console_oidc_provider::Model,
    jwks: &JwkSet,
    id_token: &str,
    nonce: &str,
) -> Result<Value, OidcError> {
    validate_id_token_config(
        &OidcClientConfig::from(provider),
        jwks,
        id_token,
        nonce,
    )
}

fn jwk_usable_for_signature(
    jwk: &Jwk,
    alg: Algorithm,
) -> Result<(), OidcError> {
    if let Some(key_use) = &jwk.common.public_key_use {
        if *key_use != PublicKeyUse::Signature {
            return Err(OidcError(
                "JWK is not intended for signature verification".into(),
            ));
        }
    }
    if let Some(operations) = &jwk.common.key_operations {
        if !operations.contains(&KeyOperations::Verify) {
            return Err(OidcError(
                "JWK key_ops does not permit signature verification".into(),
            ));
        }
    }
    if let Some(key_alg) = jwk.common.key_algorithm {
        if key_alg != KeyAlgorithm::from(alg) {
            return Err(OidcError(
                "JWK alg does not match the ID token alg".into(),
            ));
        }
    }
    Ok(())
}

fn select_verification_jwk<'a>(
    jwks: &'a JwkSet,
    kid: Option<&str>,
    alg: Algorithm,
) -> Result<&'a Jwk, OidcError> {
    match kid {
        Some(kid) => {
            let mut matches = jwks
                .keys
                .iter()
                .filter(|jwk| jwk.common.key_id.as_deref() == Some(kid));
            let Some(jwk) = matches.next() else {
                return Err(OidcError(
                    "JWKS contains no key matching the ID token kid".into(),
                ));
            };
            if matches.next().is_some() {
                return Err(OidcError(
                    "JWKS contains duplicate keys for the ID token kid".into(),
                ));
            }
            jwk_usable_for_signature(jwk, alg)?;
            Ok(jwk)
        },
        None => {
            let usable: Vec<&Jwk> = jwks
                .keys
                .iter()
                .filter(|jwk| jwk_usable_for_signature(jwk, alg).is_ok())
                .collect();
            match usable.as_slice() {
                [jwk] => Ok(*jwk),
                [] => Err(OidcError(
                    "JWKS contains no usable key for ID token verification"
                        .into(),
                )),
                _ => Err(OidcError(
                    "JWKS contains multiple usable keys and the ID token has no kid"
                        .into(),
                )),
            }
        },
    }
}

pub fn validate_id_token_config(
    config: &OidcClientConfig,
    jwks: &JwkSet,
    id_token: &str,
    nonce: &str,
) -> Result<Value, OidcError> {
    let header = decode_header(id_token)?;
    if !allowed_algorithm(header.alg) {
        return Err(OidcError("ID token uses a disallowed algorithm".into()));
    }
    let jwk = select_verification_jwk(jwks, header.kid.as_deref(), header.alg)?;
    let key = DecodingKey::from_jwk(jwk)?;
    let mut validation = Validation::new(header.alg);
    validation.leeway = 60;
    validation.set_issuer(&[config.issuer.trim_end_matches('/')]);
    validation.set_audience(&[config.client_id.as_str()]);
    validation.validate_nbf = true;
    validation.set_required_spec_claims(&["exp", "iss", "aud", "iat"]);
    let token = decode::<Value>(id_token, &key, &validation)?;
    let claims = token.claims;
    let claim_nonce = claims.get("nonce").and_then(Value::as_str);
    if claim_nonce != Some(nonce) {
        return Err(OidcError("ID token nonce does not match".into()));
    }
    let iat = claims
        .get("iat")
        .and_then(Value::as_i64)
        .ok_or_else(|| OidcError("ID token has no valid iat".into()))?;
    let now = chrono::Utc::now().timestamp();
    let leeway = i64::try_from(validation.leeway).unwrap_or(60);
    if iat > now + leeway {
        return Err(OidcError("ID token iat is in the future".into()));
    }
    let azp = claims.get("azp");
    if let Some(azp) = azp {
        if azp.as_str() != Some(config.client_id.as_str()) {
            return Err(OidcError("ID token azp does not match".into()));
        }
    }
    // With multiple audiences the authorized party must be present and name
    // this client.
    if let Some(aud) = claims.get("aud").and_then(Value::as_array) {
        if aud.len() > 1 && azp.is_none() {
            return Err(OidcError("ID token azp is required".into()));
        }
    }
    Ok(claims)
}
/// Extracts a string claim.
pub fn claim_str<'a>(claims: &'a Value, name: &str) -> Option<&'a str> {
    claims.get(name).and_then(Value::as_str)
}

/// Extracts a boolean claim.
pub fn claim_bool(claims: &Value, name: &str) -> Option<bool> {
    claims.get(name).and_then(Value::as_bool)
}

/// Reads a dotted claim path (for example `realm_access.roles`).
pub fn claim_path<'a>(claims: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = claims;
    for part in path.split('.') {
        current = current.get(part)?;
    }
    Some(current)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn claim_paths_read_nested_values() {
        let claims =
            json!({"groups": ["admins"], "realm_access": {"roles": ["ops"]}});
        assert_eq!(claim_str(&claims, "groups"), None);
        assert_eq!(
            claim_path(&claims, "realm_access.roles")
                .and_then(Value::as_array)
                .map(|v| v.len()),
            Some(1)
        );
        assert_eq!(
            claim_bool(&json!({"email_verified": true}), "email_verified"),
            Some(true)
        );
        assert_eq!(claim_str(&json!({"sub": "abc"}), "sub"), Some("abc"));
    }

    #[test]
    fn endpoints_require_https_unless_insecure_is_allowed() {
        assert!(endpoint_ok(
            "https://idp.example.com/token",
            false,
            false,
            false,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "http://idp.example.com/token",
            false,
            false,
            false,
            "token_endpoint"
        )
        .is_err());
        // Console/auth-center callers keep the explicit insecure-HTTP escape
        // hatch for non-loopback hosts.
        assert!(endpoint_ok(
            "http://idp.example.com/token",
            true,
            false,
            false,
            "token_endpoint"
        )
        .is_ok());
        // The legacy portal enforces loopback-only HTTP.
        assert!(endpoint_ok(
            "http://idp.example.com/token",
            true,
            false,
            true,
            "token_endpoint"
        )
        .is_err());
        assert!(endpoint_ok(
            "http://127.0.0.1:8080/token",
            true,
            true,
            true,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "http://[::1]:8080/token",
            true,
            true,
            true,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "http://10.0.0.5:8080/token",
            true,
            true,
            true,
            "token_endpoint"
        )
        .is_err());
    }

    #[test]
    fn private_target_literals_require_private_network_opt_in() {
        for private in [
            "https://127.0.0.1/token",
            "https://10.0.0.5/token",
            "https://192.168.1.1/token",
            "https://[fd00::1]/token",
        ] {
            assert!(
                endpoint_ok(private, false, false, false, "token_endpoint")
                    .is_err(),
                "expected rejection: {private}"
            );
        }
        assert!(endpoint_ok(
            "https://127.0.0.1/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "https://10.0.0.5/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "https://192.168.1.1/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_ok());
        assert!(endpoint_ok(
            "https://100.100.100.200/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_err());
        assert!(endpoint_ok(
            "https://[fd20:ce::254]/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_err());
        assert!(endpoint_ok(
            "https://user:pass@127.0.0.1/token",
            false,
            true,
            false,
            "token_endpoint"
        )
        .is_err());
    }

    #[test]
    fn discovery_endpoints_allow_http_only_for_loopback_hosts() {
        let config = OidcClientConfig {
            issuer: "http://127.0.0.1:18082".to_string(),
            client_id: "client".to_string(),
            client_secret: String::new(),
            allow_insecure_http: true,
            loopback_only_http: true,
            allow_private_network: true,
        };
        let mut discovery = Discovery {
            issuer: "http://127.0.0.1:18082".to_string(),
            authorization_endpoint: "http://127.0.0.1:18082/authorize".into(),
            token_endpoint: "http://127.0.0.1:18082/token".into(),
            jwks_uri: "http://127.0.0.1:18082/jwks".into(),
            end_session_endpoint: None,
        };
        assert!(validate_discovery_endpoints(&config, &discovery).is_ok());
        for (label, remote) in [
            (
                "authorization_endpoint",
                "http://attacker.example/authorize",
            ),
            ("token_endpoint", "http://attacker.example/token"),
            ("jwks_uri", "http://attacker.example/jwks"),
        ] {
            let mut mutated = discovery.clone();
            match label {
                "authorization_endpoint" => {
                    mutated.authorization_endpoint = remote.into()
                },
                "token_endpoint" => mutated.token_endpoint = remote.into(),
                _ => mutated.jwks_uri = remote.into(),
            }
            assert!(
                validate_discovery_endpoints(&config, &mutated).is_err(),
                "{label} must reject remote HTTP even when issuer is loopback"
            );
        }
        discovery.token_endpoint = "https://idp.example.com/token".into();
        assert!(validate_discovery_endpoints(&config, &discovery).is_ok());
    }

    #[test]
    fn non_portal_callers_may_use_explicit_insecure_http() {
        let mut config = OidcClientConfig {
            issuer: "http://idp.example.com:8080".to_string(),
            client_id: "client".to_string(),
            client_secret: String::new(),
            allow_insecure_http: true,
            loopback_only_http: false,
            allow_private_network: true,
        };
        let discovery = Discovery {
            issuer: "http://idp.example.com:8080".to_string(),
            authorization_endpoint: "http://idp.example.com:8080/authorize"
                .into(),
            token_endpoint: "http://10.0.0.5:8080/token".into(),
            jwks_uri: "http://idp.example.com:8080/jwks".into(),
            end_session_endpoint: None,
        };
        assert!(validate_discovery_endpoints(&config, &discovery).is_ok());
        config.allow_private_network = false;
        assert!(validate_discovery_endpoints(&config, &discovery).is_err());
        config.allow_private_network = true;
        config.allow_insecure_http = false;
        assert!(validate_discovery_endpoints(&config, &discovery).is_err());
    }

    #[test]
    fn discovery_endpoints_reject_private_literals_unless_opted_in() {
        let mut config = OidcClientConfig {
            issuer: "https://idp.example.com".to_string(),
            client_id: "client".to_string(),
            client_secret: String::new(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let discovery = Discovery {
            issuer: "https://idp.example.com".to_string(),
            authorization_endpoint: "https://idp.example.com/authorize".into(),
            token_endpoint: "https://127.0.0.1:8443/token".into(),
            jwks_uri: "https://10.0.0.5/jwks".into(),
            end_session_endpoint: None,
        };
        assert!(validate_discovery_endpoints(&config, &discovery).is_err());
        config.allow_private_network = true;
        assert!(validate_discovery_endpoints(&config, &discovery).is_ok());
    }

    #[tokio::test]
    async fn discover_rejects_private_issuer_literal_before_network() {
        let config = OidcClientConfig {
            issuer: "https://127.0.0.1:8443".to_string(),
            client_id: "client".to_string(),
            client_secret: String::new(),
            allow_insecure_http: false,
            loopback_only_http: false,
            allow_private_network: false,
        };
        let err = discover_config(&config).await.unwrap_err();
        assert!(err.0.contains("private network"));
    }

    #[test]
    fn only_strong_asymmetric_algorithms_are_allowed() {
        assert!(allowed_algorithm(Algorithm::RS256));
        assert!(allowed_algorithm(Algorithm::ES256));
        assert!(!allowed_algorithm(Algorithm::HS256));
    }
}

#[cfg(test)]
mod token_tests {
    use super::*;
    use jsonwebtoken::{encode, EncodingKey, Header};
    use serde_json::json;

    const TEST_KEY: &str =
        include_str!("../../tests/fixtures/oidc_test_key.txt");

    fn provider() -> console_oidc_provider::Model {
        console_oidc_provider::Model {
            id: uuid::Uuid::new_v4(),
            name: "test".into(),
            enabled: true,
            issuer: "https://issuer.test".into(),
            client_id: "console-client".into(),
            client_secret: "secret".into(),
            scopes: serde_json::json!(["openid"]),
            auto_provision: false,
            allow_private_network: false,
            allow_insecure_http: false,
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    #[test]
    fn console_oidc_keeps_remote_http_when_explicitly_enabled() {
        let mut provider = provider();
        provider.issuer = "http://idp.example.com".into();
        provider.allow_private_network = true;
        provider.allow_insecure_http = true;
        let config = OidcClientConfig::from(&provider);
        assert!(!config.loopback_only_http);
        assert!(config.allow_insecure_http);
        let discovery = Discovery {
            issuer: "http://idp.example.com".into(),
            authorization_endpoint: "http://idp.example.com/authorize".into(),
            token_endpoint: "http://idp.example.com/token".into(),
            jwks_uri: "http://idp.example.com/jwks".into(),
            end_session_endpoint: None,
        };
        validate_discovery_endpoints(&config, &discovery).unwrap();
    }

    fn jwks() -> JwkSet {
        serde_json::from_str(include_str!(
            "../../tests/fixtures/oidc_test_jwks.json"
        ))
        .unwrap()
    }

    fn token_with(
        nonce: &str,
        audience: serde_json::Value,
        mutate: impl FnOnce(&mut Value),
    ) -> String {
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("test-key".into());
        let now = chrono::Utc::now().timestamp();
        let mut claims = json!({
            "iss": "https://issuer.test",
            "aud": audience,
            "sub": "subject-1",
            "nonce": nonce,
            "email": "user@example.com",
            "email_verified": true,
            "iat": now,
            "exp": now + 300
        });
        mutate(&mut claims);
        encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_KEY.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    fn token(nonce: &str, audience: &str) -> String {
        token_with(nonce, json!(audience), |_| {})
    }

    #[test]
    fn a_valid_id_token_is_accepted() {
        let claims = validate_id_token(
            &provider(),
            &jwks(),
            &token("nonce-1", "console-client"),
            "nonce-1",
        )
        .unwrap();
        assert_eq!(claim_str(&claims, "sub"), Some("subject-1"));
    }

    #[test]
    fn nonce_and_audience_mismatches_are_rejected() {
        let provider = provider();
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &token("nonce-1", "console-client"),
            "nonce-2"
        )
        .is_err());
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &token("nonce-1", "other-client"),
            "nonce-1"
        )
        .is_err());
    }

    #[test]
    fn iat_is_required_and_not_in_the_future() {
        let provider = provider();
        let missing =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims.as_object_mut().unwrap().remove("iat");
            });
        assert!(
            validate_id_token(&provider, &jwks(), &missing, "nonce-1").is_err()
        );
        let future = token_with("nonce-1", json!("console-client"), |claims| {
            claims["iat"] = json!(chrono::Utc::now().timestamp() + 3600);
        });
        assert!(
            validate_id_token(&provider, &jwks(), &future, "nonce-1").is_err()
        );
    }

    #[test]
    fn azp_is_checked_when_present_and_required_for_multiple_audiences() {
        let provider = provider();
        let wrong_azp =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["azp"] = json!("other-client");
            });
        assert!(validate_id_token(&provider, &jwks(), &wrong_azp, "nonce-1")
            .is_err());
        let correct_azp =
            token_with("nonce-1", json!("console-client"), |claims| {
                claims["azp"] = json!("console-client");
            });
        assert!(
            validate_id_token(&provider, &jwks(), &correct_azp, "nonce-1")
                .is_ok()
        );

        let multiple_without_azp = token_with(
            "nonce-1",
            json!(["console-client", "other-client"]),
            |_| {},
        );
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &multiple_without_azp,
            "nonce-1"
        )
        .is_err());
        let multiple_with_azp = token_with(
            "nonce-1",
            json!(["console-client", "other-client"]),
            |claims| {
                claims["azp"] = json!("console-client");
            },
        );
        assert!(validate_id_token(
            &provider,
            &jwks(),
            &multiple_with_azp,
            "nonce-1"
        )
        .is_ok());
    }

    fn token_with_header(
        header: Header,
        nonce: &str,
        audience: serde_json::Value,
    ) -> String {
        let now = chrono::Utc::now().timestamp();
        let claims = json!({
            "iss": "https://issuer.test",
            "aud": audience,
            "sub": "subject-1",
            "nonce": nonce,
            "email": "user@example.com",
            "email_verified": true,
            "iat": now,
            "exp": now + 300
        });
        encode(
            &header,
            &claims,
            &EncodingKey::from_rsa_pem(TEST_KEY.as_bytes()).unwrap(),
        )
        .unwrap()
    }

    #[test]
    fn jwks_kid_must_match_when_present() {
        let provider = provider();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = Some("missing-key".into());
        let token =
            token_with_header(header, "nonce-1", json!("console-client"));
        let err = validate_id_token(&provider, &jwks(), &token, "nonce-1")
            .unwrap_err();
        assert!(err.0.contains("kid"));
    }

    #[test]
    fn jwks_without_kid_requires_a_single_usable_key() {
        let provider = provider();
        let mut header = Header::new(Algorithm::RS256);
        header.kid = None;
        let token =
            token_with_header(header, "nonce-1", json!("console-client"));
        assert!(
            validate_id_token(&provider, &jwks(), &token, "nonce-1").is_ok()
        );

        let mut multiple = jwks();
        let mut second = multiple.keys[0].clone();
        second.common.key_id = Some("second-key".into());
        multiple.keys.push(second);
        let err = validate_id_token(&provider, &multiple, &token, "nonce-1")
            .unwrap_err();
        assert!(err.0.contains("no kid"));
    }

    #[test]
    fn jwks_rejects_incompatible_use_key_ops_or_alg() {
        let provider = provider();
        let token = token("nonce-1", "console-client");
        let mut encryption = jwks();
        encryption.keys[0].common.public_key_use =
            Some(PublicKeyUse::Encryption);
        assert!(validate_id_token(&provider, &encryption, &token, "nonce-1")
            .is_err());

        let mut sign_only = jwks();
        sign_only.keys[0].common.key_operations =
            Some(vec![KeyOperations::Sign]);
        assert!(validate_id_token(&provider, &sign_only, &token, "nonce-1")
            .is_err());

        let mut wrong_alg = jwks();
        wrong_alg.keys[0].common.key_algorithm = Some(KeyAlgorithm::RS512);
        let err = validate_id_token(&provider, &wrong_alg, &token, "nonce-1")
            .unwrap_err();
        assert!(err.0.contains("alg"));
    }

    #[test]
    fn client_config_debug_redacts_client_secret() {
        let mut provider = provider();
        provider.client_secret = "very-secret-value".to_string();
        let config = OidcClientConfig::from(&provider);
        let rendered = format!("{config:?}");
        assert!(rendered.contains("<redacted>"));
        assert!(!rendered.contains("very-secret-value"));
    }

    #[test]
    fn client_config_preserves_provider_private_network_opt_in() {
        let mut provider = provider();
        provider.allow_private_network = false;
        assert!(!OidcClientConfig::from(&provider).allow_private_network);
        provider.allow_private_network = true;
        assert!(OidcClientConfig::from(&provider).allow_private_network);
    }
}
