//! OIDC Provider facade for the independent authentication center (Phase 1B).
//!
//! Consumers act as standard OIDC clients of the center; the center hides the
//! upstream provider plugin behind `/auth-center/oauth2/*`. Login state and
//! one-time codes are short-lived database rows, and ID tokens are signed with
//! the center's ES256 key.

use std::collections::{BTreeMap, HashSet};

use axum::extract::{Form, Query, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use chrono::{Duration, Utc};
use jsonwebtoken::{encode, Algorithm, EncodingKey, Header};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter,
    Set,
};
use serde::Deserialize;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::rate_limit;
use crate::api::state::AppState;
use crate::auth_center::runtime;
use crate::auth_center::{plugin_for, LoginCallbackContext, StartLoginContext};
use crate::models::{
    auth_binding_secret, auth_center_code, auth_center_flow,
    auth_center_setting, auth_provider, auth_provider_binding,
    instance_setting, site_oidc, site_ssl,
};

const STATE_COOKIE_BASE: &str = "pingwaf_auth_center_state";
const FLOW_TTL_SECONDS: i64 = 600;
const CODE_TTL_SECONDS: i64 = 120;

/// Router served on the center's loopback listener.
pub fn oauth_router() -> Router<AppState> {
    Router::new()
        .route(
            "/auth-center/.well-known/openid-configuration",
            get(discovery),
        )
        .route("/auth-center/oauth2/authorize", get(authorize))
        .route("/auth-center/oauth2/callback", get(callback))
        .route("/auth-center/oauth2/token", post(token))
        .route("/auth-center/oauth2/jwks", get(jwks))
        .fallback(not_found)
        .layer(axum::middleware::from_fn(rate_limit::portal_rate_limit))
        .layer(axum::extract::DefaultBodyLimit::max(64 * 1024))
}

fn text_response(status: StatusCode, body: &str) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
        .headers_mut()
        .insert(header::X_FRAME_OPTIONS, HeaderValue::from_static("DENY"));
    response
}

fn oauth_error(status: StatusCode, error: &str, description: &str) -> Response {
    let mut response = (
        status,
        Json(json!({ "error": error, "error_description": description })),
    )
        .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn not_found() -> Response {
    text_response(StatusCode::NOT_FOUND, "Not found")
}

async fn load_enabled_settings(
    state: &AppState,
) -> Result<auth_center_setting::Model, Response> {
    let row = auth_center_setting::Entity::find_by_id(1)
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "auth center settings read failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication center unavailable",
            )
        })?;
    match row {
        Some(row) if row.enabled && !row.public_url.trim().is_empty() => {
            Ok(row)
        },
        _ => Err(text_response(
            StatusCode::NOT_FOUND,
            "Authentication center is not enabled",
        )),
    }
}

async fn discovery(State(state): State<AppState>) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Authentication center is not enabled",
        );
    };
    let issuer = runtime::issuer(&settings.public_url);
    Json(json!({
        "issuer": issuer,
        "authorization_endpoint": format!("{issuer}/oauth2/authorize"),
        "token_endpoint": format!("{issuer}/oauth2/token"),
        "jwks_uri": format!("{issuer}/oauth2/jwks"),
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": ["ES256"],
        "scopes_supported": ["openid", "profile", "email", "phone", "address"],
        "token_endpoint_auth_methods_supported": [
            "client_secret_basic",
            "client_secret_post"
        ],
        "code_challenge_methods_supported": ["S256"]
    }))
    .into_response()
}

async fn jwks(State(state): State<AppState>) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Authentication center is not enabled",
        );
    };
    Json(json!({
        "keys": [{
            "kty": "EC",
            "crv": "P-256",
            "x": settings.jwk_x,
            "y": settings.jwk_y,
            "alg": "ES256",
            "use": "sig",
            "kid": settings.kid
        }]
    }))
    .into_response()
}

// ─── Authorize flow ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
struct AuthorizeQuery {
    #[serde(default)]
    response_type: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    scope: String,
    #[serde(default)]
    state: String,
    #[serde(default)]
    nonce: String,
    #[serde(default)]
    code_challenge: String,
    #[serde(default)]
    code_challenge_method: String,
}

struct ResolvedClient {
    binding: auth_provider_binding::Model,
    provider: auth_provider::Model,
    secrets: BTreeMap<String, String>,
    config: Value,
    scopes: HashSet<String>,
}

async fn resolve_client(
    state: &AppState,
    client_id: &str,
) -> Result<ResolvedClient, Response> {
    let Some((kind, binding_id)) = runtime::parse_client_id(client_id) else {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Unknown client_id",
        ));
    };
    let binding = auth_provider_binding::Entity::find_by_id(binding_id)
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "auth center binding lookup failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication center unavailable",
            )
        })?
        .ok_or_else(|| {
            text_response(StatusCode::UNAUTHORIZED, "Unknown client_id")
        })?;
    if !binding.enabled || binding.consumer_kind != kind {
        return Err(text_response(
            StatusCode::UNAUTHORIZED,
            "Unknown client_id",
        ));
    }
    let provider = auth_provider::Entity::find_by_id(binding.provider_id)
        .one(&state.db)
        .await
        .map_err(|err| {
            tracing::error!(error = %err, "auth center provider lookup failed");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication center unavailable",
            )
        })?
        .ok_or_else(|| {
            text_response(StatusCode::UNAUTHORIZED, "Unknown client_id")
        })?;
    if !provider.enabled {
        return Err(text_response(
            StatusCode::UNAUTHORIZED,
            "Unknown client_id",
        ));
    }
    let Some(plugin) = plugin_for(&provider.kind) else {
        return Err(text_response(
            StatusCode::BAD_GATEWAY,
            "Unsupported identity provider kind",
        ));
    };
    let secrets = load_secrets(&state.db, binding.id).await.map_err(|err| {
        tracing::error!(error = %err, "auth center secrets lookup failed");
        text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Authentication center unavailable",
        )
    })?;
    plugin
        .validate_provider_config(&provider.config)
        .map_err(|err| {
            tracing::error!(error = %err, "auth center provider config invalid");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication center misconfigured",
            )
        })?;
    let config = plugin
        .validate_binding_config(&binding.config, &secrets)
        .map_err(|err| {
            tracing::error!(error = %err, "auth center binding config invalid");
            text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Authentication center misconfigured",
            )
        })?;
    let scopes = config["scopes"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect::<HashSet<_>>()
        })
        .unwrap_or_default();
    Ok(ResolvedClient {
        binding,
        provider,
        secrets,
        config,
        scopes,
    })
}

async fn load_secrets(
    db: &sea_orm::DatabaseConnection,
    binding_id: Uuid,
) -> Result<BTreeMap<String, String>, sea_orm::DbErr> {
    let rows = auth_binding_secret::Entity::find()
        .filter(auth_binding_secret::Column::BindingId.eq(binding_id))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|row| (row.field, row.value)).collect())
}

fn redirect_uri_transport_ok(url: &url::Url) -> bool {
    match url.scheme() {
        "https" => url.host_str().is_some(),
        "http" => url
            .host_str()
            .is_some_and(crate::auth_center::settings::is_loopback_host),
        _ => false,
    }
}

fn expected_redirect_uri(
    configured_redirect_url: &str,
    scheme: &str,
    authority: &str,
    redirect_path: &str,
) -> Result<String, String> {
    if !configured_redirect_url.is_empty() {
        let configured = url::Url::parse(configured_redirect_url)
            .map_err(|_| "Site redirect_url is invalid".to_string())?;
        if !configured.username().is_empty() || configured.password().is_some()
        {
            return Err(
                "Site redirect_url must not contain credentials".to_string()
            );
        }
        if configured.fragment().is_some() {
            return Err(
                "Site redirect_url must not contain a fragment".to_string()
            );
        }
        if !redirect_uri_transport_ok(&configured) {
            return Err(
                "Site redirect_url must use HTTPS (HTTP is only allowed for loopback)"
                    .to_string(),
            );
        }
        return Ok(configured_redirect_url.to_string());
    }
    let derived = format!("{scheme}://{authority}{redirect_path}");
    let parsed = url::Url::parse(&derived)
        .map_err(|_| "Site redirect_uri is invalid".to_string())?;
    if !redirect_uri_transport_ok(&parsed) {
        return Err(
            "Site redirect_uri must use HTTPS (HTTP is only allowed for loopback)"
                .to_string(),
        );
    }
    Ok(derived)
}

async fn validate_consumer_redirect(
    state: &AppState,
    binding: &auth_provider_binding::Model,
    redirect_uri: &str,
) -> Result<(), Response> {
    let parsed = url::Url::parse(redirect_uri).map_err(|_| {
        text_response(StatusCode::BAD_REQUEST, "Invalid redirect_uri")
    })?;
    if parsed.scheme() != "http" && parsed.scheme() != "https" {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "Invalid redirect_uri scheme",
        ));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri must not contain credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri must not contain a fragment",
        ));
    }
    if !redirect_uri_transport_ok(&parsed) {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri must use HTTPS (HTTP is only allowed for loopback)",
        ));
    }
    let expected = match binding.consumer_kind.as_str() {
        "site" => {
            let Some(site_id) = binding.consumer_id else {
                return Err(text_response(
                    StatusCode::BAD_REQUEST,
                    "Site binding has no consumer_id",
                ));
            };
            let row = site_oidc::Entity::find()
                .filter(site_oidc::Column::SiteId.eq(site_id))
                .one(&state.db)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "auth center site oidc lookup failed");
                    text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Authentication center unavailable",
                    )
                })?;
            let Some(oidc) = row else {
                return Err(text_response(
                    StatusCode::FORBIDDEN,
                    "Site does not have an OIDC configuration",
                ));
            };
            let scheme = if oidc.redirect_url.is_empty() {
                let ssl = site_ssl::Entity::find()
                    .filter(site_ssl::Column::SiteId.eq(site_id))
                    .one(&state.db)
                    .await
                    .map_err(|err| {
                        tracing::error!(error = %err, "auth center site ssl lookup failed");
                        text_response(
                            StatusCode::INTERNAL_SERVER_ERROR,
                            "Authentication center unavailable",
                        )
                    })?;
                if ssl.is_some_and(|row| row.https_enabled) {
                    "https"
                } else {
                    "http"
                }
            } else {
                "https"
            };
            expected_redirect_uri(
                &oidc.redirect_url,
                scheme,
                parsed.authority(),
                &oidc.redirect_path,
            )
            .map_err(|message| {
                text_response(StatusCode::BAD_REQUEST, &message)
            })?
        },
        "console" => {
            let base = state
                .config
                .public_url
                .as_deref()
                .or(state.config.passkey_origin.as_deref())
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| value.trim_end_matches('/'))
                .ok_or_else(|| {
                    text_response(
                        StatusCode::FORBIDDEN,
                        "Console public URL is not configured",
                    )
                })?;
            format!("{base}/api/v1/auth/oidc/{}/callback", binding.id)
        },
        "portal" => {
            let row = instance_setting::Entity::find_by_id("unified_auth")
                .one(&state.db)
                .await
                .map_err(|err| {
                    tracing::error!(error = %err, "auth center portal settings lookup failed");
                    text_response(
                        StatusCode::INTERNAL_SERVER_ERROR,
                        "Authentication center unavailable",
                    )
                })?;
            let Some(row) = row else {
                return Err(text_response(
                    StatusCode::FORBIDDEN,
                    "Portal public URL is not configured",
                ));
            };
            let parsed_settings: Value = serde_json::from_str(&row.value)
                .map_err(|_| {
                    text_response(
                        StatusCode::FORBIDDEN,
                        "Portal public URL is not configured",
                    )
                })?;
            let base = parsed_settings
                .get("public_url")
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|value| !value.is_empty())
                .map(|value| value.trim_end_matches('/'))
                .ok_or_else(|| {
                    text_response(
                        StatusCode::FORBIDDEN,
                        "Portal public URL is not configured",
                    )
                })?;
            format!("{base}/login/oidc/callback")
        },
        _ => {
            return Err(text_response(
                StatusCode::BAD_REQUEST,
                "Unsupported consumer kind",
            ));
        },
    };
    if redirect_uri != expected {
        return Err(text_response(
            StatusCode::BAD_REQUEST,
            "redirect_uri does not exactly match the consumer configuration",
        ));
    }
    Ok(())
}

fn parse_requested_scopes(
    raw: &str,
    allowed: &HashSet<String>,
) -> Result<Vec<String>, String> {
    let mut scopes = Vec::new();
    for token in raw.split_whitespace() {
        if !allowed.contains(token) {
            return Err(format!("unsupported scope '{token}'"));
        }
        if !scopes.contains(&token.to_string()) {
            scopes.push(token.to_string());
        }
    }
    if !scopes.contains(&"openid".to_string()) {
        return Err("openid scope is required".to_string());
    }
    Ok(scopes)
}

fn verify_pkce_s256(verifier: &str, challenge: &str) -> bool {
    let computed = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
    runtime::constant_time_eq(computed.as_bytes(), challenge.as_bytes())
}

fn parse_basic_auth(headers: &HeaderMap) -> Option<(String, String)> {
    let raw = headers.get(header::AUTHORIZATION)?.to_str().ok()?;
    let encoded = raw
        .strip_prefix("Basic ")
        .or_else(|| raw.strip_prefix("basic "))?;
    let decoded = STANDARD.decode(encoded.trim()).ok()?;
    let text = String::from_utf8(decoded).ok()?;
    let (id, secret) = text.split_once(':')?;
    Some((
        urlencoding::decode(id).ok()?.into_owned(),
        urlencoding::decode(secret).ok()?.into_owned(),
    ))
}

fn cookie_prefix(settings: &auth_center_setting::Model) -> &'static str {
    if settings.public_url.starts_with("https://") {
        "__Host-"
    } else {
        ""
    }
}

fn state_cookie_name(
    state: &str,
    settings: &auth_center_setting::Model,
) -> String {
    let tag: String = state
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    format!("{}{}_{}", cookie_prefix(settings), STATE_COOKIE_BASE, tag)
}

fn state_cookie(
    settings: &auth_center_setting::Model,
    name: &str,
    value: &str,
    max_age: i64,
) -> String {
    let secure = if settings.public_url.starts_with("https://") {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

fn cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
    let mut found: Option<String> = None;
    for header in headers.get_all(header::COOKIE) {
        let Ok(raw) = header.to_str() else {
            return None;
        };
        for part in raw.split(';') {
            let Some((key, value)) = part.trim().split_once('=') else {
                continue;
            };
            if key.trim() != name {
                continue;
            }
            if found.is_some() {
                return None;
            }
            found = Some(value.trim().to_string());
        }
    }
    found
}

fn append_cookie(response: &mut Response, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn clear_state_cookie(
    mut response: Response,
    settings: &auth_center_setting::Model,
    state: &str,
) -> Response {
    let name = state_cookie_name(state, settings);
    let clear = state_cookie(settings, &name, "", 0);
    append_cookie(&mut response, &clear);
    response
}

async fn authorize(
    State(state): State<AppState>,
    Query(query): Query<AuthorizeQuery>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Authentication center is not enabled",
        );
    };
    if query.response_type != "code" {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Only response_type=code is supported",
        );
    }
    if query.code_challenge.is_empty() || query.code_challenge_method != "S256"
    {
        return text_response(
            StatusCode::BAD_REQUEST,
            "PKCE S256 code_challenge is required",
        );
    }
    let client = match resolve_client(&state, &query.client_id).await {
        Ok(client) => client,
        Err(response) => return response,
    };
    if let Err(response) =
        validate_consumer_redirect(&state, &client.binding, &query.redirect_uri)
            .await
    {
        return response;
    }
    let scopes = match parse_requested_scopes(&query.scope, &client.scopes) {
        Ok(scopes) => scopes,
        Err(message) => {
            return text_response(StatusCode::BAD_REQUEST, &message);
        },
    };
    let Some(plugin) = plugin_for(&client.provider.kind) else {
        return text_response(
            StatusCode::BAD_GATEWAY,
            "Unsupported identity provider kind",
        );
    };
    let upstream_state = match runtime::random_token(32) {
        Ok(value) => value,
        Err(_) => {
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let upstream_nonce = match runtime::random_token(24) {
        Ok(value) => value,
        Err(_) => {
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let callback_uri = runtime::callback_uri(&settings.public_url);
    let start = match plugin
        .start_login(
            &client.provider.config,
            &client.config,
            &client.secrets,
            &StartLoginContext {
                redirect_uri: &callback_uri,
                state: &upstream_state,
                nonce: &upstream_nonce,
            },
        )
        .await
    {
        Ok(start) => start,
        Err(err) => {
            tracing::warn!(error = %err, "auth center provider login start failed");
            return text_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider login failed",
            );
        },
    };
    let state_hash = runtime::sha256_hex(&upstream_state);
    let now = Utc::now();
    let flow = auth_center_flow::ActiveModel {
        state_hash: Set(state_hash.clone()),
        binding_id: Set(client.binding.id),
        nonce: Set(query.nonce.clone()),
        pkce_verifier: Set(start.pkce_verifier.unwrap_or_default()),
        redirect_uri: Set(query.redirect_uri.clone()),
        client_id: Set(query.client_id.clone()),
        next: Set(String::new()),
        link_user_id: Set(None),
        scope: Set(scopes.join(" ")),
        code_challenge: Set(query.code_challenge.clone()),
        upstream_nonce: Set(upstream_nonce),
        downstream_state: Set(query.state.clone()),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(FLOW_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await;
    if let Err(err) = flow {
        tracing::error!(error = %err, "auth center flow insert failed");
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error",
        );
    }
    let cookie_name = state_cookie_name(&upstream_state, &settings);
    let cookie = state_cookie(
        &settings,
        &cookie_name,
        &upstream_state,
        FLOW_TTL_SECONDS,
    );
    let mut response = Redirect::to(&start.redirect_url).into_response();
    append_cookie(&mut response, &cookie);
    response
}

#[derive(Debug, Deserialize, Default)]
struct CallbackQuery {
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    state: Option<String>,
    #[serde(default)]
    error: Option<String>,
}

async fn callback(
    State(state): State<AppState>,
    headers: HeaderMap,
    Query(query): Query<CallbackQuery>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Authentication center is not enabled",
        );
    };
    let state_value = query.state.clone();
    let response = callback_inner(&state, &settings, &headers, query).await;
    if let Some(state_value) = state_value {
        return clear_state_cookie(response, &settings, &state_value);
    }
    response
}

async fn callback_inner(
    state: &AppState,
    settings: &auth_center_setting::Model,
    headers: &HeaderMap,
    query: CallbackQuery,
) -> Response {
    if let Some(error) = query.error {
        tracing::warn!(%error, "auth center upstream provider returned error");
        return text_response(
            StatusCode::BAD_REQUEST,
            "Identity provider login was not completed",
        );
    }
    let (Some(code), Some(state_value)) = (query.code, query.state) else {
        return text_response(StatusCode::BAD_REQUEST, "Missing code or state");
    };
    let cookie_name = state_cookie_name(&state_value, settings);
    let Some(cookie_state) = cookie_value(headers, &cookie_name) else {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Missing login state cookie",
        );
    };
    if !runtime::constant_time_eq(
        cookie_state.as_bytes(),
        state_value.as_bytes(),
    ) {
        return text_response(
            StatusCode::BAD_REQUEST,
            "Login state does not match",
        );
    }
    let state_hash = runtime::sha256_hex(&state_value);
    let row = match auth_center_flow::Entity::find_by_id(state_hash.clone())
        .one(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        _ => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Unknown login state",
            );
        },
    };
    if row.expires_at <= Utc::now() {
        return text_response(StatusCode::BAD_REQUEST, "Expired login state");
    }
    let deleted = auth_center_flow::Entity::delete_by_id(state_hash)
        .exec(&state.db)
        .await;
    match deleted {
        Ok(result) if result.rows_affected == 1 => {},
        _ => {
            return text_response(
                StatusCode::BAD_REQUEST,
                "Login state already used",
            );
        },
    }
    let binding = match auth_provider_binding::Entity::find_by_id(
        row.binding_id,
    )
    .one(&state.db)
    .await
    {
        Ok(Some(binding)) if binding.enabled => binding,
        Ok(_) => {
            return text_response(
                StatusCode::FORBIDDEN,
                "Consumer binding is disabled",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "auth center binding lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let provider = match auth_provider::Entity::find_by_id(binding.provider_id)
        .one(&state.db)
        .await
    {
        Ok(Some(provider)) if provider.enabled => provider,
        Ok(_) => {
            return text_response(
                StatusCode::FORBIDDEN,
                "Identity provider is disabled",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "auth center provider lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let Some(plugin) = plugin_for(&provider.kind) else {
        return text_response(
            StatusCode::BAD_GATEWAY,
            "Unsupported identity provider kind",
        );
    };
    let secrets = match load_secrets(&state.db, binding.id).await {
        Ok(secrets) => secrets,
        Err(err) => {
            tracing::error!(error = %err, "auth center secrets lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let normalized = match plugin
        .validate_binding_config(&binding.config, &secrets)
    {
        Ok(config) => config,
        Err(err) => {
            tracing::error!(error = %err, "auth center binding config invalid");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Identity provider misconfigured",
            );
        },
    };
    let callback_uri = runtime::callback_uri(&settings.public_url);
    let identity = match plugin
        .complete_login(
            &provider.config,
            &normalized,
            &secrets,
            &LoginCallbackContext {
                code: &code,
                redirect_uri: &callback_uri,
                nonce: &row.upstream_nonce,
                pkce_verifier: &row.pkce_verifier,
            },
        )
        .await
    {
        Ok(identity) => identity,
        Err(err) => {
            tracing::warn!(error = %err, "auth center provider login failed");
            return text_response(
                StatusCode::BAD_GATEWAY,
                "Identity provider login failed",
            );
        },
    };
    let scopes: HashSet<String> =
        row.scope.split_whitespace().map(str::to_string).collect();
    let extra_claims: Vec<String> = normalized["extra_claims"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    let mut claims = filter_claims(&identity.claims, &scopes, &extra_claims);
    let subject = runtime::normalize_subject(
        &provider.kind,
        provider.id,
        identity.issuer.as_deref(),
        &identity.subject,
    );
    claims.insert("sub".to_string(), Value::String(subject));
    let code_value = match runtime::random_token(32) {
        Ok(value) => value,
        Err(_) => {
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let code_hash = runtime::sha256_hex(&code_value);
    let now = Utc::now();
    let inserted = auth_center_code::ActiveModel {
        code_hash: Set(code_hash),
        binding_id: Set(binding.id),
        client_id: Set(row.client_id.clone()),
        redirect_uri: Set(row.redirect_uri.clone()),
        nonce: Set(row.nonce.clone()),
        code_challenge: Set(row.code_challenge.clone()),
        identity_claims: Set(Value::Object(claims)),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(CODE_TTL_SECONDS)),
        used_at: Set(None),
    }
    .insert(&state.db)
    .await;
    if let Err(err) = inserted {
        tracing::error!(error = %err, "auth center code insert failed");
        return text_response(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Internal error",
        );
    }
    let Ok(mut redirect) = url::Url::parse(&row.redirect_uri) else {
        return text_response(StatusCode::BAD_REQUEST, "Invalid redirect_uri");
    };
    {
        let mut pairs = redirect.query_pairs_mut();
        pairs.append_pair("code", &code_value);
        if !row.downstream_state.is_empty() {
            pairs.append_pair("state", &row.downstream_state);
        }
    }
    Redirect::to(redirect.as_str()).into_response()
}

// ─── Token endpoint ────────────────────────────────────────────────────────

#[derive(Debug, Deserialize, Default)]
struct TokenForm {
    #[serde(default)]
    grant_type: String,
    #[serde(default)]
    code: String,
    #[serde(default)]
    redirect_uri: String,
    #[serde(default)]
    client_id: String,
    #[serde(default)]
    client_secret: String,
    #[serde(default)]
    code_verifier: String,
}

async fn consume_code(
    state: &AppState,
    code_hash: &str,
) -> Result<bool, sea_orm::DbErr> {
    let result = state
        .db
        .execute(sea_orm::Statement::from_sql_and_values(
            state.db.get_database_backend(),
            "UPDATE auth_center_codes SET used_at = now() \
             WHERE code_hash = $1 AND used_at IS NULL",
            [code_hash.into()],
        ))
        .await?;
    Ok(result.rows_affected() == 1)
}

async fn token(
    State(state): State<AppState>,
    headers: HeaderMap,
    Form(form): Form<TokenForm>,
) -> Response {
    let Ok(settings) = load_enabled_settings(&state).await else {
        return text_response(
            StatusCode::NOT_FOUND,
            "Authentication center is not enabled",
        );
    };
    if form.grant_type != "authorization_code" || form.code.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "unsupported_grant_type",
            "Only authorization_code is supported",
        );
    }
    let (client_id, client_secret) =
        if let Some((id, secret)) = parse_basic_auth(&headers) {
            (id, secret)
        } else {
            (form.client_id.clone(), form.client_secret.clone())
        };
    let code_hash = runtime::sha256_hex(&form.code);
    let row = match auth_center_code::Entity::find_by_id(code_hash.clone())
        .one(&state.db)
        .await
    {
        Ok(Some(row)) => row,
        _ => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Invalid authorization code",
            );
        },
    };
    if row.expires_at <= Utc::now() || row.used_at.is_some() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Expired authorization code",
        );
    }
    let binding = match auth_provider_binding::Entity::find_by_id(
        row.binding_id,
    )
    .one(&state.db)
    .await
    {
        Ok(Some(binding)) if binding.enabled => binding,
        Ok(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Application authorization is no longer valid",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "auth center token binding lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let _provider = match auth_provider::Entity::find_by_id(binding.provider_id)
        .one(&state.db)
        .await
    {
        Ok(Some(provider)) if provider.enabled => provider,
        Ok(_) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Application authorization is no longer valid",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "auth center token provider lookup failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    };
    let expected_client_id = runtime::client_id_for_model(&binding);
    let expected_secret =
        runtime::client_secret_for_binding(&settings.master_secret, binding.id);
    let valid_client_id = client_id == expected_client_id;
    let valid_secret = runtime::constant_time_eq(
        client_secret.as_bytes(),
        expected_secret.as_bytes(),
    );
    if row.client_id != expected_client_id || !valid_client_id || !valid_secret
    {
        return oauth_error(
            StatusCode::UNAUTHORIZED,
            "invalid_client",
            "Invalid client credentials",
        );
    }
    if form.redirect_uri != row.redirect_uri {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "redirect_uri mismatch",
        );
    }
    if form.code_verifier.is_empty() {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "Missing code_verifier",
        );
    }
    if !verify_pkce_s256(&form.code_verifier, &row.code_challenge) {
        return oauth_error(
            StatusCode::BAD_REQUEST,
            "invalid_grant",
            "PKCE verification failed",
        );
    }
    let private_der =
        match URL_SAFE_NO_PAD.decode(&settings.private_key_der_b64) {
            Ok(bytes) => bytes,
            Err(_) => {
                tracing::error!("auth center signing key is corrupt");
                return oauth_error(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "server_error",
                    "Token signing failed",
                );
            },
        };
    let signing_key = EncodingKey::from_ec_der(&private_der);
    let mut id_claims = match row.identity_claims {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    let issuer = runtime::issuer(&settings.public_url);
    id_claims.insert("iss".to_string(), Value::String(issuer));
    id_claims.insert("aud".to_string(), Value::String(client_id.clone()));
    id_claims.insert("iat".to_string(), json!(Utc::now().timestamp()));
    id_claims.insert(
        "exp".to_string(),
        json!((Utc::now() + Duration::hours(1)).timestamp()),
    );
    if !row.nonce.is_empty() {
        id_claims.insert("nonce".to_string(), Value::String(row.nonce));
    } else {
        id_claims.remove("nonce");
    }
    let mut header = Header::new(Algorithm::ES256);
    header.kid = Some(settings.kid.clone());
    let id_token = match encode(
        &header,
        &Value::Object(id_claims),
        &signing_key,
    ) {
        Ok(token) => token,
        Err(err) => {
            tracing::error!(error = %err, "auth center token signing failed");
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Token signing failed",
            );
        },
    };
    let access_token = match runtime::random_token(32) {
        Ok(token) => token,
        Err(_) => {
            return oauth_error(
                StatusCode::INTERNAL_SERVER_ERROR,
                "server_error",
                "Token signing failed",
            );
        },
    };
    match consume_code(&state, &code_hash).await {
        Ok(true) => {},
        Ok(false) => {
            return oauth_error(
                StatusCode::BAD_REQUEST,
                "invalid_grant",
                "Authorization code already used",
            );
        },
        Err(err) => {
            tracing::error!(error = %err, "auth center code consume failed");
            return text_response(
                StatusCode::INTERNAL_SERVER_ERROR,
                "Internal error",
            );
        },
    }
    let mut response = Json(json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token
    }))
    .into_response();
    response
        .headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

fn filter_claims(
    claims: &Map<String, Value>,
    scopes: &HashSet<String>,
    extra: &[String],
) -> Map<String, Value> {
    let mut allowed: HashSet<String> =
        ["sub".to_string()].into_iter().collect();
    if scopes.contains("profile") {
        for claim in [
            "name",
            "family_name",
            "given_name",
            "middle_name",
            "nickname",
            "preferred_username",
            "profile",
            "picture",
            "website",
            "gender",
            "birthdate",
            "zoneinfo",
            "locale",
            "updated_at",
        ] {
            allowed.insert(claim.to_string());
        }
    }
    if scopes.contains("email") {
        allowed.insert("email".to_string());
        allowed.insert("email_verified".to_string());
    }
    if scopes.contains("phone") {
        allowed.insert("phone_number".to_string());
        allowed.insert("phone_number_verified".to_string());
    }
    if scopes.contains("address") {
        allowed.insert("address".to_string());
    }
    for claim in extra {
        allowed.insert(claim.clone());
    }
    let mut filtered = Map::new();
    for (name, value) in claims {
        if allowed.contains(name) {
            filtered.insert(name.clone(), value.clone());
        }
    }
    filtered
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requested_scopes_require_openid_and_configured_scopes() {
        let allowed: HashSet<String> = ["openid", "email", "profile"]
            .into_iter()
            .map(str::to_string)
            .collect();
        assert_eq!(
            parse_requested_scopes("openid email email", &allowed).unwrap(),
            vec!["openid".to_string(), "email".to_string()]
        );
        assert!(parse_requested_scopes("email", &allowed)
            .unwrap_err()
            .contains("openid"));
        assert!(parse_requested_scopes("openid admin", &allowed)
            .unwrap_err()
            .contains("unsupported scope"));
    }

    #[test]
    fn claims_are_filtered_by_scope_and_extra_claims() {
        let claims = Map::from_iter([
            ("sub".to_string(), json!("alice")),
            ("email".to_string(), json!("a@example.com")),
            ("name".to_string(), json!("Alice")),
            ("groups".to_string(), json!(["admins"])),
            ("secret".to_string(), json!("hidden")),
        ]);
        let scopes: HashSet<String> = ["openid", "email"]
            .into_iter()
            .map(str::to_string)
            .collect();
        let filtered = filter_claims(&claims, &scopes, &["groups".to_string()]);
        assert_eq!(filtered.get("sub"), Some(&json!("alice")));
        assert_eq!(filtered.get("email"), Some(&json!("a@example.com")));
        assert_eq!(filtered.get("groups"), Some(&json!(["admins"])));
        assert!(!filtered.contains_key("name"));
        assert!(!filtered.contains_key("secret"));
    }

    #[test]
    fn pkce_s256_verification_matches_runtime_hashes() {
        let verifier = "verifier-value-1234567890";
        let challenge =
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        assert!(verify_pkce_s256(verifier, &challenge));
        assert!(!verify_pkce_s256("other", &challenge));
        assert!(!verify_pkce_s256(verifier, ""));
    }

    #[test]
    fn expected_redirect_uri_requires_exact_transport() {
        assert_eq!(
            expected_redirect_uri(
                "",
                "https",
                "app.example.com",
                "/oauth2/callback"
            )
            .unwrap(),
            "https://app.example.com/oauth2/callback"
        );
        assert!(expected_redirect_uri(
            "http://app.example.com/cb",
            "https",
            "app.example.com",
            "/cb"
        )
        .is_err());
        assert_eq!(
            expected_redirect_uri("", "http", "127.0.0.1", "/cb").unwrap(),
            "http://127.0.0.1/cb"
        );
    }

    #[test]
    fn basic_auth_parser_handles_url_encoded_credentials() {
        let headers = HeaderMap::from_iter([(
            header::AUTHORIZATION,
            HeaderValue::from_static("Basic Y2xpZW50OnMzY3JldA=="),
        )]);
        assert_eq!(
            parse_basic_auth(&headers),
            Some(("client".to_string(), "s3cret".to_string()))
        );
    }
}
