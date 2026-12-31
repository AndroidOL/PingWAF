//! Console OIDC browser handshake.
//!
//! The control plane never hands the IdP tokens to the browser. The callback
//! validates the ID token, resolves/creates the console user, and redirects to
//! the SPA with a single-use code; the SPA exchanges that code for the normal
//! dashboard token pair.

use std::collections::{HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::http::{header, HeaderMap, HeaderValue};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use chrono::{Duration, Utc};
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, EntityTrait,
    PaginatorTrait, QueryFilter, QueryOrder, QuerySelect, Set, Statement,
    TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};
use uuid::Uuid;

use crate::api::auth::{issue_tokens, normalise_email, TokenResponse};
use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::oidc;
use crate::auth_center::consumer as auth_center_consumer;
use crate::auth_center::consumer::VerifiedConsoleIdentity;
use crate::models::{
    auth_source, console_auth_center_code, console_auth_center_identity,
    console_auth_center_state, console_auth_setting, console_oidc_code,
    console_oidc_provider, console_oidc_state, console_role_mapping,
    console_user_identity, role, user,
};
use crate::notify::secretbox;

const STATE_COOKIE: &str = "pingwaf_oidc_state";
const STATE_TTL_SECONDS: i64 = 600;
const CODE_TTL_SECONDS: i64 = 60;
const MAX_NEXT: usize = 2048;
const AC_COOKIE_BASE: &str = "pingwaf_console_ac_state";
const AC_PKCE_AAD_PREFIX: &str = "console-auth-center:state-pkce:";
const AC_MAX_FLOW_COOKIES: usize = 5;

#[derive(Debug, Deserialize)]
pub struct StartQuery {
    #[serde(default)]
    pub next: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct CallbackQuery {
    pub code: Option<String>,
    pub state: Option<String>,
    pub error: Option<String>,
    pub error_description: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct ExchangeRequest {
    pub code: String,
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/auth/oidc/{provider_id}/start", get(start_login))
        .route("/auth/oidc/{provider_id}/callback", get(callback))
        .route("/auth/oidc/exchange", post(exchange))
}

fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

fn hash_token(value: &str) -> String {
    let digest = Sha256::digest(value.as_bytes());
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn safe_next(raw: Option<&str>) -> String {
    let Some(value) = raw else {
        return "/dashboard".into();
    };
    let value = value.trim();
    if value.is_empty()
        || value.len() > MAX_NEXT
        || !value.starts_with('/')
        || value.starts_with("//")
        || value.starts_with("/login")
        || value.contains('\\')
        || value.chars().any(char::is_control)
    {
        "/dashboard".into()
    } else {
        value.to_string()
    }
}

fn auth_center_callback_target(code: &str) -> String {
    format!("/login/oidc/callback?code={}", urlencoding::encode(code))
}

fn public_base(state: &AppState) -> Option<String> {
    state
        .config
        .public_url
        .as_deref()
        .or(state.config.passkey_origin.as_deref())
        .map(|value| value.trim_end_matches('/').to_string())
}

fn callback_url(
    state: &AppState,
    provider_id: Uuid,
) -> Result<String, ApiError> {
    let base = public_base(state).ok_or_else(|| {
        ApiError::BadRequest(
            "console OIDC needs PINGWAF_PUBLIC_URL (or PINGWAF_PASSKEY_ORIGIN)"
                .into(),
        )
    })?;
    let callback = format!("{base}/api/v1/auth/oidc/{provider_id}/callback");
    let parsed = url::Url::parse(&callback).map_err(|_| {
        ApiError::BadRequest(
            "PINGWAF_PUBLIC_URL is not a valid absolute URL".into(),
        )
    })?;
    if parsed.scheme() != "https" && parsed.scheme() != "http" {
        return Err(ApiError::BadRequest(
            "PINGWAF_PUBLIC_URL must be an http(s) origin".into(),
        ));
    }
    Ok(callback)
}

fn secure_cookie(state: &AppState) -> bool {
    public_base(state).is_some_and(|base| base.starts_with("https://"))
        || state.config.tls_enabled
}

fn state_cookie(state: &AppState, value: &str, max_age: i64) -> String {
    let secure = if secure_cookie(state) { "; Secure" } else { "" };
    format!(
        "{STATE_COOKIE}={value}; Path=/api/v1; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

fn cookie_value(headers: &HeaderMap) -> Option<String> {
    let raw = headers.get(header::COOKIE)?.to_str().ok()?;
    raw.split(';')
        .filter_map(|part| part.trim().split_once('='))
        .find(|(name, _)| *name == STATE_COOKIE)
        .map(|(_, value)| value.to_string())
}

async fn provider(
    state: &AppState,
    provider_id: &str,
) -> Result<console_oidc_provider::Model, ApiError> {
    let id = Uuid::parse_str(provider_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    console_oidc_provider::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".into()))
}

async fn start_login(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<StartQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    let settings = crate::api::console_auth::load_settings(&state).await?;
    if !settings.oidc_enabled {
        return Err(ApiError::Forbidden(
            "console OIDC login is disabled".into(),
        )
        .with_code("auth.oidc_disabled"));
    }
    match resolve_console_oidc_target(&state, &provider_id).await? {
        ConsoleOidcTarget::Legacy(id) => {
            start_legacy_login(state, id.to_string(), query).await
        },
        ConsoleOidcTarget::AuthCenter(binding_id) => {
            start_auth_center_login(state, headers, binding_id, query).await
        },
    }
}

async fn start_legacy_login(
    state: AppState,
    provider_id: String,
    query: StartQuery,
) -> Result<Response, ApiError> {
    let provider = provider(&state, &provider_id).await?;
    if !provider.enabled {
        return Err(ApiError::Forbidden(
            "this identity provider is disabled".into(),
        )
        .with_code("auth.oidc_provider_disabled"));
    }
    let discovery = oidc::discover(&provider)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let redirect_uri = callback_url(&state, provider.id)?;
    let next = safe_next(query.next.as_deref());
    let state_value = random_token();
    let nonce = random_token();
    let scopes: Vec<String> =
        serde_json::from_value(provider.scopes.clone())
            .map_err(|err| ApiError::Internal(err.to_string()))?;
    let client_config = oidc::OidcClientConfig::from(&provider);
    let authorization = oidc::authorization_url(
        &client_config,
        &discovery,
        &scopes,
        &redirect_uri,
        &state_value,
        &nonce,
    )
    .await
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let now = Utc::now();
    console_oidc_state::ActiveModel {
        state_hash: Set(hash_token(&state_value)),
        provider_id: Set(provider.id),
        nonce: Set(nonce.clone()),
        pkce_verifier: Set(authorization.pkce_verifier),
        redirect_after: Set(next),
        link_user_id: Set(None),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(STATE_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await?;

    let mut response = Redirect::to(authorization.url.as_str()).into_response();
    let cookie = state_cookie(&state, &state_value, STATE_TTL_SECONDS);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

fn login_error(code: &str) -> Redirect {
    Redirect::to(&format!(
        "/login?error=oidc_failed&reason={}",
        urlencoding::encode(code)
    ))
}

async fn callback(
    State(state): State<AppState>,
    Path(provider_id): Path<String>,
    Query(query): Query<CallbackQuery>,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Ok(id) = Uuid::parse_str(&provider_id) {
        let legacy = console_oidc_provider::Entity::find_by_id(id)
            .one(&state.db)
            .await?;
        let binding_exists =
            auth_center_consumer::auth_center_binding_exists(&state.db, id)
                .await
                .map_err(ApiError::internal_generic)?;
        if legacy.is_some() && binding_exists {
            tracing::error!(
                provider_id = %id,
                "console OIDC provider id collides with auth-center binding"
            );
            return Ok(login_error("ambiguous_provider").into_response());
        }
        if legacy.is_none() && binding_exists {
            if !state.config.console_auth_center_enabled {
                return Ok(login_error("provider_disabled").into_response());
            }
            return callback_auth_center(state, id, query, headers).await;
        }
    }
    callback_legacy(state, &provider_id, query, headers).await
}

async fn callback_legacy(
    state: AppState,
    provider_id: &str,
    query: CallbackQuery,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(error) = query.error {
        tracing::warn!(%error, description = ?query.error_description, "console OIDC provider returned an error");
        return Ok(login_error("provider_error").into_response());
    }
    let Some(code) = query.code else {
        return Ok(login_error("missing_code").into_response());
    };
    let Some(query_state) = query.state else {
        return Ok(login_error("missing_state").into_response());
    };
    let Some(cookie_state) = cookie_value(&headers) else {
        return Ok(login_error("missing_state_cookie").into_response());
    };
    if cookie_state != query_state {
        return Ok(login_error("state_mismatch").into_response());
    }
    let provider = provider(&state, &provider_id).await?;
    if !provider.enabled {
        return Ok(login_error("provider_disabled").into_response());
    }
    let state_hash = hash_token(&query_state);
    let handshake = console_oidc_state::Entity::find_by_id(state_hash)
        .one(&state.db)
        .await?;
    let Some(handshake) = handshake else {
        return Ok(login_error("unknown_state").into_response());
    };
    if handshake.provider_id != provider.id || handshake.expires_at < Utc::now()
    {
        return Ok(login_error("expired_state").into_response());
    }
    if handshake.link_user_id.is_none()
        && !crate::api::console_auth::load_settings(&state)
            .await?
            .oidc_enabled
    {
        return Ok(login_error("provider_disabled").into_response());
    }
    // Consume before the network exchange: a replayed callback must not be
    // able to run the token exchange twice.
    let deleted =
        console_oidc_state::Entity::delete_by_id(handshake.state_hash.clone())
            .exec(&state.db)
            .await?;
    if deleted.rows_affected != 1 {
        return Ok(login_error("state_already_used").into_response());
    }

    let discovery = oidc::discover(&provider)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let redirect_uri = callback_url(&state, provider.id)?;
    let tokens = oidc::exchange_code(
        &provider,
        &discovery,
        &code,
        &redirect_uri,
        &handshake.pkce_verifier,
    )
    .await
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let id_token =
        tokens
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                ApiError::BadRequest("token response has no id_token".into())
            })?;
    let jwks = oidc::jwks(&provider, &discovery)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let claims =
        oidc::validate_id_token(&provider, &jwks, id_token, &handshake.nonce)
            .map_err(|err| ApiError::BadRequest(err.to_string()))?;

    if let Some(link_user_id) = handshake.link_user_id {
        return link_identity(&state, &provider, &claims, link_user_id).await;
    }

    let account = match resolve_identity(&state, &provider, &claims).await {
        Ok(account) => account,
        Err(err) => {
            tracing::warn!(provider_id = %provider.id, error = %err, "console OIDC login rejected");
            let reason = match err {
                ApiError::Conflict(_) => "email_conflict",
                ApiError::Forbidden(_) => "not_linked",
                _ => "login_rejected",
            };
            return Ok(login_error(reason).into_response());
        },
    };

    let code_value = random_token();
    let now = Utc::now();
    console_oidc_code::ActiveModel {
        code_hash: Set(hash_token(&code_value)),
        user_id: Set(account.id),
        provider_id: Set(Some(provider.id)),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(CODE_TTL_SECONDS)),
        used_at: Set(None),
    }
    .insert(&state.db)
    .await?;

    let next = handshake.redirect_after;
    let target = format!(
        "/login/oidc/callback?code={}&next={}",
        urlencoding::encode(&code_value),
        urlencoding::encode(&next)
    );
    let mut response = Redirect::to(&target).into_response();
    let clear = state_cookie(&state, "", 0);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

async fn exchange(
    State(state): State<AppState>,
    connect_info: Option<axum::Extension<crate::tls::ConnInfo>>,
    headers: HeaderMap,
    Json(payload): Json<ExchangeRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    if let Some(tokens) = exchange_auth_center_code(
        &state,
        &connect_info,
        &headers,
        &payload.code,
    )
    .await?
    {
        return Ok(Json(tokens));
    }
    exchange_legacy(state, connect_info, headers, Json(payload)).await
}

async fn exchange_legacy(
    state: AppState,
    connect_info: Option<axum::Extension<crate::tls::ConnInfo>>,
    headers: HeaderMap,
    Json(payload): Json<ExchangeRequest>,
) -> Result<Json<TokenResponse>, ApiError> {
    let code_hash = hash_token(payload.code.trim());
    // Consume atomically: two tabs racing the same code must not both mint a
    // session. The UPDATE is the single serialisation point.
    let row = sea_orm::ConnectionTrait::query_one(
        &state.db,
        sea_orm::Statement::from_sql_and_values(
            sea_orm::DbBackend::Postgres,
            "UPDATE console_oidc_codes SET used_at = now()              WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now()              RETURNING user_id, provider_id",
            [code_hash.into()],
        ),
    )
    .await?
    .ok_or_else(|| {
        ApiError::Unauthorized("invalid or expired OIDC code".into())
            .with_code("auth.oidc_invalid_code")
    })?;
    let user_id: Uuid = row.try_get("", "user_id")?;
    let provider_id: Option<Uuid> = row.try_get("", "provider_id")?;
    let account = user::Entity::find_by_id(user_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| {
            ApiError::Unauthorized("account no longer exists".into())
        })?;
    if account.disabled {
        return Err(ApiError::Unauthorized("account is disabled".into()));
    }
    let db = state.db.clone();
    let login_user_id = account.id;
    let login_email = account.email.clone();
    tokio::spawn(async move {
        crate::notify::login_anomaly::record_login_with_method(
            &db,
            login_user_id,
            &login_email,
            &headers,
            connect_info.map(|info| info.0.peer_addr.ip()),
            false,
            Some("oidc"),
            provider_id,
        )
        .await;
    });
    Ok(Json(issue_tokens(&state, account)?))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ConsoleOidcTarget {
    Legacy(Uuid),
    AuthCenter(Uuid),
}

/// Resolves an OIDC provider path id against both sources *before* choosing:
/// a UUID present in both the legacy Console provider table and the Auth
/// Center binding table is rejected (D-4), never silently treated as legacy.
async fn resolve_console_oidc_target(
    state: &AppState,
    raw_id: &str,
) -> Result<ConsoleOidcTarget, ApiError> {
    let id = Uuid::parse_str(raw_id)
        .map_err(|_| ApiError::BadRequest("invalid provider id".into()))?;
    let legacy = console_oidc_provider::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .is_some();
    let binding =
        auth_center_consumer::auth_center_binding_exists(&state.db, id)
            .await
            .map_err(ApiError::internal_generic)?;
    match (legacy, binding) {
        (true, true) => {
            tracing::error!(
                provider_id = %id,
                "console OIDC provider id collides with auth-center binding"
            );
            Err(ApiError::Conflict("OIDC provider id is ambiguous".into()))
        },
        (true, false) => Ok(ConsoleOidcTarget::Legacy(id)),
        (false, true) => {
            if state.config.console_auth_center_enabled {
                Ok(ConsoleOidcTarget::AuthCenter(id))
            } else {
                Err(ApiError::NotFound("provider not found".into()))
            }
        },
        (false, false) => Err(ApiError::NotFound("provider not found".into())),
    }
}

fn sanitize_log_error(raw: &str) -> String {
    let mut out = String::new();
    for (index, ch) in raw.chars().enumerate() {
        if index >= 256 {
            out.push_str("...");
            break;
        }
        if ch.is_control() || ch == '\u{2028}' || ch == '\u{2029}' {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

fn pkce_aad(state_hash: &str) -> String {
    format!("{AC_PKCE_AAD_PREFIX}{state_hash}")
}

fn seal_pkce_verifier(
    state_hash: &str,
    verifier: &str,
) -> Result<String, ApiError> {
    if verifier.is_empty() {
        return Err(ApiError::Internal(
            "console auth-center PKCE verifier is empty".into(),
        ));
    }
    if !secretbox::encryption_enabled() {
        return Err(ApiError::ServiceUnavailable(
            "console Auth Center login is unavailable: PINGWAF_SECRET_KEY is not configured"
                .into(),
        ));
    }
    secretbox::seal_string_with_aad(verifier, pkce_aad(state_hash).as_bytes())
        .ok_or_else(|| {
            ApiError::ServiceUnavailable(
                "console Auth Center login state could not be protected".into(),
            )
        })
}

fn open_pkce_verifier(
    state_hash: &str,
    stored: &str,
) -> Result<String, ApiError> {
    if !stored.starts_with("enc:v1:") {
        return Err(ApiError::Internal(
            "console auth-center login state is not encrypted".into(),
        ));
    }
    let opened = secretbox::open_string_with_aad(
        stored,
        pkce_aad(state_hash).as_bytes(),
    )
    .ok_or_else(|| {
        ApiError::Internal(
            "console auth-center login state could not be decrypted".into(),
        )
    })?;
    if opened.is_empty() {
        return Err(ApiError::Internal(
            "console auth-center PKCE verifier is empty".into(),
        ));
    }
    Ok(opened)
}

fn ac_cookie_secure(state: &AppState) -> bool {
    secure_cookie(state)
}

fn ac_cookie_name(state: &AppState, state_hash: &str) -> String {
    if ac_cookie_secure(state) {
        format!("__Host-{AC_COOKIE_BASE}_{state_hash}")
    } else {
        format!("{AC_COOKIE_BASE}_{state_hash}")
    }
}

fn ac_set_cookie(
    state: &AppState,
    name: &str,
    value: &str,
    max_age: i64,
) -> String {
    let secure = if ac_cookie_secure(state) {
        "; Secure"
    } else {
        ""
    };
    format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    )
}

fn ac_clear_cookie(state: &AppState, name: &str) -> String {
    ac_set_cookie(state, name, "", 0)
}

fn append_set_cookie(response: &mut Response, cookie: &str) {
    if let Ok(value) = HeaderValue::from_str(cookie) {
        response.headers_mut().append(header::SET_COOKIE, value);
    }
}

fn ac_cookie_value(headers: &HeaderMap, name: &str) -> Option<String> {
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

fn ac_cookie_state_hash(name: &str) -> Option<String> {
    let rest = name.strip_prefix("__Host-").unwrap_or(name);
    let prefix = format!("{AC_COOKIE_BASE}_");
    let hash = rest.strip_prefix(&prefix)?;
    if hash.len() == 64 && hash.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        Some(hash.to_ascii_lowercase())
    } else {
        None
    }
}

fn ac_matching_state_cookies(headers: &HeaderMap) -> Vec<(String, String)> {
    let mut found = Vec::new();
    for header in headers.get_all(header::COOKIE) {
        let Ok(raw) = header.to_str() else {
            continue;
        };
        for part in raw.split(';') {
            let Some((key, _)) = part.trim().split_once('=') else {
                continue;
            };
            if let Some(hash) = ac_cookie_state_hash(key.trim()) {
                found.push((key.trim().to_string(), hash));
            }
        }
    }
    found
}

fn login_error_with_cookie(
    state: &AppState,
    reason: &str,
    cookie_name: Option<&str>,
) -> Response {
    let mut response = login_error(reason).into_response();
    if let Some(name) = cookie_name {
        append_set_cookie(&mut response, &ac_clear_cookie(state, name));
    }
    response
}

fn redirect_with_cookie_clear(
    state: &AppState,
    target: &str,
    cookie_name: &str,
    extra_cookies: &[String],
) -> Response {
    let mut response = Redirect::to(target).into_response();
    for cookie in extra_cookies {
        append_set_cookie(&mut response, cookie);
    }
    append_set_cookie(&mut response, &ac_clear_cookie(state, cookie_name));
    response
}

/// Cleans expired/unknown Console Auth Center flow cookies and enforces the
/// per-browser maximum of 5 active flows (evicting the oldest state row and
/// returning its expired cookie). Only state rows are touched; identities are
/// never removed here.
async fn prune_console_flow_cookies(
    state: &AppState,
    headers: &HeaderMap,
) -> Result<Vec<String>, ApiError> {
    let candidates = ac_matching_state_cookies(headers);
    if candidates.is_empty() {
        return Ok(Vec::new());
    }
    let hashes: Vec<String> = candidates
        .iter()
        .map(|(_, hash)| hash.clone())
        .collect::<HashSet<_>>()
        .into_iter()
        .collect();
    let rows = console_auth_center_state::Entity::find()
        .filter(
            console_auth_center_state::Column::StateHash
                .is_in(hashes.iter().cloned()),
        )
        .all(&state.db)
        .await?;
    let by_hash: HashMap<String, console_auth_center_state::Model> = rows
        .into_iter()
        .map(|row| (row.state_hash.clone(), row))
        .collect();
    let now = Utc::now();
    let mut valid: Vec<(String, String, chrono::DateTime<Utc>)> = Vec::new();
    let mut clears = Vec::new();
    for (name, hash) in candidates {
        match by_hash.get(&hash) {
            Some(row) if row.expires_at > now => {
                valid.push((name, hash, row.created_at));
            },
            Some(_) => {
                console_auth_center_state::Entity::delete_by_id(hash)
                    .exec(&state.db)
                    .await?;
                clears.push(ac_clear_cookie(state, &name));
            },
            None => clears.push(ac_clear_cookie(state, &name)),
        }
    }
    valid.sort_by_key(|(_, _, created_at)| *created_at);
    let max_existing = AC_MAX_FLOW_COOKIES.saturating_sub(1);
    while valid.len() > max_existing {
        let (name, hash, _) = valid.remove(0);
        console_auth_center_state::Entity::delete_by_id(hash)
            .exec(&state.db)
            .await?;
        clears.push(ac_clear_cookie(state, &name));
    }
    Ok(clears)
}

async fn start_auth_center_login(
    state: AppState,
    headers: HeaderMap,
    binding_id: Uuid,
    query: StartQuery,
) -> Result<Response, ApiError> {
    let metadata =
        auth_center_consumer::console_binding_metadata(&state.db, binding_id)
            .await
            .map_err(ApiError::internal_generic)?;
    if metadata.is_none() {
        return Err(ApiError::Forbidden(
            "this identity provider is disabled".into(),
        )
        .with_code("auth.oidc_provider_disabled"));
    }
    let redirect_uri = callback_url(&state, binding_id)?;
    let next = safe_next(query.next.as_deref());
    let state_value = random_token();
    let nonce = random_token();
    let start = auth_center_consumer::start_console_login(
        &state.db,
        binding_id,
        &redirect_uri,
        &state_value,
        &nonce,
    )
    .await
    .map_err(|err| {
        tracing::warn!(
            binding_id = %binding_id,
            error = %sanitize_log_error(&err),
            "console auth-center login start failed"
        );
        ApiError::BadGateway(
            "identity provider login could not be started".into(),
        )
    })?
    .ok_or_else(|| {
        ApiError::Forbidden("this identity provider is disabled".into())
            .with_code("auth.oidc_provider_disabled")
    })?;
    let state_hash = hash_token(&state_value);
    let sealed = seal_pkce_verifier(&state_hash, &start.pkce_verifier)?;
    let clear_cookies = prune_console_flow_cookies(&state, &headers).await?;
    let now = Utc::now();
    console_auth_center_state::ActiveModel {
        state_hash: Set(state_hash.clone()),
        binding_id: Set(binding_id),
        nonce: Set(nonce),
        pkce_verifier: Set(sealed),
        redirect_after: Set(next),
        link_user_id: Set(None),
        initiator_admin_user_id: Set(None),
        initiator_token_version: Set(None),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(STATE_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await?;
    let mut response =
        Redirect::to(start.redirect_url.as_str()).into_response();
    for cookie in clear_cookies {
        append_set_cookie(&mut response, &cookie);
    }
    let cookie_name = ac_cookie_name(&state, &state_hash);
    append_set_cookie(
        &mut response,
        &ac_set_cookie(&state, &cookie_name, &state_value, STATE_TTL_SECONDS),
    );
    Ok(response)
}

/// Starts an explicit administrator-initiated link flow for an Auth Center
/// Console binding. Stores the initiating administrator and their current
/// token version for callback-time reauthorization (S2).
pub async fn start_auth_center_link_response(
    state: &AppState,
    admin_id: Uuid,
    target_user_id: Uuid,
    binding_id: Uuid,
    headers: &HeaderMap,
) -> Result<Response, ApiError> {
    if !state.config.console_auth_center_enabled {
        return Err(ApiError::NotFound("provider not found".into()));
    }
    let target = match user::Entity::find_by_id(target_user_id)
        .one(&state.db)
        .await?
    {
        Some(row) if row.role != role::SYSTEM => row,
        _ => return Err(ApiError::NotFound("user not found".into())),
    };
    if target.disabled || !role::is_valid(&target.role) {
        return Err(ApiError::BadRequest(
            "only an enabled console account can be linked".into(),
        ));
    }
    let admin = user::Entity::find_by_id(admin_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::Forbidden("not authorized".into()))?;
    if admin.disabled || admin.role != role::ADMIN {
        return Err(ApiError::Forbidden("not authorized".into()));
    }
    let metadata =
        auth_center_consumer::console_binding_metadata(&state.db, binding_id)
            .await
            .map_err(ApiError::internal_generic)?;
    if metadata.is_none() {
        return Err(ApiError::Conflict("provider is disabled".into()));
    }
    let redirect_uri = callback_url(state, binding_id)?;
    let state_value = random_token();
    let nonce = random_token();
    let start = auth_center_consumer::start_console_login(
        &state.db,
        binding_id,
        &redirect_uri,
        &state_value,
        &nonce,
    )
    .await
    .map_err(|err| {
        tracing::warn!(
            binding_id = %binding_id,
            error = %sanitize_log_error(&err),
            "console auth-center link start failed"
        );
        ApiError::BadGateway(
            "identity provider login could not be started".into(),
        )
    })?
    .ok_or_else(|| ApiError::Conflict("provider is disabled".into()))?;
    let state_hash = hash_token(&state_value);
    let sealed = seal_pkce_verifier(&state_hash, &start.pkce_verifier)?;
    let clear_cookies = prune_console_flow_cookies(state, headers).await?;
    let now = Utc::now();
    console_auth_center_state::ActiveModel {
        state_hash: Set(state_hash.clone()),
        binding_id: Set(binding_id),
        nonce: Set(nonce),
        pkce_verifier: Set(sealed),
        redirect_after: Set("/admin-auth?tab=users".into()),
        link_user_id: Set(Some(target_user_id)),
        initiator_admin_user_id: Set(Some(admin_id)),
        initiator_token_version: Set(Some(admin.token_version)),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(STATE_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await?;
    let mut response = Json(LinkStartView {
        url: start.redirect_url,
    })
    .into_response();
    for cookie in clear_cookies {
        append_set_cookie(&mut response, &cookie);
    }
    let cookie_name = ac_cookie_name(state, &state_hash);
    append_set_cookie(
        &mut response,
        &ac_set_cookie(state, &cookie_name, &state_value, STATE_TTL_SECONDS),
    );
    Ok(response)
}

async fn callback_auth_center(
    state: AppState,
    binding_id: Uuid,
    query: CallbackQuery,
    headers: HeaderMap,
) -> Result<Response, ApiError> {
    if let Some(error) = query.error {
        tracing::warn!(%error, "console auth-center provider returned an error");
        if let Some(query_state) = query.state.as_deref() {
            let state_hash = hash_token(query_state);
            let cookie_name = ac_cookie_name(&state, &state_hash);
            let _ = console_auth_center_state::Entity::delete_by_id(state_hash)
                .exec(&state.db)
                .await;
            return Ok(login_error_with_cookie(
                &state,
                "provider_error",
                Some(&cookie_name),
            ));
        }
        return Ok(login_error("provider_error").into_response());
    }
    let Some(query_state) = query.state else {
        return Ok(login_error("missing_state").into_response());
    };
    let state_hash = hash_token(&query_state);
    let cookie_name = ac_cookie_name(&state, &state_hash);
    let Some(code) = query.code else {
        let _ = console_auth_center_state::Entity::delete_by_id(state_hash)
            .exec(&state.db)
            .await;
        return Ok(login_error_with_cookie(
            &state,
            "missing_code",
            Some(&cookie_name),
        ));
    };
    let Some(cookie_state) = ac_cookie_value(&headers, &cookie_name) else {
        return Ok(login_error_with_cookie(
            &state,
            "missing_state_cookie",
            Some(&cookie_name),
        ));
    };
    if cookie_state != query_state {
        return Ok(login_error_with_cookie(
            &state,
            "state_mismatch",
            Some(&cookie_name),
        ));
    }

    let txn = state.db.begin().await?;
    let row = console_auth_center_state::Entity::find_by_id(state_hash.clone())
        .lock_exclusive()
        .one(&txn)
        .await?;
    let Some(row) = row else {
        return Ok(login_error_with_cookie(
            &state,
            "unknown_state",
            Some(&cookie_name),
        ));
    };
    if row.binding_id != binding_id || row.expires_at <= Utc::now() {
        let _ =
            console_auth_center_state::Entity::delete_by_id(state_hash.clone())
                .exec(&txn)
                .await;
        let _ = txn.commit().await;
        let reason = if row.binding_id != binding_id {
            "invalid_state"
        } else {
            "expired_state"
        };
        return Ok(login_error_with_cookie(&state, reason, Some(&cookie_name)));
    }
    // Consume and delete the state before any network exchange: a failed
    // token request or timeout must leave the state unusable (and delete the
    // encrypted PKCE verifier with the row).
    console_auth_center_state::Entity::delete_by_id(state_hash.clone())
        .exec(&txn)
        .await?;
    txn.commit().await?;

    let verifier = match open_pkce_verifier(&state_hash, &row.pkce_verifier) {
        Ok(value) => value,
        Err(err) => {
            tracing::warn!(
                binding_id = %binding_id,
                error = %sanitize_log_error(&err.to_string()),
                "console auth-center state decryption failed"
            );
            return Ok(login_error_with_cookie(
                &state,
                "invalid_state",
                Some(&cookie_name),
            ));
        },
    };
    let is_link = row.link_user_id.is_some();
    if !is_link {
        let policy = crate::api::console_auth::load_settings(&state).await?;
        if !policy.oidc_enabled {
            return Ok(login_error_with_cookie(
                &state,
                "provider_disabled",
                Some(&cookie_name),
            ));
        }
    }
    let metadata =
        auth_center_consumer::console_binding_metadata(&state.db, binding_id)
            .await
            .map_err(ApiError::internal_generic)?;
    if metadata.is_none() {
        return Ok(login_error_with_cookie(
            &state,
            "provider_disabled",
            Some(&cookie_name),
        ));
    }
    let redirect_uri = callback_url(&state, binding_id)?;
    let identity = match auth_center_consumer::exchange_console_code(
        &state.db,
        binding_id,
        &code,
        &redirect_uri,
        &verifier,
        &row.nonce,
    )
    .await
    {
        Ok(Some(identity)) => identity,
        Ok(None) => {
            return Ok(login_error_with_cookie(
                &state,
                "provider_disabled",
                Some(&cookie_name),
            ));
        },
        Err(err) => {
            tracing::warn!(
                binding_id = %binding_id,
                error = %sanitize_log_error(&err),
                "console auth-center token exchange failed"
            );
            return Ok(login_error_with_cookie(
                &state,
                "login_rejected",
                Some(&cookie_name),
            ));
        },
    };

    if let Some(target_user_id) = row.link_user_id {
        let admin_id = row.initiator_admin_user_id;
        let admin_version = row.initiator_token_version;
        let Some(admin_id) = admin_id else {
            tracing::warn!(
                event = "console_auth_center_identity_link_rejected",
                binding_id = %binding_id,
                link_user_id = %target_user_id,
                reason = "missing_initiator",
                "console Auth Center identity link rejected"
            );
            return Ok(redirect_with_cookie_clear(
                &state,
                "/admin-auth?tab=users&link_failed=1",
                &cookie_name,
                &[],
            ));
        };
        let Some(admin_version) = admin_version else {
            tracing::warn!(
                event = "console_auth_center_identity_link_rejected",
                binding_id = %binding_id,
                link_user_id = %target_user_id,
                reason = "missing_initiator_version",
                "console Auth Center identity link rejected"
            );
            return Ok(redirect_with_cookie_clear(
                &state,
                "/admin-auth?tab=users&link_failed=1",
                &cookie_name,
                &[],
            ));
        };
        match complete_auth_center_link(
            &state,
            binding_id,
            target_user_id,
            admin_id,
            admin_version,
            &identity,
        )
        .await?
        {
            Ok(identity_id) => {
                tracing::info!(
                    event = "console_auth_center_identity_linked",
                    initiator_admin_user_id = %admin_id,
                    link_user_id = %target_user_id,
                    binding_id = %binding_id,
                    identity_id = %identity_id,
                    issuer = %identity.issuer,
                    "console Auth Center identity linked"
                );
                return Ok(redirect_with_cookie_clear(
                    &state,
                    "/admin-auth?tab=users&linked=1",
                    &cookie_name,
                    &[],
                ));
            },
            Err(reason) => {
                tracing::warn!(
                    event = "console_auth_center_identity_link_rejected",
                    initiator_admin_user_id = %admin_id,
                    link_user_id = %target_user_id,
                    binding_id = %binding_id,
                    reason = %reason,
                    "console Auth Center identity link rejected"
                );
                return Ok(redirect_with_cookie_clear(
                    &state,
                    "/admin-auth?tab=users&link_failed=1",
                    &cookie_name,
                    &[],
                ));
            },
        }
    }

    let identity_row = console_auth_center_identity::Entity::find()
        .filter(console_auth_center_identity::Column::BindingId.eq(binding_id))
        .filter(
            console_auth_center_identity::Column::Issuer
                .eq(identity.issuer.as_str()),
        )
        .filter(
            console_auth_center_identity::Column::Subject
                .eq(identity.subject.as_str()),
        )
        .one(&state.db)
        .await?;
    let Some(identity_row) = identity_row else {
        return Ok(login_error_with_cookie(
            &state,
            "not_linked",
            Some(&cookie_name),
        ));
    };
    let account = user::Entity::find_by_id(identity_row.user_id)
        .one(&state.db)
        .await?
        .ok_or_else(|| {
            ApiError::Unauthorized("account no longer exists".into())
        })?;
    if account.disabled || !role::is_valid(&account.role) {
        return Ok(login_error_with_cookie(
            &state,
            "account_disabled",
            Some(&cookie_name),
        ));
    }
    let identity_id = identity_row.id;
    let mut ident_active: console_auth_center_identity::ActiveModel =
        identity_row.into();
    ident_active.last_login_at = Set(Some(Utc::now()));
    ident_active.update(&state.db).await?;

    let code_value = random_token();
    let code_hash = hash_token(&code_value);
    let now = Utc::now();
    console_auth_center_code::ActiveModel {
        code_hash: Set(code_hash),
        user_id: Set(account.id),
        binding_id: Set(binding_id),
        identity_id: Set(identity_id),
        token_version: Set(account.token_version),
        redirect_after: Set(row.redirect_after.clone()),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(CODE_TTL_SECONDS)),
        used_at: Set(None),
    }
    .insert(&state.db)
    .await?;
    let target = auth_center_callback_target(&code_value);
    Ok(redirect_with_cookie_clear(
        &state,
        &target,
        &cookie_name,
        &[],
    ))
}

async fn complete_auth_center_link(
    state: &AppState,
    binding_id: Uuid,
    target_user_id: Uuid,
    admin_id: Uuid,
    admin_version: i64,
    identity: &VerifiedConsoleIdentity,
) -> Result<Result<Uuid, &'static str>, ApiError> {
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let binding =
        auth_center_consumer::console_binding_metadata(&txn, binding_id)
            .await
            .map_err(ApiError::internal_generic)?;
    if binding.is_none() {
        return Ok(Err("binding_disabled"));
    }
    let admin = user::Entity::find_by_id(admin_id).one(&txn).await?;
    let Some(admin) = admin else {
        return Ok(Err("initiator_missing"));
    };
    if admin.disabled
        || admin.role != role::ADMIN
        || admin.token_version != admin_version
    {
        return Ok(Err("initiator_unauthorized"));
    }
    let target = user::Entity::find_by_id(target_user_id).one(&txn).await?;
    let Some(target) = target else {
        return Ok(Err("target_missing"));
    };
    if target.disabled
        || !role::is_valid(&target.role)
        || target.role == role::SYSTEM
    {
        return Ok(Err("target_invalid"));
    }
    let existing = console_auth_center_identity::Entity::find()
        .filter(console_auth_center_identity::Column::BindingId.eq(binding_id))
        .filter(
            console_auth_center_identity::Column::Issuer
                .eq(identity.issuer.as_str()),
        )
        .filter(
            console_auth_center_identity::Column::Subject
                .eq(identity.subject.as_str()),
        )
        .one(&txn)
        .await?;
    if existing.is_some() {
        return Ok(Err("identity_already_linked"));
    }
    let already_linked = console_auth_center_identity::Entity::find()
        .filter(console_auth_center_identity::Column::UserId.eq(target_user_id))
        .filter(console_auth_center_identity::Column::BindingId.eq(binding_id))
        .one(&txn)
        .await?;
    if already_linked.is_some() {
        return Ok(Err("user_already_linked"));
    }
    let identity_id = Uuid::new_v4();
    let now = Utc::now();
    let email_at_link: Option<String> = identity
        .email
        .as_deref()
        .map(|value| value.chars().take(320).collect());
    console_auth_center_identity::ActiveModel {
        id: Set(identity_id),
        user_id: Set(target_user_id),
        binding_id: Set(binding_id),
        issuer: Set(identity.issuer.clone()),
        subject: Set(identity.subject.clone()),
        email_at_link: Set(email_at_link),
        created_at: Set(now),
        last_login_at: Set(None),
    }
    .insert(&txn)
    .await?;
    txn.commit().await?;
    Ok(Ok(identity_id))
}

fn invalid_oidc_code_error() -> ApiError {
    ApiError::Unauthorized("invalid or expired OIDC code".into())
        .with_code("auth.oidc_invalid_code")
}

/// Re-validates every state component behind an Auth Center Console code.
/// The caller must hold the shared Console OIDC policy lock inside a
/// transaction so unlink/disable operations cannot race the exchange.
async fn validate_auth_center_code_exchange<C: ConnectionTrait>(
    conn: &C,
    user_id: Uuid,
    binding_id: Uuid,
    identity_id: Uuid,
    code_token_version: i64,
) -> Result<user::Model, ApiError> {
    let policy = console_auth_setting::Entity::find_by_id(1)
        .one(conn)
        .await?;
    if !policy.is_some_and(|row| row.oidc_enabled) {
        return Err(invalid_oidc_code_error());
    }
    let metadata = match auth_center_consumer::console_binding_metadata(
        conn, binding_id,
    )
    .await
    {
        Ok(Some(metadata)) => metadata,
        Ok(None) => return Err(invalid_oidc_code_error()),
        Err(err) => {
            tracing::warn!(
                binding_id = %binding_id,
                error = %sanitize_log_error(&err),
                "console auth-center code exchange metadata validation failed"
            );
            return Err(invalid_oidc_code_error());
        },
    };
    let Some(identity) =
        console_auth_center_identity::Entity::find_by_id(identity_id)
            .one(conn)
            .await?
    else {
        return Err(invalid_oidc_code_error());
    };
    if identity.user_id != user_id
        || identity.binding_id != binding_id
        || identity.issuer != metadata.issuer
    {
        return Err(invalid_oidc_code_error());
    }
    let Some(account) = user::Entity::find_by_id(user_id)
        .lock_exclusive()
        .one(conn)
        .await?
    else {
        return Err(invalid_oidc_code_error());
    };
    if account.disabled
        || !role::is_valid(&account.role)
        || account.token_version != code_token_version
    {
        return Err(invalid_oidc_code_error());
    }
    Ok(account)
}

async fn exchange_auth_center_code(
    state: &AppState,
    connect_info: &Option<axum::Extension<crate::tls::ConnInfo>>,
    headers: &HeaderMap,
    raw_code: &str,
) -> Result<Option<TokenResponse>, ApiError> {
    let code = raw_code.trim();
    if code.is_empty() {
        return Ok(None);
    }
    let code_hash = hash_token(code);
    if !state.config.console_auth_center_enabled {
        // Consume an already-issued Auth Center code even while the feature
        // is switched off, so re-enabling cannot revive it. Legacy codes are
        // absent from this table and fall through unchanged.
        let consumed = ConnectionTrait::query_one(
            &state.db,
            Statement::from_sql_and_values(
                state.db.get_database_backend(),
                "UPDATE console_auth_center_codes SET used_at = now() \
                 WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now() \
                 RETURNING code_hash",
                [code_hash.into()],
            ),
        )
        .await?;
        if consumed.is_some() {
            return Err(invalid_oidc_code_error());
        }
        return Ok(None);
    }
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let row = ConnectionTrait::query_one(
        &txn,
        Statement::from_sql_and_values(
            txn.get_database_backend(),
            "UPDATE console_auth_center_codes SET used_at = now() \
             WHERE code_hash = $1 AND used_at IS NULL AND expires_at > now() \
             RETURNING user_id, binding_id, identity_id, token_version, redirect_after",
            [code_hash.into()],
        ),
    )
    .await?;
    let Some(row) = row else {
        txn.commit().await?;
        return Ok(None);
    };
    let user_id: Uuid = row.try_get("", "user_id")?;
    let binding_id: Uuid = row.try_get("", "binding_id")?;
    let identity_id: Uuid = row.try_get("", "identity_id")?;
    let code_token_version: i64 = row.try_get("", "token_version")?;
    let redirect_after: String = row.try_get("", "redirect_after")?;
    let account = match validate_auth_center_code_exchange(
        &txn,
        user_id,
        binding_id,
        identity_id,
        code_token_version,
    )
    .await
    {
        Ok(account) => account,
        Err(err) => {
            // Persist the one-time consumption on failure so re-linking or
            // re-enabling later cannot revive an already redeemed code.
            txn.commit().await?;
            return Err(err);
        },
    };
    let mut tokens = match issue_tokens(state, account) {
        Ok(tokens) => tokens,
        Err(err) => {
            txn.commit().await?;
            return Err(err);
        },
    };
    tokens.redirect_after = Some(safe_next(Some(&redirect_after)));
    txn.commit().await?;
    let db = state.db.clone();
    let login_user_id = user_id;
    let login_email = tokens.user.email.clone();
    let peer = connect_info.as_ref().map(|info| info.0.peer_addr.ip());
    let headers = headers.clone();
    tokio::spawn(async move {
        crate::notify::login_anomaly::record_login_with_method(
            &db,
            login_user_id,
            &login_email,
            &headers,
            peer,
            false,
            Some("oidc"),
            Some(binding_id),
        )
        .await;
    });
    Ok(Some(tokens))
}

/// Resolves the external identity to a console account, applying JIT and role
/// mappings only to OIDC-managed users.
async fn resolve_identity(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    claims: &Value,
) -> Result<user::Model, ApiError> {
    let subject = oidc::claim_str(claims, "sub").unwrap_or_default();
    let issuer = oidc::claim_str(claims, "iss")
        .ok_or_else(|| ApiError::BadRequest("ID token has no iss".into()))?;
    if issuer != provider.issuer {
        return Err(ApiError::BadRequest("ID token issuer mismatch".into()));
    }

    if let Some(identity) = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(provider.id))
        .filter(console_user_identity::Column::Issuer.eq(issuer))
        .filter(console_user_identity::Column::Subject.eq(subject))
        .one(&state.db)
        .await?
    {
        let account = user::Entity::find_by_id(identity.user_id)
            .one(&state.db)
            .await?
            .ok_or_else(|| {
                ApiError::Unauthorized("account no longer exists".into())
            })?;
        if account.disabled {
            return Err(ApiError::Forbidden("account is disabled".into()));
        }
        let mut active_identity: console_user_identity::ActiveModel =
            identity.into();
        active_identity.last_login_at = Set(Some(Utc::now()));
        active_identity.update(&state.db).await?;

        if account.auth_source == auth_source::OIDC {
            return sync_role_for_claims(
                state,
                account.id,
                provider.id,
                claims,
            )
            .await;
        }
        return Ok(account);
    }

    if !provider.auto_provision {
        return Err(ApiError::Forbidden(
            "this external identity is not linked to a console account".into(),
        ));
    }
    let email = oidc::claim_str(claims, "email").ok_or_else(|| {
        ApiError::Forbidden("identity has no email claim".into())
    })?;
    if oidc::claim_bool(claims, "email_verified") != Some(true) {
        return Err(ApiError::Forbidden(
            "identity email is not verified".into(),
        ));
    }
    let email = normalise_email(email)?;
    let name = oidc::claim_str(claims, "name")
        .or_else(|| oidc::claim_str(claims, "preferred_username"))
        .map(|value| value.chars().take(100).collect::<String>());
    let password_sentinel = random_token();
    let password_hash =
        crate::auth::password::hash_password_offloaded(password_sentinel)
            .await
            .map_err(|err| ApiError::Internal(err.to_string()))?;
    let now = Utc::now();
    let user_id = Uuid::new_v4();
    let provider_id = provider.id;
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let role = role_for_claims(&txn, provider.id, claims).await?;
    if user::Entity::find()
        .filter(user::Column::Email.eq(email.clone()))
        .one(&txn)
        .await?
        .is_some()
    {
        return Err(ApiError::Conflict(
            "a local account with this email already exists; link the identity explicitly"
                .into(),
        ));
    }
    let account = user::ActiveModel {
        id: Set(user_id),
        email: Set(email),
        password_hash: Set(password_hash),
        auth_source: Set(auth_source::OIDC.to_string()),
        break_glass: Set(false),
        name: Set(name),
        role: Set(role),
        disabled: Set(false),
        must_change_password: Set(false),
        token_version: Set(0),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    console_user_identity::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(account.id),
        provider_id: Set(provider_id),
        issuer: Set(issuer.to_string()),
        subject: Set(subject.to_string()),
        email_at_link: Set(Some(account.email.clone())),
        created_at: Set(now),
        last_login_at: Set(Some(now)),
    }
    .insert(&txn)
    .await?;
    crate::api::console_auth::enforce_oidc_only_invariant(state, &txn).await?;
    txn.commit().await?;
    tracing::info!(user_id = %account.id, provider_id = %provider.id, "console OIDC user auto-provisioned");
    Ok(account)
}

async fn role_for_claims<C: ConnectionTrait>(
    conn: &C,
    provider_id: Uuid,
    claims: &Value,
) -> Result<String, ApiError> {
    let mappings = console_role_mapping::Entity::find()
        .filter(console_role_mapping::Column::ProviderId.eq(provider_id))
        .filter(console_role_mapping::Column::Enabled.eq(true))
        .order_by_asc(console_role_mapping::Column::Priority)
        .order_by_asc(console_role_mapping::Column::Id)
        .all(conn)
        .await?;
    for mapping in mappings {
        let Some(value) = oidc::claim_path(claims, &mapping.claim) else {
            continue;
        };
        let matched = match mapping.operator.as_str() {
            "exists" => true,
            "eq" => value_matches(value, &mapping.value),
            "contains" => value_contains(value, &mapping.value),
            "in" => {
                let candidate = value.as_str().unwrap_or_default();
                mapping
                    .value
                    .split(',')
                    .map(str::trim)
                    .any(|item| item == candidate)
            },
            _ => false,
        };
        if matched {
            return Ok(mapping.role);
        }
    }
    Err(ApiError::Forbidden(
        "no console role mapping matched this identity".into(),
    ))
}

fn value_matches(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(text) => text == expected,
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|text| text == expected)),
        Value::Bool(flag) => flag.to_string() == expected,
        Value::Number(number) => number.to_string() == expected,
        _ => false,
    }
}

fn value_contains(value: &Value, expected: &str) -> bool {
    match value {
        Value::String(text) => text.contains(expected),
        Value::Array(items) => items
            .iter()
            .any(|item| item.as_str().is_some_and(|text| text == expected)),
        _ => false,
    }
}

async fn sync_role_for_claims(
    state: &AppState,
    account_id: Uuid,
    provider_id: Uuid,
    claims: &Value,
) -> Result<user::Model, ApiError> {
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let Some(account) = user::Entity::find_by_id(account_id)
        .lock_exclusive()
        .one(&txn)
        .await?
    else {
        return Err(ApiError::Forbidden("account no longer exists".into()));
    };
    if account.disabled {
        return Err(ApiError::Forbidden("account is disabled".into()));
    }
    let mapped = role_for_claims(&txn, provider_id, claims).await?;
    if !role::is_valid(&mapped) {
        return Err(ApiError::Forbidden(
            "mapping selected an unknown role".into(),
        ));
    }
    if account.role == mapped {
        txn.commit().await?;
        return Ok(account);
    }
    if account.role == role::ADMIN && !account.disabled {
        let other_admins = user::Entity::find()
            .filter(user::Column::Role.eq(role::ADMIN))
            .filter(user::Column::Disabled.eq(false))
            .filter(user::Column::Id.ne(account.id))
            .count(&txn)
            .await?;
        if other_admins == 0 {
            return Err(ApiError::Forbidden(
                "the last enabled administrator cannot be demoted by an OIDC mapping"
                    .into(),
            ));
        }
    }
    let mut active: user::ActiveModel = account.into();
    active.role = Set(mapped);
    active.token_version = Set(active.token_version.unwrap() + 1);
    active.updated_at = Set(Utc::now());
    let updated = active.update(&txn).await?;
    crate::api::console_auth::enforce_oidc_only_invariant(state, &txn).await?;
    txn.commit().await?;
    Ok(updated)
}

/// Links an external identity to an existing local account. The caller is the
/// admin who started the flow; the state row carries that account's id.
async fn link_identity(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    claims: &Value,
    user_id: Uuid,
) -> Result<Response, ApiError> {
    let subject = oidc::claim_str(claims, "sub").unwrap_or_default();
    let issuer = oidc::claim_str(claims, "iss")
        .ok_or_else(|| ApiError::BadRequest("ID token has no iss".into()))?;
    let txn = state.db.begin().await?;
    crate::api::console_auth::lock_console_oidc_policy_guard(&txn).await?;
    let account = user::Entity::find_by_id(user_id)
        .one(&txn)
        .await?
        .ok_or_else(|| ApiError::NotFound("user not found".into()))?;
    if account.auth_source != auth_source::LOCAL {
        return Err(ApiError::BadRequest(
            "only local accounts can be linked this way".into(),
        ));
    }
    let existing = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::ProviderId.eq(provider.id))
        .filter(console_user_identity::Column::Issuer.eq(issuer))
        .filter(console_user_identity::Column::Subject.eq(subject))
        .one(&txn)
        .await?;
    if existing.is_some() {
        return Err(ApiError::Conflict(
            "this external identity is already linked".into(),
        ));
    }
    let duplicate = console_user_identity::Entity::find()
        .filter(console_user_identity::Column::UserId.eq(user_id))
        .filter(console_user_identity::Column::ProviderId.eq(provider.id))
        .one(&txn)
        .await?;
    if duplicate.is_some() {
        return Err(ApiError::Conflict(
            "this account already has an identity for this provider".into(),
        ));
    }
    let now = Utc::now();
    console_user_identity::ActiveModel {
        id: Set(Uuid::new_v4()),
        user_id: Set(user_id),
        provider_id: Set(provider.id),
        issuer: Set(issuer.to_string()),
        subject: Set(subject.to_string()),
        email_at_link: Set(oidc::claim_str(claims, "email").map(str::to_string)),
        created_at: Set(now),
        last_login_at: Set(None),
    }
    .insert(&txn)
    .await?;
    crate::api::console_auth::enforce_oidc_only_invariant(state, &txn).await?;
    txn.commit().await?;
    tracing::info!(user_id = %user_id, provider_id = %provider.id, "console OIDC identity linked");
    let mut response =
        Redirect::to("/admin-auth?tab=users&linked=1").into_response();
    let clear = state_cookie(state, "", 0);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&clear)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

/// Builds the authorization URL for an explicit link. Used by the admin API.
pub async fn start_link(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    user_id: Uuid,
) -> Result<String, ApiError> {
    let discovery = oidc::discover(provider)
        .await
        .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let redirect_uri = callback_url(state, provider.id)?;
    let state_value = random_token();
    let nonce = random_token();
    let scopes: Vec<String> =
        serde_json::from_value(provider.scopes.clone())
            .map_err(|err| ApiError::Internal(err.to_string()))?;
    let client_config = oidc::OidcClientConfig::from(provider);
    let authorization = oidc::authorization_url(
        &client_config,
        &discovery,
        &scopes,
        &redirect_uri,
        &state_value,
        &nonce,
    )
    .await
    .map_err(|err| ApiError::BadRequest(err.to_string()))?;
    let now = Utc::now();
    console_oidc_state::ActiveModel {
        state_hash: Set(hash_token(&state_value)),
        provider_id: Set(provider.id),
        nonce: Set(nonce.clone()),
        pkce_verifier: Set(authorization.pkce_verifier),
        redirect_after: Set("/admin-auth?tab=users".into()),
        link_user_id: Set(Some(user_id)),
        created_at: Set(now),
        expires_at: Set(now + Duration::seconds(STATE_TTL_SECONDS)),
    }
    .insert(&state.db)
    .await?;
    Ok(authorization.url)
}

#[derive(Debug, Serialize)]
pub struct LinkStartView {
    pub url: String,
}

/// Sets the state cookie for a link flow and returns the authorization URL as
/// JSON. The SPA navigates to it after the fetch completes, which keeps the
/// admin bearer token out of the URL.
pub async fn start_link_response(
    state: &AppState,
    provider: &console_oidc_provider::Model,
    user_id: Uuid,
) -> Result<Response, ApiError> {
    let url = start_link(state, provider, user_id).await?;
    let state_value = url
        .parse::<url::Url>()
        .ok()
        .and_then(|url| {
            url.query_pairs()
                .find(|(key, _)| key == "state")
                .map(|(_, value)| value.to_string())
        })
        .ok_or_else(|| ApiError::Internal("link URL has no state".into()))?;
    let mut response = Json(LinkStartView { url }).into_response();
    let cookie = state_cookie(state, &state_value, STATE_TTL_SECONDS);
    response.headers_mut().append(
        header::SET_COOKIE,
        HeaderValue::from_str(&cookie)
            .map_err(|err| ApiError::Internal(err.to_string()))?,
    );
    Ok(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn next_paths_cannot_become_an_open_redirect() {
        assert_eq!(safe_next(None), "/dashboard");
        assert_eq!(safe_next(Some("/sites")), "/sites");
        assert_eq!(safe_next(Some("/sites?tab=1")), "/sites?tab=1");
        assert_eq!(safe_next(Some("//evil.example")), "/dashboard");
        assert_eq!(safe_next(Some("https://evil.example")), "/dashboard");
        assert_eq!(safe_next(Some("/login?next=/sites")), "/dashboard");
        assert_eq!(safe_next(Some("/\\evil.example")), "/dashboard");
        assert_eq!(safe_next(Some("/sites\u{0007}")), "/dashboard");
        assert_eq!(safe_next(Some("/sites\nSet-Cookie: x=1")), "/dashboard");
    }

    #[test]
    fn auth_center_callback_target_never_carries_next() {
        let target = auth_center_callback_target("code/with+chars");
        assert!(target.starts_with("/login/oidc/callback?code="));
        assert!(!target.contains("next="));
        assert!(!target.contains(' '));
    }

    #[test]
    fn mapping_operators_handle_strings_and_arrays() {
        let value = json!(["admins", "ops"]);
        assert!(value_matches(&value, "admins"));
        assert!(!value_matches(&value, "dev"));
        assert!(value_contains(&value, "ops"));
        assert!(value_matches(&json!("admins"), "admins"));
        assert!(value_contains(&json!("team-admins"), "admins"));
    }

    #[test]
    fn state_hashes_are_stable_and_hex() {
        let hash = hash_token("state-value");
        assert_eq!(hash, hash_token("state-value"));
        assert_eq!(hash.len(), 64);
        assert!(hash.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(hash, hash_token("other"));
    }

    #[test]
    fn auth_center_state_cookie_names_are_per_flow_and_duplicates_fail_closed()
    {
        let hash = "a".repeat(64);
        let name = format!("__Host-{AC_COOKIE_BASE}_{hash}");
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!(
                "{name}=state-a; pingwaf_oidc_state=legacy"
            ))
            .unwrap(),
        );
        assert_eq!(
            ac_matching_state_cookies(&headers),
            vec![(name.clone(), hash.clone())]
        );
        assert_eq!(
            ac_cookie_value(&headers, &name).as_deref(),
            Some("state-a")
        );

        let mut duplicate = HeaderMap::new();
        duplicate.insert(
            header::COOKIE,
            HeaderValue::from_str(&format!("{name}=one; {name}=two")).unwrap(),
        );
        assert!(
            ac_cookie_value(&duplicate, &name).is_none(),
            "duplicate per-flow cookies must fail closed"
        );
        assert!(ac_cookie_state_hash("__Host-pingwaf_console_ac_state_nope")
            .is_none());
        assert!(ac_cookie_state_hash(&format!(
            "pingwaf_console_ac_state_{}",
            "z".repeat(64)
        ))
        .is_none());
    }

    #[test]
    fn pkce_verifier_sealing_rejects_plaintext_wrong_context_and_missing_key() {
        static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let prior = std::env::var("PINGWAF_SECRET_KEY").ok();
        std::env::set_var("PINGWAF_SECRET_KEY", "console-state-test-key");
        let state_hash = hash_token("state-a");
        let sealed = seal_pkce_verifier(&state_hash, "verifier-value").unwrap();
        assert!(sealed.starts_with("enc:v1:"));
        assert!(!sealed.contains("verifier-value"));
        assert_eq!(
            open_pkce_verifier(&state_hash, &sealed).unwrap(),
            "verifier-value"
        );
        // The ciphertext is bound to the state hash and must never accept
        // plaintext legacy values.
        assert!(open_pkce_verifier(&hash_token("state-b"), &sealed).is_err());
        assert!(open_pkce_verifier(&state_hash, "verifier-value").is_err());
        assert!(
            open_pkce_verifier(&state_hash, &format!("{sealed}AAAA")).is_err()
        );
        std::env::remove_var("PINGWAF_SECRET_KEY");
        assert!(seal_pkce_verifier(&state_hash, "another").is_err());
        assert!(open_pkce_verifier(&state_hash, &sealed).is_err());
        match prior {
            Some(value) => std::env::set_var("PINGWAF_SECRET_KEY", value),
            None => std::env::remove_var("PINGWAF_SECRET_KEY"),
        }
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use crate::api::state::AppState;
    use crate::config::ServerConfig;
    use crate::grpc::AgentRegistry;
    use crate::migration::Migrator;
    use crate::models::{
        auth_center_setting, auth_provider, auth_provider_binding,
        console_auth_center_code, console_auth_center_state, console_oidc_code,
        console_oidc_provider, console_role_mapping, console_user_identity,
    };
    use sea_orm::{ActiveModelTrait, ConnectionTrait, Database, EntityTrait};
    use sea_orm_migration::MigratorTrait;
    use serde_json::json;
    use std::sync::Arc;

    async fn test_state() -> (sea_orm::DatabaseConnection, AppState) {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_identities")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_states")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_codes")
            .await
            .unwrap();
        db.execute_unprepared(
            "UPDATE console_auth_settings SET oidc_enabled = true WHERE id = 1",
        )
        .await
        .unwrap();
        let state = AppState::new(
            db.clone(),
            ServerConfig {
                console_auth_center_enabled: true,
                public_url: Some("https://console.test".into()),
                ..Default::default()
            },
            AgentRegistry::new(),
        );
        (db, state)
    }

    async fn seed_binding(
        db: &sea_orm::DatabaseConnection,
        id: uuid::Uuid,
        name: &str,
    ) {
        let now = Utc::now();
        let provider_id = uuid::Uuid::new_v4();
        auth_provider::ActiveModel {
            id: Set(provider_id),
            name: Set(format!("{name}-{id}-provider")),
            kind: Set("oidc".into()),
            enabled: Set(true),
            config: Set(json!({"issuer": "https://idp.example.com"})),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
        auth_provider_binding::ActiveModel {
            id: Set(id),
            provider_id: Set(provider_id),
            consumer_kind: Set("console".into()),
            consumer_id: Set(None),
            enabled: Set(true),
            config: Set(json!({"client_id": "client"})),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn seed_user(
        db: &sea_orm::DatabaseConnection,
        role: &str,
        disabled: bool,
        token_version: i64,
    ) -> user::Model {
        let now = Utc::now();
        let id = uuid::Uuid::new_v4();
        user::ActiveModel {
            id: Set(id),
            email: Set(format!("{id}@example.com")),
            password_hash: Set("hash".into()),
            auth_source: Set(auth_source::LOCAL.into()),
            break_glass: Set(false),
            name: Set(None),
            role: Set(role.into()),
            disabled: Set(disabled),
            must_change_password: Set(false),
            token_version: Set(token_version),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap()
    }

    async fn reset_console_auth_rows(db: &sea_orm::DatabaseConnection) {
        db.execute_unprepared(
            "UPDATE console_auth_settings SET password_enabled = true, \
             passkey_enabled = true, oidc_enabled = false WHERE id = 1",
        )
        .await
        .unwrap();
        db.execute_unprepared("DELETE FROM console_role_mappings")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_user_identities")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_oidc_states")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_oidc_codes")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_oidc_providers")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_identities")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_states")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM console_auth_center_codes")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM auth_provider_bindings")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM auth_providers")
            .await
            .unwrap();
    }

    async fn seed_oidc_user_with_identity(
        db: &sea_orm::DatabaseConnection,
        provider_id: uuid::Uuid,
        issuer: &str,
        subject: &str,
        role_value: &str,
    ) -> (user::Model, uuid::Uuid) {
        let now = Utc::now();
        let id = uuid::Uuid::new_v4();
        let account = user::ActiveModel {
            id: Set(id),
            email: Set(format!("{id}@example.com")),
            password_hash: Set("hash".into()),
            auth_source: Set(auth_source::OIDC.into()),
            break_glass: Set(false),
            name: Set(None),
            role: Set(role_value.into()),
            disabled: Set(false),
            must_change_password: Set(false),
            token_version: Set(0),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap();
        let identity_id = uuid::Uuid::new_v4();
        console_user_identity::ActiveModel {
            id: Set(identity_id),
            user_id: Set(id),
            provider_id: Set(provider_id),
            issuer: Set(issuer.into()),
            subject: Set(subject.into()),
            email_at_link: Set(None),
            created_at: Set(now),
            last_login_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        (account, identity_id)
    }

    async fn seed_legacy_provider(
        db: &sea_orm::DatabaseConnection,
        issuer: &str,
    ) -> console_oidc_provider::Model {
        let now = Utc::now();
        let id = uuid::Uuid::new_v4();
        console_oidc_provider::ActiveModel {
            id: Set(id),
            name: Set(format!("legacy-{id}")),
            enabled: Set(true),
            issuer: Set(issuer.into()),
            client_id: Set("legacy-client".into()),
            client_secret: Set(String::new()),
            scopes: Set(json!(["openid", "email", "profile"])),
            auto_provision: Set(false),
            allow_private_network: Set(false),
            allow_insecure_http: Set(false),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap()
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn legacy_role_mapping_changes_are_serialized_with_oidc_login() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        reset_console_auth_rows(&db).await;

        let provider =
            seed_legacy_provider(&db, "https://legacy.example.com").await;
        let (account, _) = seed_oidc_user_with_identity(
            &db,
            provider.id,
            &provider.issuer,
            "subject-1",
            role::VIEWER,
        )
        .await;
        let mapping_id = uuid::Uuid::new_v4();
        let now = Utc::now();
        console_role_mapping::ActiveModel {
            id: Set(mapping_id),
            provider_id: Set(provider.id),
            claim: Set("role".into()),
            operator: Set("eq".into()),
            value: Set("admins".into()),
            role: Set(role::ADMIN.into()),
            priority: Set(1),
            enabled: Set(true),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let claims = json!({
            "iss": provider.issuer,
            "sub": "subject-1",
            "role": "admins"
        });

        // Update race: the mapping is changed to viewer in an uncommitted
        // transaction holding the shared lock. The login must wait before
        // reading the mapping and then pick up viewer, never the stale admin.
        let db_a = Database::connect(&url).await.unwrap();
        let txn_a = db_a.begin().await.unwrap();
        crate::api::console_auth::lock_console_oidc_policy_guard(&txn_a)
            .await
            .unwrap();
        txn_a
            .execute_unprepared(&format!(
                "UPDATE console_role_mappings SET role = 'viewer' WHERE id = '{mapping_id}'"
            ))
            .await
            .unwrap();
        let db_b = Database::connect(&url).await.unwrap();
        let state_b = AppState::new(
            db_b.clone(),
            ServerConfig {
                public_url: Some("https://console.test".into()),
                ..Default::default()
            },
            AgentRegistry::new(),
        );
        let provider_for_login = provider.clone();
        let claims_for_login = claims.clone();
        let login = tokio::spawn(async move {
            resolve_identity(&state_b, &provider_for_login, &claims_for_login)
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !login.is_finished(),
            "login must wait for the shared role mapping lock"
        );
        txn_a.commit().await.unwrap();
        let logged_in = login
            .await
            .unwrap()
            .expect("login should succeed after mapping update commits");
        assert_eq!(
            logged_in.role,
            role::VIEWER,
            "login must recompute the role mapping under the lock"
        );
        assert_eq!(logged_in.token_version, 0);

        // Delete race: the mapping is deleted in an uncommitted transaction
        // holding the shared lock. The login must see the deletion and fail
        // closed instead of reusing the pre-delete admin role.
        db.execute_unprepared(&format!(
            "UPDATE console_role_mappings SET role = 'admin' WHERE id = '{mapping_id}'"
        ))
        .await
        .unwrap();
        let db_a = Database::connect(&url).await.unwrap();
        let txn_a = db_a.begin().await.unwrap();
        crate::api::console_auth::lock_console_oidc_policy_guard(&txn_a)
            .await
            .unwrap();
        txn_a
            .execute_unprepared(&format!(
                "DELETE FROM console_role_mappings WHERE id = '{mapping_id}'"
            ))
            .await
            .unwrap();
        let db_b = Database::connect(&url).await.unwrap();
        let state_b = AppState::new(
            db_b.clone(),
            ServerConfig {
                public_url: Some("https://console.test".into()),
                ..Default::default()
            },
            AgentRegistry::new(),
        );
        let provider_for_login = provider.clone();
        let claims_for_login = claims.clone();
        let login = tokio::spawn(async move {
            resolve_identity(&state_b, &provider_for_login, &claims_for_login)
                .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !login.is_finished(),
            "login must wait for the shared role mapping delete lock"
        );
        txn_a.commit().await.unwrap();
        let result = login.await.unwrap();
        assert!(
            result.is_err(),
            "login must fail closed after its role mapping is deleted"
        );
        let fresh = user::Entity::find_by_id(account.id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert_eq!(fresh.role, role::VIEWER);
    }

    async fn insert_auth_center_identity(
        db: &sea_orm::DatabaseConnection,
        user_id: uuid::Uuid,
        binding_id: uuid::Uuid,
        issuer: &str,
        subject: &str,
    ) -> uuid::Uuid {
        let id = uuid::Uuid::new_v4();
        let now = Utc::now();
        console_auth_center_identity::ActiveModel {
            id: Set(id),
            user_id: Set(user_id),
            binding_id: Set(binding_id),
            issuer: Set(issuer.into()),
            subject: Set(subject.into()),
            email_at_link: Set(None),
            created_at: Set(now),
            last_login_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        id
    }

    async fn insert_auth_center_code(
        db: &sea_orm::DatabaseConnection,
        code: &str,
        user_id: uuid::Uuid,
        binding_id: uuid::Uuid,
        identity_id: uuid::Uuid,
        token_version: i64,
        redirect_after: &str,
    ) -> String {
        let now = Utc::now();
        let code_hash = hash_token(code);
        console_auth_center_code::ActiveModel {
            code_hash: Set(code_hash.clone()),
            user_id: Set(user_id),
            binding_id: Set(binding_id),
            identity_id: Set(identity_id),
            token_version: Set(token_version),
            redirect_after: Set(redirect_after.into()),
            created_at: Set(now),
            expires_at: Set(now + Duration::minutes(1)),
            used_at: Set(None),
        }
        .insert(db)
        .await
        .unwrap();
        code_hash
    }

    async fn fresh_user(
        db: &sea_orm::DatabaseConnection,
        id: uuid::Uuid,
    ) -> user::Model {
        user::Entity::find_by_id(id).one(db).await.unwrap().unwrap()
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn console_auth_center_code_exchange_revalidates_state_and_unlink_is_locked(
    ) {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        reset_console_auth_rows(&db).await;
        let now = Utc::now();
        let settings = auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut settings_active: auth_center_setting::ActiveModel =
            settings.into();
        settings_active.enabled = Set(true);
        settings_active.public_url = Set("https://console.test".into());
        settings_active.master_secret = Set("legacy-master".into());
        settings_active.private_key_der_b64 = Set("legacy-key".into());
        settings_active.jwk_x = Set("x".into());
        settings_active.jwk_y = Set("y".into());
        settings_active.kid = Set("kid".into());
        settings_active.updated_at = Set(now);
        settings_active.update(&db).await.unwrap();
        db.execute_unprepared(
            "UPDATE console_auth_settings SET oidc_enabled = true WHERE id = 1",
        )
        .await
        .unwrap();

        let binding_id = uuid::Uuid::new_v4();
        seed_binding(&db, binding_id, "binding").await;
        let binding = auth_provider_binding::Entity::find_by_id(binding_id)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let provider_id = binding.provider_id;
        let target = seed_user(&db, role::VIEWER, false, 0).await;
        let admin = seed_user(&db, role::ADMIN, false, 0).await;
        let admin_user = crate::auth::AdminUser(crate::auth::AuthUser::new(
            admin.id,
            "admin@example.com",
            "admin",
        ));
        let issuer = "https://console.test/auth-center";
        let mut identity_id = insert_auth_center_identity(
            &db,
            target.id,
            binding_id,
            issuer,
            "subject-1",
        )
        .await;
        let state = AppState::new(
            db.clone(),
            ServerConfig {
                console_auth_center_enabled: true,
                public_url: Some("https://console.test".into()),
                ..Default::default()
            },
            AgentRegistry::new(),
        );
        let connect_info: Option<axum::Extension<crate::tls::ConnInfo>> = None;
        let headers = HeaderMap::new();

        // 1) A valid code exchanges once and returns the server-side target.
        let valid_hash = insert_auth_center_code(
            &db,
            "code-valid",
            target.id,
            binding_id,
            identity_id,
            0,
            "/sites?tab=1",
        )
        .await;
        let valid_tokens = exchange_auth_center_code(
            &state,
            &connect_info,
            &headers,
            "code-valid",
        )
        .await
        .unwrap()
        .expect("valid code should exchange");
        assert_eq!(
            valid_tokens.redirect_after.as_deref(),
            Some("/sites?tab=1")
        );
        let valid_row =
            console_auth_center_code::Entity::find_by_id(valid_hash)
                .one(&db)
                .await
                .unwrap()
                .unwrap();
        assert!(valid_row.used_at.is_some());

        // 2) Unlinking the identity revokes both existing tokens and
        // unconsumed codes issued before the unlink.
        let unlink_hash = insert_auth_center_code(
            &db,
            "code-unlink",
            target.id,
            binding_id,
            identity_id,
            fresh_user(&db, target.id).await.token_version,
            "/dashboard",
        )
        .await;
        crate::api::console_auth::delete_auth_center_identity(
            State(state.clone()),
            admin_user.clone(),
            axum::extract::Path((
                target.id.to_string(),
                identity_id.to_string(),
            )),
        )
        .await
        .unwrap();
        let unlink_exchange = exchange_auth_center_code(
            &state,
            &connect_info,
            &headers,
            "code-unlink",
        )
        .await;
        assert!(
            unlink_exchange.is_err(),
            "unlinked identity must reject an old code"
        );
        let unlink_row =
            console_auth_center_code::Entity::find_by_id(unlink_hash)
                .one(&db)
                .await
                .unwrap()
                .unwrap();
        assert!(unlink_row.used_at.is_some());
        let after_unlink = fresh_user(&db, target.id).await;
        let old_claims = crate::auth::verify_token(
            &valid_tokens.access_token,
            state.jwt_secret(),
        )
        .unwrap();
        assert!(
            !crate::auth::token_version_valid(old_claims.ver, &after_unlink),
            "tokens issued before unlink must become invalid"
        );

        // Re-link for the remaining scenarios with the bumped token version.
        identity_id = insert_auth_center_identity(
            &db,
            target.id,
            binding_id,
            issuer,
            "subject-2",
        )
        .await;
        let current_version = after_unlink.token_version;

        // 3) Disabled binding.
        let binding_hash = insert_auth_center_code(
            &db,
            "code-binding-disabled",
            target.id,
            binding_id,
            identity_id,
            current_version,
            "/dashboard",
        )
        .await;
        db.execute_unprepared(&format!(
            "UPDATE auth_provider_bindings SET enabled = false WHERE id = '{binding_id}'"
        ))
        .await
        .unwrap();
        assert!(exchange_auth_center_code(
            &state,
            &connect_info,
            &headers,
            "code-binding-disabled",
        )
        .await
        .is_err());
        let binding_row =
            console_auth_center_code::Entity::find_by_id(binding_hash)
                .one(&db)
                .await
                .unwrap()
                .unwrap();
        assert!(binding_row.used_at.is_some());
        db.execute_unprepared(&format!(
            "UPDATE auth_provider_bindings SET enabled = true WHERE id = '{binding_id}'"
        ))
        .await
        .unwrap();

        // 4) Disabled provider.
        insert_auth_center_code(
            &db,
            "code-provider-disabled",
            target.id,
            binding_id,
            identity_id,
            current_version,
            "/dashboard",
        )
        .await;
        db.execute_unprepared(&format!(
            "UPDATE auth_providers SET enabled = false WHERE id = '{provider_id}'"
        ))
        .await
        .unwrap();
        assert!(exchange_auth_center_code(
            &state,
            &connect_info,
            &headers,
            "code-provider-disabled",
        )
        .await
        .is_err());
        db.execute_unprepared(&format!(
            "UPDATE auth_providers SET enabled = true WHERE id = '{provider_id}'"
        ))
        .await
        .unwrap();

        // 5) Disabled Auth Center platform settings.
        insert_auth_center_code(
            &db,
            "code-platform-disabled",
            target.id,
            binding_id,
            identity_id,
            current_version,
            "/dashboard",
        )
        .await;
        db.execute_unprepared(
            "UPDATE auth_center_settings SET enabled = false WHERE id = 1",
        )
        .await
        .unwrap();
        assert!(exchange_auth_center_code(
            &state,
            &connect_info,
            &headers,
            "code-platform-disabled",
        )
        .await
        .is_err());
        db.execute_unprepared(
            "UPDATE auth_center_settings SET enabled = true WHERE id = 1",
        )
        .await
        .unwrap();

        // 6) Disabled Console OIDC login policy.
        insert_auth_center_code(
            &db,
            "code-policy-disabled",
            target.id,
            binding_id,
            identity_id,
            current_version,
            "/dashboard",
        )
        .await;
        db.execute_unprepared(
            "UPDATE console_auth_settings SET oidc_enabled = false WHERE id = 1",
        )
        .await
        .unwrap();
        assert!(exchange_auth_center_code(
            &state,
            &connect_info,
            &headers,
            "code-policy-disabled",
        )
        .await
        .is_err());
        db.execute_unprepared(
            "UPDATE console_auth_settings SET oidc_enabled = true WHERE id = 1",
        )
        .await
        .unwrap();

        // 7) token_version changed after the code was issued.
        insert_auth_center_code(
            &db,
            "code-version-bumped",
            target.id,
            binding_id,
            identity_id,
            current_version,
            "/dashboard",
        )
        .await;
        db.execute_unprepared(&format!(
            "UPDATE users SET token_version = token_version + 1 WHERE id = '{}'",
            target.id
        ))
        .await
        .unwrap();
        assert!(exchange_auth_center_code(
            &state,
            &connect_info,
            &headers,
            "code-version-bumped",
        )
        .await
        .is_err());
        let current_version = fresh_user(&db, target.id).await.token_version;

        // 8) Feature flag off consumes an issued Auth Center code; legacy
        // codes still exchange through the original path.
        let flag_hash = insert_auth_center_code(
            &db,
            "code-flag-off",
            target.id,
            binding_id,
            identity_id,
            current_version,
            "/dashboard",
        )
        .await;
        let disabled_state = AppState::new(
            state.db.clone(),
            ServerConfig {
                console_auth_center_enabled: false,
                public_url: Some("https://console.test".into()),
                ..Default::default()
            },
            AgentRegistry::new(),
        );
        assert!(exchange_auth_center_code(
            &disabled_state,
            &connect_info,
            &headers,
            "code-flag-off",
        )
        .await
        .is_err());
        let flag_row = console_auth_center_code::Entity::find_by_id(flag_hash)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(flag_row.used_at.is_some());

        let legacy_now = Utc::now();
        console_oidc_code::ActiveModel {
            code_hash: Set(hash_token("legacy-off-code")),
            user_id: Set(target.id),
            provider_id: Set(None),
            created_at: Set(legacy_now),
            expires_at: Set(legacy_now + Duration::minutes(1)),
            used_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let legacy_tokens = exchange(
            State(disabled_state.clone()),
            None,
            HeaderMap::new(),
            Json(ExchangeRequest {
                code: "legacy-off-code".into(),
            }),
        )
        .await
        .unwrap();
        assert_eq!(legacy_tokens.0.user.id, target.id);
        assert!(legacy_tokens.0.redirect_after.is_none());

        // 9) Two independent PostgreSQL connections: an uncommitted unlink
        // holds the shared lock while exchange tries to redeem an old code.
        let race_hash = insert_auth_center_code(
            &db,
            "code-race",
            target.id,
            binding_id,
            identity_id,
            current_version,
            "/dashboard",
        )
        .await;
        let db_a = Database::connect(&url).await.unwrap();
        let txn_a = db_a.begin().await.unwrap();
        crate::api::console_auth::lock_console_oidc_policy_guard(&txn_a)
            .await
            .unwrap();
        txn_a
            .execute_unprepared(&format!(
                "DELETE FROM console_auth_center_identities WHERE id = '{identity_id}'"
            ))
            .await
            .unwrap();
        txn_a
            .execute_unprepared(&format!(
                "UPDATE users SET token_version = token_version + 1 WHERE id = '{}'",
                target.id
            ))
            .await
            .unwrap();
        let db_b = Database::connect(&url).await.unwrap();
        let state_b = AppState::new(
            db_b.clone(),
            ServerConfig {
                console_auth_center_enabled: true,
                public_url: Some("https://console.test".into()),
                ..Default::default()
            },
            AgentRegistry::new(),
        );
        let race_headers = headers.clone();
        let race = tokio::spawn(async move {
            let connect_info: Option<axum::Extension<crate::tls::ConnInfo>> =
                None;
            exchange_auth_center_code(
                &state_b,
                &connect_info,
                &race_headers,
                "code-race",
            )
            .await
        });
        tokio::time::sleep(std::time::Duration::from_millis(200)).await;
        assert!(
            !race.is_finished(),
            "exchange must wait on the shared lock held by unlink"
        );
        txn_a.commit().await.unwrap();
        let race_result =
            tokio::time::timeout(std::time::Duration::from_secs(5), race)
                .await
                .expect("exchange timed out")
                .unwrap();
        assert!(
            race_result.is_err(),
            "exchange must fail after the concurrent unlink commits"
        );
        let race_row = console_auth_center_code::Entity::find_by_id(race_hash)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(race_row.used_at.is_some());
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn concurrent_admin_links_for_same_identity_allow_only_one() {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        reset_console_auth_rows(&db).await;
        let now = Utc::now();
        let settings = auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut settings_active: auth_center_setting::ActiveModel =
            settings.into();
        settings_active.enabled = Set(true);
        settings_active.public_url = Set("https://console.test".into());
        settings_active.master_secret = Set("legacy-master".into());
        settings_active.private_key_der_b64 = Set("legacy-key".into());
        settings_active.jwk_x = Set("x".into());
        settings_active.jwk_y = Set("y".into());
        settings_active.kid = Set("kid".into());
        settings_active.updated_at = Set(now);
        settings_active.update(&db).await.unwrap();

        let binding_id = uuid::Uuid::new_v4();
        seed_binding(&db, binding_id, "binding").await;
        let admin = seed_user(&db, role::ADMIN, false, 0).await;
        let target_a = seed_user(&db, role::VIEWER, false, 0).await;
        let target_b = seed_user(&db, role::VIEWER, false, 0).await;
        let identity = VerifiedConsoleIdentity {
            issuer: "https://console.test/auth-center".into(),
            subject: "subject-race".into(),
            email: Some("race@example.com".into()),
            name: None,
            claims: json!({"sub": "subject-race"}),
        };
        let barrier = Arc::new(tokio::sync::Barrier::new(2));
        let db_a = Database::connect(&url).await.unwrap();
        let db_b = Database::connect(&url).await.unwrap();
        let make_state = |db: sea_orm::DatabaseConnection| {
            AppState::new(
                db,
                ServerConfig {
                    console_auth_center_enabled: true,
                    public_url: Some("https://console.test".into()),
                    ..Default::default()
                },
                AgentRegistry::new(),
            )
        };
        let state_a = make_state(db_a);
        let state_b = make_state(db_b);
        let barrier_a = barrier.clone();
        let barrier_b = barrier.clone();
        let identity_a = identity.clone();
        let identity_b = identity.clone();
        let task_a = tokio::spawn(async move {
            barrier_a.wait().await;
            complete_auth_center_link(
                &state_a,
                binding_id,
                target_a.id,
                admin.id,
                admin.token_version,
                &identity_a,
            )
            .await
        });
        let task_b = tokio::spawn(async move {
            barrier_b.wait().await;
            complete_auth_center_link(
                &state_b,
                binding_id,
                target_b.id,
                admin.id,
                admin.token_version,
                &identity_b,
            )
            .await
        });
        let result_a = task_a.await.unwrap().unwrap();
        let result_b = task_b.await.unwrap().unwrap();
        match (result_a, result_b) {
            (Ok(_), Err("identity_already_linked"))
            | (Err("identity_already_linked"), Ok(_)) => {},
            other => {
                panic!("exactly one concurrent link must win, got {other:?}")
            },
        }
        let count = console_auth_center_identity::Entity::find()
            .all(&db)
            .await
            .unwrap()
            .len();
        assert_eq!(count, 1);
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn console_auth_center_routes_collision_link_and_cookie_limits() {
        let (db, state) = test_state().await;
        let now = Utc::now();
        // Platform settings for binding metadata/counts.
        let settings = auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut settings_active: auth_center_setting::ActiveModel =
            settings.into();
        settings_active.enabled = Set(true);
        settings_active.public_url = Set("https://console.test".into());
        settings_active.master_secret = Set("legacy-master".into());
        settings_active.private_key_der_b64 = Set("legacy-key".into());
        settings_active.jwk_x = Set("x".into());
        settings_active.jwk_y = Set("y".into());
        settings_active.kid = Set("kid".into());
        settings_active.updated_at = Set(now);
        settings_active.update(&db).await.unwrap();

        let legacy_id = uuid::Uuid::new_v4();
        console_oidc_provider::ActiveModel {
            id: Set(legacy_id),
            name: Set(format!("legacy-{legacy_id}")),
            enabled: Set(true),
            issuer: Set("https://legacy.example.com".into()),
            client_id: Set("legacy-client".into()),
            client_secret: Set(String::new()),
            scopes: Set(json!(["openid"])),
            auto_provision: Set(false),
            allow_private_network: Set(false),
            allow_insecure_http: Set(false),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let binding_id = uuid::Uuid::new_v4();
        seed_binding(&db, binding_id, "binding").await;

        // D-4: both sources resolve to Conflict, never Legacy.
        let collision_id = uuid::Uuid::new_v4();
        console_oidc_provider::ActiveModel {
            id: Set(collision_id),
            name: Set(format!("collision-{collision_id}")),
            enabled: Set(true),
            issuer: Set("https://collision.example.com".into()),
            client_id: Set("collision-client".into()),
            client_secret: Set(String::new()),
            scopes: Set(json!(["openid"])),
            auto_provision: Set(false),
            allow_private_network: Set(false),
            allow_insecure_http: Set(false),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        seed_binding(&db, collision_id, "collision").await;
        assert_eq!(
            resolve_console_oidc_target(&state, &legacy_id.to_string())
                .await
                .unwrap(),
            ConsoleOidcTarget::Legacy(legacy_id)
        );
        assert_eq!(
            resolve_console_oidc_target(&state, &binding_id.to_string())
                .await
                .unwrap(),
            ConsoleOidcTarget::AuthCenter(binding_id)
        );
        assert!(
            resolve_console_oidc_target(&state, &collision_id.to_string())
                .await
                .is_err(),
            "same UUID in both tables must be rejected"
        );
        let disabled_state = AppState::new(
            state.db.clone(),
            ServerConfig {
                console_auth_center_enabled: false,
                ..Default::default()
            },
            AgentRegistry::new(),
        );
        assert!(
            resolve_console_oidc_target(
                &disabled_state,
                &binding_id.to_string()
            )
            .await
            .is_err(),
            "feature flag off must reject the Auth Center branch"
        );
        assert!(
            resolve_console_oidc_target(
                &disabled_state,
                &collision_id.to_string()
            )
            .await
            .is_err(),
            "collision remains rejected with the feature flag off"
        );

        // S2 link reauthorization.
        let admin = seed_user(&db, role::ADMIN, false, 0).await;
        let target = seed_user(&db, role::VIEWER, false, 0).await;
        let identity = VerifiedConsoleIdentity {
            issuer: "https://console.test/auth-center".into(),
            subject: "sub-1".into(),
            email: Some("target@example.com".into()),
            name: None,
            claims: json!({"sub": "sub-1"}),
        };
        assert_eq!(
            complete_auth_center_link(
                &state,
                binding_id,
                target.id,
                admin.id,
                admin.token_version + 1,
                &identity,
            )
            .await
            .unwrap(),
            Err("initiator_unauthorized")
        );
        let created_id = complete_auth_center_link(
            &state,
            binding_id,
            target.id,
            admin.id,
            admin.token_version,
            &identity,
        )
        .await
        .unwrap()
        .expect("link should succeed");
        assert!(console_auth_center_identity::Entity::find_by_id(created_id)
            .one(&db)
            .await
            .unwrap()
            .is_some());
        let other = seed_user(&db, role::VIEWER, false, 0).await;
        assert_eq!(
            complete_auth_center_link(
                &state,
                binding_id,
                other.id,
                admin.id,
                admin.token_version,
                &identity,
            )
            .await
            .unwrap(),
            Err("identity_already_linked")
        );
        let disabled_target = seed_user(&db, role::VIEWER, true, 0).await;
        let identity2 = VerifiedConsoleIdentity {
            issuer: identity.issuer.clone(),
            subject: "sub-2".into(),
            email: None,
            name: None,
            claims: json!({"sub": "sub-2"}),
        };
        assert_eq!(
            complete_auth_center_link(
                &state,
                binding_id,
                disabled_target.id,
                admin.id,
                admin.token_version,
                &identity2,
            )
            .await
            .unwrap(),
            Err("target_invalid")
        );
        // Bump admin token version: the stale link state must be rejected.
        let mut admin_active: user::ActiveModel = admin.into();
        admin_active.token_version = Set(1);
        admin_active.updated_at = Set(Utc::now());
        let admin = admin_active.update(&db).await.unwrap();
        assert_eq!(
            complete_auth_center_link(
                &state,
                binding_id,
                other.id,
                admin.id,
                admin.token_version - 1,
                &identity2,
            )
            .await
            .unwrap(),
            Err("initiator_unauthorized")
        );
        let demoted_admin = seed_user(&db, role::VIEWER, false, 0).await;
        assert_eq!(
            complete_auth_center_link(
                &state,
                binding_id,
                other.id,
                demoted_admin.id,
                demoted_admin.token_version,
                &identity2,
            )
            .await
            .unwrap(),
            Err("initiator_unauthorized")
        );
        let disabled_admin = seed_user(&db, role::ADMIN, true, 0).await;
        assert_eq!(
            complete_auth_center_link(
                &state,
                binding_id,
                other.id,
                disabled_admin.id,
                disabled_admin.token_version,
                &identity2,
            )
            .await
            .unwrap(),
            Err("initiator_unauthorized")
        );
        // S3: exchange returns the server-side redirect_after and is single-use.
        let code_value = "console-code-s3";
        let code_hash = hash_token(code_value);
        console_auth_center_code::ActiveModel {
            code_hash: Set(code_hash.clone()),
            user_id: Set(target.id),
            binding_id: Set(binding_id),
            identity_id: Set(created_id),
            token_version: Set(target.token_version),
            redirect_after: Set("/sites?tab=1".into()),
            created_at: Set(now),
            expires_at: Set(now + Duration::minutes(1)),
            used_at: Set(None),
        }
        .insert(&db)
        .await
        .unwrap();
        let connect_info: Option<axum::Extension<crate::tls::ConnInfo>> = None;
        let exchanged = exchange_auth_center_code(
            &state,
            &connect_info,
            &HeaderMap::new(),
            code_value,
        )
        .await
        .unwrap()
        .expect("live code should exchange");
        assert_eq!(exchanged.redirect_after.as_deref(), Some("/sites?tab=1"));
        let replayed = exchange_auth_center_code(
            &state,
            &connect_info,
            &HeaderMap::new(),
            code_value,
        )
        .await
        .unwrap();
        assert!(replayed.is_none(), "used code must not exchange twice");
        let used_row = console_auth_center_code::Entity::find_by_id(code_hash)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        assert!(used_row.used_at.is_some());
        db.execute_unprepared(
            "UPDATE auth_provider_bindings SET enabled = false",
        )
        .await
        .unwrap();
        assert_eq!(
            complete_auth_center_link(
                &state,
                binding_id,
                other.id,
                admin.id,
                admin.token_version,
                &identity2,
            )
            .await
            .unwrap(),
            Err("binding_disabled")
        );

        // D-6 cookie lifecycle: expired cookie cleared, oldest of 5 active
        // flows evicted to leave room for a new flow.
        db.execute_unprepared("DELETE FROM console_auth_center_states")
            .await
            .unwrap();
        let mut cookie_parts = Vec::new();
        for index in 0..6 {
            let state_value = format!("state-value-{index}");
            let hash = hash_token(&state_value);
            let expires = if index == 0 {
                now - Duration::minutes(1)
            } else {
                now + Duration::minutes(5)
            };
            let created = now - Duration::seconds(60 - index);
            console_auth_center_state::ActiveModel {
                state_hash: Set(hash.clone()),
                binding_id: Set(binding_id),
                nonce: Set("nonce".into()),
                pkce_verifier: Set("enc:v1:dummy".into()),
                redirect_after: Set("/dashboard".into()),
                link_user_id: Set(None),
                initiator_admin_user_id: Set(None),
                initiator_token_version: Set(None),
                created_at: Set(created),
                expires_at: Set(expires),
            }
            .insert(&db)
            .await
            .unwrap();
            let cookie_name = ac_cookie_name(&state, &hash);
            cookie_parts.push(format!("{cookie_name}={state_value}"));
        }
        let mut headers = HeaderMap::new();
        headers.insert(
            header::COOKIE,
            HeaderValue::from_str(&cookie_parts.join("; ")).unwrap(),
        );
        let cleared =
            prune_console_flow_cookies(&state, &headers).await.unwrap();
        assert_eq!(
            cleared.len(),
            2,
            "expired cookie plus oldest active flow must be cleared"
        );
        let remaining = console_auth_center_state::Entity::find()
            .all(&db)
            .await
            .unwrap();
        assert_eq!(remaining.len(), 4);
    }
}
