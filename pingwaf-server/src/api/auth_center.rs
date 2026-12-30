//! Independent unified authentication center management API (Phase 1A).
//!
//! Admin routes manage the center singleton settings, built-in provider
//! plugins, external providers and consumer bindings. Secrets are stored in
//! `auth_binding_secrets`, masked on every read, and never included in logs.
//! Site consumers can read only their own enabled bindings with site read
//! permission; console/portal selection is admin-only.

use std::collections::{BTreeMap, HashMap, HashSet};

use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use chrono::Utc;
use sea_orm::{
    ActiveModelTrait, ColumnTrait, ConnectionTrait, DatabaseConnection,
    EntityTrait, QueryFilter, QueryOrder, Set, TransactionTrait,
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use uuid::Uuid;

use crate::api::common::load_site_read;
use crate::api::error::ApiError;
use crate::api::state::AppState;
use crate::auth::AdminUser;
use crate::auth_center::settings::{
    ensure_material, normalize_public_url, MaterialInput,
};
use crate::auth_center::{plugin_for, plugin_info, plugins, SECRET_MASK};
use crate::models::{
    auth_binding_secret, auth_center_setting, auth_provider,
    auth_provider_binding, site,
};

const MAX_PROVIDER_NAME_LEN: usize = 128;
const CONSUMER_KINDS: [&str; 3] = ["console", "portal", "site"];

fn empty_object() -> Value {
    json!({})
}

/// Routes contributed to `/api/v1`.
pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/auth-center/settings",
            get(get_settings).put(update_settings),
        )
        .route("/auth-center/plugins", get(list_plugins))
        .route(
            "/auth-center/providers",
            get(list_providers).post(create_provider),
        )
        .route(
            "/auth-center/providers/{provider_id}",
            get(show_provider)
                .put(update_provider)
                .delete(delete_provider),
        )
        .route(
            "/auth-center/providers/{provider_id}/test",
            post(test_provider),
        )
        .route(
            "/auth-center/bindings",
            get(list_bindings).post(create_binding),
        )
        .route(
            "/auth-center/bindings/{binding_id}",
            get(show_binding).put(update_binding).delete(delete_binding),
        )
        .route(
            "/auth-center/bindings/{binding_id}/test",
            post(test_binding),
        )
        .route(
            "/auth-center/consumers/site/{site_id}/bindings",
            get(site_consumer_bindings),
        )
        .route(
            "/auth-center/consumers/console/bindings",
            get(console_consumer_bindings),
        )
        .route(
            "/auth-center/consumers/portal/bindings",
            get(portal_consumer_bindings),
        )
}

// ─── Settings ─────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct SettingsView {
    enabled: bool,
    public_url: String,
    master_secret_configured: bool,
    key_configured: bool,
    kid: String,
    updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize, Default)]
struct UpdateSettingsRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    public_url: Option<String>,
}

fn default_settings() -> auth_center_setting::Model {
    auth_center_setting::Model {
        id: 1,
        enabled: false,
        public_url: String::new(),
        master_secret: String::new(),
        private_key_der_b64: String::new(),
        jwk_x: String::new(),
        jwk_y: String::new(),
        kid: String::new(),
        updated_at: Utc::now(),
    }
}

async fn load_settings(
    db: &DatabaseConnection,
) -> Result<auth_center_setting::Model, ApiError> {
    Ok(auth_center_setting::Entity::find_by_id(1)
        .one(db)
        .await?
        .unwrap_or_else(default_settings))
}

fn settings_view(row: &auth_center_setting::Model) -> SettingsView {
    SettingsView {
        enabled: row.enabled,
        public_url: row.public_url.clone(),
        master_secret_configured: !row.master_secret.is_empty(),
        key_configured: !row.private_key_der_b64.is_empty()
            && !row.jwk_x.is_empty()
            && !row.jwk_y.is_empty()
            && !row.kid.is_empty(),
        kid: row.kid.clone(),
        updated_at: row.updated_at,
    }
}

async fn get_settings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<SettingsView>, ApiError> {
    let row = load_settings(&state.db).await?;
    Ok(Json(settings_view(&row)))
}

async fn update_settings(
    State(state): State<AppState>,
    _admin: AdminUser,
    Json(payload): Json<UpdateSettingsRequest>,
) -> Result<Json<SettingsView>, ApiError> {
    let current = load_settings(&state.db).await?;
    let enabled = payload.enabled.unwrap_or(current.enabled);
    let public_url = match payload.public_url {
        Some(raw) => {
            normalize_public_url(&raw).map_err(ApiError::BadRequest)?
        },
        None => current.public_url.clone(),
    };
    if enabled && public_url.is_empty() {
        return Err(ApiError::BadRequest(
            "public_url is required when the authentication center is enabled"
                .to_string(),
        ));
    }
    let material = ensure_material(MaterialInput {
        master_secret: current.master_secret.clone(),
        private_key_der_b64: current.private_key_der_b64.clone(),
        jwk_x: current.jwk_x.clone(),
        jwk_y: current.jwk_y.clone(),
        kid: current.kid.clone(),
    })
    .map_err(ApiError::internal_generic)?;
    let mut started = false;
    if enabled {
        started = state
            .auth_center_runtime
            .ensure_started(&state)
            .await
            .map_err(|message| {
                ApiError::Internal(format!(
                    "could not start authentication center: {message}"
                ))
            })?;
    }
    let now = Utc::now();
    let existing = auth_center_setting::Entity::find_by_id(1)
        .one(&state.db)
        .await;
    let existing = match existing {
        Ok(row) => row,
        Err(err) => {
            if started {
                state.auth_center_runtime.stop().await;
            }
            return Err(err.into());
        },
    };
    let row = if let Some(existing) = existing {
        let mut active: auth_center_setting::ActiveModel = existing.into();
        active.enabled = Set(enabled);
        active.public_url = Set(public_url);
        active.master_secret = Set(material.master_secret);
        active.private_key_der_b64 = Set(material.private_key_der_b64);
        active.jwk_x = Set(material.jwk_x);
        active.jwk_y = Set(material.jwk_y);
        active.kid = Set(material.kid);
        active.updated_at = Set(now);
        match active.update(&state.db).await {
            Ok(row) => row,
            Err(err) => {
                if started {
                    state.auth_center_runtime.stop().await;
                }
                return Err(err.into());
            },
        }
    } else {
        let insert = auth_center_setting::ActiveModel {
            id: Set(1),
            enabled: Set(enabled),
            public_url: Set(public_url),
            master_secret: Set(material.master_secret),
            private_key_der_b64: Set(material.private_key_der_b64),
            jwk_x: Set(material.jwk_x),
            jwk_y: Set(material.jwk_y),
            kid: Set(material.kid),
            updated_at: Set(now),
        };
        match insert.insert(&state.db).await {
            Ok(row) => row,
            Err(err) => {
                if started {
                    state.auth_center_runtime.stop().await;
                }
                return Err(err.into());
            },
        }
    };
    if !enabled {
        state.auth_center_runtime.stop().await;
    }
    Ok(Json(settings_view(&row)))
}

// ─── Plugins ──────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct PluginListView {
    plugins: Vec<crate::auth_center::PluginInfo>,
}

async fn list_plugins(_admin: AdminUser) -> Json<PluginListView> {
    Json(PluginListView {
        plugins: plugins().into_iter().map(plugin_info).collect(),
    })
}

// ─── Providers ────────────────────────────────────────────────────────────

#[derive(Clone, Debug, Default, Serialize)]
struct ProviderUsage {
    console: u64,
    portal: u64,
    site: u64,
}

#[derive(Debug, Serialize)]
struct ProviderView {
    id: Uuid,
    name: String,
    kind: String,
    enabled: bool,
    config: Value,
    usage: ProviderUsage,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Deserialize)]
struct CreateProviderRequest {
    name: String,
    kind: String,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default = "empty_object")]
    config: Value,
}

#[derive(Debug, Deserialize, Default)]
struct UpdateProviderRequest {
    #[serde(default)]
    name: Option<String>,
    #[serde(default)]
    kind: Option<String>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    config: Option<Value>,
}

fn validate_provider_name(raw: &str) -> Result<String, ApiError> {
    let name = raw.trim();
    if name.is_empty() || name.chars().count() > MAX_PROVIDER_NAME_LEN {
        return Err(ApiError::BadRequest(format!(
            "name must be 1-{MAX_PROVIDER_NAME_LEN} characters"
        )));
    }
    if crate::api::unified_auth::is_reserved_builtin_provider_name(name) {
        return Err(ApiError::BadRequest(format!(
            "'{name}' is reserved for the unified auth provider"
        )));
    }
    Ok(name.to_string())
}

fn provider_plugin(
    kind: &str,
) -> Result<&'static dyn crate::auth_center::AuthProviderPlugin, ApiError> {
    plugin_for(kind).ok_or_else(|| {
        ApiError::BadRequest(format!(
            "unsupported provider kind '{kind}'; supported kinds: oidc"
        ))
    })
}

fn provider_view(
    row: auth_provider::Model,
    usage: ProviderUsage,
) -> ProviderView {
    ProviderView {
        id: row.id,
        name: row.name,
        kind: row.kind,
        enabled: row.enabled,
        config: row.config,
        usage,
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

async fn load_provider(
    state: &AppState,
    id: Uuid,
) -> Result<auth_provider::Model, ApiError> {
    auth_provider::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("provider not found".to_string()))
}

async fn provider_usage(
    state: &AppState,
    provider_id: Option<Uuid>,
) -> Result<HashMap<Uuid, ProviderUsage>, ApiError> {
    let mut query = auth_provider_binding::Entity::find();
    if let Some(provider_id) = provider_id {
        query = query
            .filter(auth_provider_binding::Column::ProviderId.eq(provider_id));
    }
    let rows = query.all(&state.db).await?;
    let mut usage: HashMap<Uuid, ProviderUsage> = HashMap::new();
    for row in rows {
        let entry = usage.entry(row.provider_id).or_default();
        match row.consumer_kind.as_str() {
            "console" => entry.console += 1,
            "portal" => entry.portal += 1,
            "site" => entry.site += 1,
            _ => {},
        }
    }
    Ok(usage)
}

fn parse_uuid(value: &str, label: &str) -> Result<Uuid, ApiError> {
    Uuid::parse_str(value)
        .map_err(|_| ApiError::BadRequest(format!("{label} is not a uuid")))
}

async fn list_providers(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ProviderView>>, ApiError> {
    let rows = auth_provider::Entity::find()
        .order_by_asc(auth_provider::Column::Name)
        .all(&state.db)
        .await?;
    let usage = provider_usage(&state, None).await?;
    let views = rows
        .into_iter()
        .map(|row| {
            let usage = usage.get(&row.id).cloned().unwrap_or_default();
            provider_view(row, usage)
        })
        .collect();
    Ok(Json(views))
}

async fn create_provider(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(payload): Json<CreateProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    let name = validate_provider_name(&payload.name)?;
    let kind = payload.kind.trim().to_ascii_lowercase();
    let plugin = provider_plugin(&kind)?;
    let config = plugin
        .validate_provider_config(&payload.config)
        .map_err(ApiError::BadRequest)?;
    if auth_provider::Entity::find()
        .filter(auth_provider::Column::Name.eq(name.as_str()))
        .one(&state.db)
        .await?
        .is_some()
    {
        return Err(ApiError::BadRequest(format!(
            "a provider named '{name}' already exists"
        )));
    }
    let now = Utc::now();
    let row = auth_provider::ActiveModel {
        id: Set(Uuid::new_v4()),
        name: Set(name.clone()),
        kind: Set(kind.clone()),
        enabled: Set(payload.enabled.unwrap_or(true)),
        config: Set(config),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&state.db)
    .await?;
    tracing::info!(
        provider_id = %row.id,
        provider = %name,
        kind = %kind,
        by = %admin.email,
        "auth center provider created"
    );
    Ok(Json(provider_view(row, ProviderUsage::default())))
}

async fn show_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(provider_id): Path<String>,
) -> Result<Json<ProviderView>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let row = load_provider(&state, id).await?;
    let usage = provider_usage(&state, Some(id))
        .await?
        .remove(&id)
        .unwrap_or_default();
    Ok(Json(provider_view(row, usage)))
}

async fn update_provider(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(provider_id): Path<String>,
    Json(payload): Json<UpdateProviderRequest>,
) -> Result<Json<ProviderView>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let row = load_provider(&state, id).await?;
    if let Some(kind) = payload.kind.as_deref() {
        if !kind.trim().eq_ignore_ascii_case(&row.kind) {
            return Err(ApiError::BadRequest(
                "provider kind cannot be changed".to_string(),
            ));
        }
    }
    let plugin = provider_plugin(&row.kind)?;
    let name = match payload.name {
        Some(raw) => validate_provider_name(&raw)?,
        None => row.name.clone(),
    };
    if name != row.name
        && auth_provider::Entity::find()
            .filter(auth_provider::Column::Name.eq(name.as_str()))
            .one(&state.db)
            .await?
            .is_some()
    {
        return Err(ApiError::BadRequest(format!(
            "a provider named '{name}' already exists"
        )));
    }
    let config = match payload.config {
        Some(raw) => plugin
            .validate_provider_config(&raw)
            .map_err(ApiError::BadRequest)?,
        None => row.config.clone(),
    };
    let enabled = payload.enabled.unwrap_or(row.enabled);
    let mut active: auth_provider::ActiveModel = row.into();
    active.name = Set(name.clone());
    active.enabled = Set(enabled);
    active.config = Set(config);
    active.updated_at = Set(Utc::now());
    let updated = active.update(&state.db).await?;
    tracing::info!(
        provider_id = %updated.id,
        provider = %name,
        enabled,
        by = %admin.email,
        "auth center provider updated"
    );
    let usage = provider_usage(&state, Some(id))
        .await?
        .remove(&id)
        .unwrap_or_default();
    Ok(Json(provider_view(updated, usage)))
}

async fn delete_provider(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(provider_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let row = load_provider(&state, id).await?;
    let count = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ProviderId.eq(id))
        .all(&state.db)
        .await?
        .len();
    if count > 0 {
        return Err(ApiError::Conflict(format!(
            "{count} binding(s) still use this provider; remove them first"
        )));
    }
    auth_provider::Entity::delete_by_id(id)
        .exec(&state.db)
        .await?;
    tracing::info!(
        provider_id = %id,
        provider = %row.name,
        by = %admin.email,
        "auth center provider deleted"
    );
    Ok(Json(json!({ "deleted": true })))
}

async fn test_provider(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(provider_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&provider_id, "provider id")?;
    let row = load_provider(&state, id).await?;
    let plugin = provider_plugin(&row.kind)?;
    plugin
        .validate_provider_config(&row.config)
        .map_err(ApiError::BadRequest)?;
    let details = plugin
        .test_connection(&row.config, None, None)
        .await
        .map_err(|err| {
            ApiError::BadGateway(format!("connection test failed: {err}"))
        })?;
    Ok(Json(json!({
        "ok": true,
        "kind": row.kind,
        "details": details,
    })))
}

// ─── Bindings ─────────────────────────────────────────────────────────────

#[derive(Debug, Serialize)]
struct BindingView {
    id: Uuid,
    provider_id: Uuid,
    provider_name: String,
    provider_kind: String,
    consumer_kind: String,
    consumer_id: Option<Uuid>,
    enabled: bool,
    config: Value,
    secrets: Map<String, Value>,
    created_at: chrono::DateTime<Utc>,
    updated_at: chrono::DateTime<Utc>,
}

#[derive(Debug, Serialize)]
struct ConsumerBindingView {
    id: Uuid,
    provider_id: Uuid,
    provider_name: String,
    provider_kind: String,
}

#[derive(Debug, Deserialize, Default)]
struct BindingQuery {
    #[serde(default)]
    consumer_kind: Option<String>,
    #[serde(default)]
    consumer_id: Option<String>,
}

#[derive(Debug, Deserialize)]
struct CreateBindingRequest {
    provider_id: Uuid,
    consumer_kind: String,
    #[serde(default)]
    consumer_id: Option<Uuid>,
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default = "empty_object")]
    config: Value,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

#[derive(Debug, Deserialize, Default)]
struct UpdateBindingRequest {
    #[serde(default)]
    enabled: Option<bool>,
    #[serde(default)]
    config: Option<Value>,
    #[serde(default)]
    secrets: BTreeMap<String, String>,
}

fn normalize_consumer_kind(raw: &str) -> Result<String, ApiError> {
    let kind = raw.trim().to_ascii_lowercase();
    if !CONSUMER_KINDS.contains(&kind.as_str()) {
        return Err(ApiError::BadRequest(
            "consumer_kind must be console, portal or site".to_string(),
        ));
    }
    Ok(kind)
}

fn validate_consumer_target(
    consumer_kind: &str,
    consumer_id: Option<Uuid>,
) -> Result<String, ApiError> {
    let kind = normalize_consumer_kind(consumer_kind)?;
    match kind.as_str() {
        "site" => {
            if consumer_id.is_none() {
                return Err(ApiError::BadRequest(
                    "consumer_id is required for site bindings".to_string(),
                ));
            }
        },
        _ => {
            if consumer_id.is_some() {
                return Err(ApiError::BadRequest(
                    "consumer_id must be omitted for console/portal bindings"
                        .to_string(),
                ));
            }
        },
    }
    Ok(kind)
}

fn mask_binding_secrets(
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    secrets: &BTreeMap<String, String>,
) -> Map<String, Value> {
    let mut masked = Map::new();
    for field in plugin.secret_fields() {
        let value = secrets
            .get(*field)
            .filter(|value| !value.is_empty())
            .map(|_| SECRET_MASK)
            .unwrap_or("");
        masked.insert((*field).to_string(), Value::String(value.to_string()));
    }
    masked
}

/// Applies mask round-trip semantics to submitted binding secrets:
/// omitted keeps stored, `"***"` keeps a stored secret (and is refused when
/// none exists), `""` clears, any other value replaces.
fn merge_binding_secrets(
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    submitted: &BTreeMap<String, String>,
    existing: &BTreeMap<String, String>,
    creating: bool,
) -> Result<BTreeMap<String, String>, ApiError> {
    for key in submitted.keys() {
        if !plugin.secret_fields().contains(&key.as_str()) {
            return Err(ApiError::BadRequest(format!(
                "unknown secret field '{key}'"
            )));
        }
    }
    let mut merged = existing.clone();
    for field in plugin.secret_fields() {
        let Some(raw) = submitted.get(*field) else {
            continue;
        };
        if raw == SECRET_MASK {
            let has_stored =
                existing.get(*field).is_some_and(|value| !value.is_empty());
            if creating || !has_stored {
                return Err(ApiError::BadRequest(format!(
                    "secret field '{field}' is masked but no stored value exists"
                )));
            }
            continue;
        }
        if raw.is_empty() {
            merged.remove(*field);
        } else {
            merged.insert((*field).to_string(), raw.clone());
        }
    }
    Ok(merged)
}

async fn load_binding_secrets(
    db: &DatabaseConnection,
    binding_id: Uuid,
) -> Result<BTreeMap<String, String>, ApiError> {
    let rows = auth_binding_secret::Entity::find()
        .filter(auth_binding_secret::Column::BindingId.eq(binding_id))
        .all(db)
        .await?;
    Ok(rows.into_iter().map(|row| (row.field, row.value)).collect())
}

async fn replace_binding_secrets<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    secrets: &BTreeMap<String, String>,
) -> Result<(), ApiError> {
    auth_binding_secret::Entity::delete_many()
        .filter(auth_binding_secret::Column::BindingId.eq(binding_id))
        .exec(db)
        .await?;
    for field in plugin.secret_fields() {
        let Some(value) = secrets.get(*field) else {
            continue;
        };
        if value.is_empty() {
            continue;
        }
        auth_binding_secret::ActiveModel {
            binding_id: Set(binding_id),
            field: Set((*field).to_string()),
            value: Set(value.clone()),
        }
        .insert(db)
        .await?;
    }
    Ok(())
}

fn binding_view(
    row: auth_provider_binding::Model,
    provider: &auth_provider::Model,
    plugin: &dyn crate::auth_center::AuthProviderPlugin,
    secrets: &BTreeMap<String, String>,
) -> BindingView {
    BindingView {
        id: row.id,
        provider_id: row.provider_id,
        provider_name: provider.name.clone(),
        provider_kind: provider.kind.clone(),
        consumer_kind: row.consumer_kind,
        consumer_id: row.consumer_id,
        enabled: row.enabled,
        config: row.config,
        secrets: mask_binding_secrets(plugin, secrets),
        created_at: row.created_at,
        updated_at: row.updated_at,
    }
}

async fn load_binding(
    state: &AppState,
    id: Uuid,
) -> Result<auth_provider_binding::Model, ApiError> {
    auth_provider_binding::Entity::find_by_id(id)
        .one(&state.db)
        .await?
        .ok_or_else(|| ApiError::NotFound("binding not found".to_string()))
}

async fn find_target_binding<C: ConnectionTrait>(
    db: &C,
    provider_id: Uuid,
    consumer_kind: &str,
    consumer_id: Option<Uuid>,
) -> Result<Option<auth_provider_binding::Model>, ApiError> {
    let mut query = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ProviderId.eq(provider_id))
        .filter(auth_provider_binding::Column::ConsumerKind.eq(consumer_kind));
    query = match consumer_id {
        Some(id) => {
            query.filter(auth_provider_binding::Column::ConsumerId.eq(id))
        },
        None => {
            query.filter(auth_provider_binding::Column::ConsumerId.is_null())
        },
    };
    Ok(query.one(db).await?)
}

async fn list_bindings(
    State(state): State<AppState>,
    _admin: AdminUser,
    Query(query): Query<BindingQuery>,
) -> Result<Json<Vec<BindingView>>, ApiError> {
    let mut find = auth_provider_binding::Entity::find();
    if let Some(raw) = query.consumer_kind.as_deref() {
        let kind = normalize_consumer_kind(raw)?;
        find =
            find.filter(auth_provider_binding::Column::ConsumerKind.eq(kind));
    }
    if let Some(raw) = query.consumer_id.as_deref() {
        let id = parse_uuid(raw, "consumer id")?;
        find = find.filter(auth_provider_binding::Column::ConsumerId.eq(id));
    }
    let rows = find
        .order_by_asc(auth_provider_binding::Column::ConsumerKind)
        .order_by_asc(auth_provider_binding::Column::CreatedAt)
        .order_by_asc(auth_provider_binding::Column::Id)
        .all(&state.db)
        .await?;
    let providers: HashMap<Uuid, auth_provider::Model> =
        auth_provider::Entity::find()
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| (row.id, row))
            .collect();
    let mut views = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(provider) = providers.get(&row.provider_id) else {
            continue;
        };
        let plugin = provider_plugin(&provider.kind)?;
        let secrets = load_binding_secrets(&state.db, row.id).await?;
        views.push(binding_view(row, provider, plugin, &secrets));
    }
    Ok(Json(views))
}

async fn create_binding(
    State(state): State<AppState>,
    admin: AdminUser,
    Json(payload): Json<CreateBindingRequest>,
) -> Result<Json<BindingView>, ApiError> {
    let kind =
        validate_consumer_target(&payload.consumer_kind, payload.consumer_id)?;
    if kind == "site" {
        let site_id = payload.consumer_id.expect("validated site id");
        if site::Entity::find_by_id(site_id)
            .one(&state.db)
            .await?
            .is_none()
        {
            return Err(ApiError::NotFound("site not found".to_string()));
        }
    }
    let provider = load_provider(&state, payload.provider_id).await?;
    let plugin = provider_plugin(&provider.kind)?;
    if plugin.validate_provider_config(&provider.config).is_err() {
        return Err(ApiError::BadRequest(
            "provider configuration is invalid; update it first".to_string(),
        ));
    }
    let merged_secrets = merge_binding_secrets(
        plugin,
        &payload.secrets,
        &BTreeMap::new(),
        true,
    )?;
    let config = plugin
        .validate_binding_config(&payload.config, &merged_secrets)
        .map_err(ApiError::BadRequest)?;
    if find_target_binding(&state.db, provider.id, &kind, payload.consumer_id)
        .await?
        .is_some()
    {
        return Err(ApiError::BadRequest(
            "a binding for this provider and consumer already exists"
                .to_string(),
        ));
    }
    if kind == "site" {
        let occupied = auth_provider_binding::Entity::find()
            .filter(auth_provider_binding::Column::ConsumerKind.eq("site"))
            .filter(
                auth_provider_binding::Column::ConsumerId
                    .eq(payload.consumer_id.expect("validated site id")),
            )
            .one(&state.db)
            .await?;
        if occupied.is_some() {
            return Err(ApiError::Conflict(
                "this site already has an identity provider binding; update or remove it first"
                    .to_string(),
            ));
        }
    }
    let now = Utc::now();
    let binding_id = Uuid::new_v4();
    let txn = state.db.begin().await?;
    let row = auth_provider_binding::ActiveModel {
        id: Set(binding_id),
        provider_id: Set(provider.id),
        consumer_kind: Set(kind.clone()),
        consumer_id: Set(payload.consumer_id),
        enabled: Set(payload.enabled.unwrap_or(false)),
        config: Set(config),
        created_at: Set(now),
        updated_at: Set(now),
    }
    .insert(&txn)
    .await?;
    replace_binding_secrets(&txn, binding_id, plugin, &merged_secrets).await?;
    txn.commit().await?;
    tracing::info!(
        binding_id = %binding_id,
        provider_id = %provider.id,
        consumer_kind = %kind,
        by = %admin.email,
        "auth center binding created"
    );
    Ok(Json(binding_view(row, &provider, plugin, &merged_secrets)))
}

async fn show_binding(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(binding_id): Path<String>,
) -> Result<Json<BindingView>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let row = load_binding(&state, id).await?;
    let provider = load_provider(&state, row.provider_id).await?;
    let plugin = provider_plugin(&provider.kind)?;
    let secrets = load_binding_secrets(&state.db, id).await?;
    Ok(Json(binding_view(row, &provider, plugin, &secrets)))
}

async fn update_binding(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(binding_id): Path<String>,
    Json(payload): Json<UpdateBindingRequest>,
) -> Result<Json<BindingView>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let row = load_binding(&state, id).await?;
    let provider = load_provider(&state, row.provider_id).await?;
    let plugin = provider_plugin(&provider.kind)?;
    let existing = load_binding_secrets(&state.db, id).await?;
    let merged_secrets =
        merge_binding_secrets(plugin, &payload.secrets, &existing, false)?;
    let config = match payload.config {
        Some(raw) => raw,
        None => row.config.clone(),
    };
    let config = plugin
        .validate_binding_config(&config, &merged_secrets)
        .map_err(ApiError::BadRequest)?;
    let enabled = payload.enabled.unwrap_or(row.enabled);
    let now = Utc::now();
    let txn = state.db.begin().await?;
    let mut active: auth_provider_binding::ActiveModel = row.into();
    active.enabled = Set(enabled);
    active.config = Set(config);
    active.updated_at = Set(now);
    let updated = active.update(&txn).await?;
    replace_binding_secrets(&txn, id, plugin, &merged_secrets).await?;
    txn.commit().await?;
    tracing::info!(
        binding_id = %id,
        provider_id = %provider.id,
        enabled,
        by = %admin.email,
        "auth center binding updated"
    );
    Ok(Json(binding_view(
        updated,
        &provider,
        plugin,
        &merged_secrets,
    )))
}

async fn delete_binding(
    State(state): State<AppState>,
    admin: AdminUser,
    Path(binding_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let row = load_binding(&state, id).await?;
    auth_provider_binding::Entity::delete_by_id(id)
        .exec(&state.db)
        .await?;
    tracing::info!(
        binding_id = %id,
        provider_id = %row.provider_id,
        by = %admin.email,
        "auth center binding deleted"
    );
    Ok(Json(json!({ "deleted": true })))
}

async fn test_binding(
    State(state): State<AppState>,
    _admin: AdminUser,
    Path(binding_id): Path<String>,
) -> Result<Json<Value>, ApiError> {
    let id = parse_uuid(&binding_id, "binding id")?;
    let row = load_binding(&state, id).await?;
    let provider = load_provider(&state, row.provider_id).await?;
    let plugin = provider_plugin(&provider.kind)?;
    let secrets = load_binding_secrets(&state.db, id).await?;
    plugin
        .validate_binding_config(&row.config, &secrets)
        .map_err(ApiError::BadRequest)?;
    let details = plugin
        .test_connection(&provider.config, Some(&row.config), Some(&secrets))
        .await
        .map_err(|err| {
            ApiError::BadGateway(format!("connection test failed: {err}"))
        })?;
    Ok(Json(json!({
        "ok": true,
        "kind": provider.kind,
        "details": details,
    })))
}

async fn consumer_binding_views(
    state: &AppState,
    consumer_kind: &str,
    consumer_id: Option<Uuid>,
) -> Result<Vec<ConsumerBindingView>, ApiError> {
    let mut query = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ConsumerKind.eq(consumer_kind))
        .filter(auth_provider_binding::Column::Enabled.eq(true));
    query = match consumer_id {
        Some(id) => {
            query.filter(auth_provider_binding::Column::ConsumerId.eq(id))
        },
        None => {
            query.filter(auth_provider_binding::Column::ConsumerId.is_null())
        },
    };
    let rows = query
        .order_by_asc(auth_provider_binding::Column::CreatedAt)
        .order_by_asc(auth_provider_binding::Column::Id)
        .all(&state.db)
        .await?;
    let provider_ids: HashSet<Uuid> =
        rows.iter().map(|row| row.provider_id).collect();
    if provider_ids.is_empty() {
        return Ok(Vec::new());
    }
    let providers: HashMap<Uuid, auth_provider::Model> =
        auth_provider::Entity::find()
            .filter(auth_provider::Column::Id.is_in(provider_ids))
            .all(&state.db)
            .await?
            .into_iter()
            .map(|row| (row.id, row))
            .collect();
    let mut views = Vec::with_capacity(rows.len());
    for row in rows {
        let Some(provider) = providers.get(&row.provider_id) else {
            continue;
        };
        views.push(ConsumerBindingView {
            id: row.id,
            provider_id: row.provider_id,
            provider_name: provider.name.clone(),
            provider_kind: provider.kind.clone(),
        });
    }
    Ok(views)
}

async fn site_consumer_bindings(
    State(state): State<AppState>,
    current: crate::auth::AuthUser,
    Path(site_id): Path<String>,
) -> Result<Json<Vec<ConsumerBindingView>>, ApiError> {
    let id = parse_uuid(&site_id, "site id")?;
    load_site_read(&state.db, id, &current).await?;
    let views = consumer_binding_views(&state, "site", Some(id)).await?;
    Ok(Json(views))
}

async fn console_consumer_bindings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ConsumerBindingView>>, ApiError> {
    let views = consumer_binding_views(&state, "console", None).await?;
    Ok(Json(views))
}

async fn portal_consumer_bindings(
    State(state): State<AppState>,
    _admin: AdminUser,
) -> Result<Json<Vec<ConsumerBindingView>>, ApiError> {
    let views = consumer_binding_views(&state, "portal", None).await?;
    Ok(Json(views))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth_center::plugin_for;

    fn oidc() -> &'static dyn crate::auth_center::AuthProviderPlugin {
        plugin_for("oidc").unwrap()
    }

    #[test]
    fn provider_names_are_trimmed_bounded_and_reserved_names_rejected() {
        assert_eq!(validate_provider_name("  keycloak  ").unwrap(), "keycloak");
        assert!(validate_provider_name("   ").is_err());
        assert!(
            validate_provider_name(&"x".repeat(MAX_PROVIDER_NAME_LEN + 1))
                .is_err()
        );
        assert!(validate_provider_name("PingWAF Unified Auth").is_err());
    }

    #[test]
    fn consumer_target_shapes_are_validated() {
        assert_eq!(
            validate_consumer_target("CONSOLE", None).unwrap(),
            "console"
        );
        assert_eq!(validate_consumer_target("portal", None).unwrap(), "portal");
        let site_id = Uuid::new_v4();
        assert_eq!(
            validate_consumer_target("site", Some(site_id)).unwrap(),
            "site"
        );
        assert!(validate_consumer_target("console", Some(site_id)).is_err());
        assert!(validate_consumer_target("portal", Some(site_id)).is_err());
        assert!(validate_consumer_target("site", None).is_err());
        assert!(validate_consumer_target("unknown", None).is_err());
    }

    #[test]
    fn secret_masks_never_echo_stored_values() {
        let secrets = BTreeMap::from([(
            "client_secret".to_string(),
            "super-secret".to_string(),
        )]);
        let masked = mask_binding_secrets(oidc(), &secrets);
        assert_eq!(masked.get("client_secret"), Some(&json!(SECRET_MASK)));
        assert!(!format!("{masked:?}").contains("super-secret"));

        let empty = mask_binding_secrets(oidc(), &BTreeMap::new());
        assert_eq!(empty.get("client_secret"), Some(&json!("")));
    }

    #[test]
    fn secret_merge_supports_mask_clear_and_replacement() {
        let existing = BTreeMap::from([(
            "client_secret".to_string(),
            "old-secret".to_string(),
        )]);
        let keep = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([(
                "client_secret".to_string(),
                SECRET_MASK.to_string(),
            )]),
            &existing,
            false,
        )
        .unwrap();
        assert_eq!(
            keep.get("client_secret").map(String::as_str),
            Some("old-secret")
        );

        let clear = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([("client_secret".to_string(), String::new())]),
            &existing,
            false,
        )
        .unwrap();
        assert!(clear.is_empty());

        let replace = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([(
                "client_secret".to_string(),
                "new-secret".to_string(),
            )]),
            &existing,
            false,
        )
        .unwrap();
        assert_eq!(
            replace.get("client_secret").map(String::as_str),
            Some("new-secret")
        );

        let create_mask = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([(
                "client_secret".to_string(),
                SECRET_MASK.to_string(),
            )]),
            &BTreeMap::new(),
            true,
        );
        assert!(create_mask.is_err());
    }

    #[test]
    fn unknown_secret_fields_are_rejected() {
        let result = merge_binding_secrets(
            oidc(),
            &BTreeMap::from([("password".to_string(), "x".to_string())]),
            &BTreeMap::new(),
            true,
        );
        assert!(result
            .unwrap_err()
            .to_string()
            .contains("unknown secret field"));
    }
    #[tokio::test]
    #[ignore = "requires PostgreSQL via PINGWAF_TEST_DATABASE_URL"]
    async fn settings_providers_and_bindings_round_trip_with_masked_secrets() {
        use crate::auth::{AdminUser, AuthUser};
        use crate::config::ServerConfig;
        use crate::grpc::AgentRegistry;
        use sea_orm::{ConnectOptions, Database};

        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").unwrap();
        let mut opts = ConnectOptions::new(url);
        opts.max_connections(1)
            .min_connections(1)
            .sqlx_logging(false);
        let db = Database::connect(opts).await.unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_center_settings (
                id integer PRIMARY KEY,
                enabled boolean NOT NULL DEFAULT false,
                public_url text NOT NULL DEFAULT '',
                master_secret text NOT NULL DEFAULT '',
                private_key_der_b64 text NOT NULL DEFAULT '',
                jwk_x text NOT NULL DEFAULT '',
                jwk_y text NOT NULL DEFAULT '',
                kid text NOT NULL DEFAULT '',
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_providers (
                id uuid PRIMARY KEY,
                name text NOT NULL UNIQUE,
                kind text NOT NULL,
                enabled boolean NOT NULL DEFAULT true,
                config jsonb NOT NULL DEFAULT '{}'::jsonb,
                created_at timestamptz NOT NULL,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_provider_bindings (
                id uuid PRIMARY KEY,
                provider_id uuid NOT NULL,
                consumer_kind text NOT NULL,
                consumer_id uuid,
                enabled boolean NOT NULL DEFAULT false,
                config jsonb NOT NULL DEFAULT '{}'::jsonb,
                created_at timestamptz NOT NULL,
                updated_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_binding_secrets (
                binding_id uuid NOT NULL,
                field text NOT NULL,
                value text NOT NULL DEFAULT '',
                PRIMARY KEY (binding_id, field)
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_center_flows (
                state_hash text PRIMARY KEY,
                binding_id uuid NOT NULL,
                nonce text NOT NULL DEFAULT '',
                pkce_verifier text NOT NULL DEFAULT '',
                redirect_uri text NOT NULL DEFAULT '',
                client_id text NOT NULL DEFAULT '',
                next text NOT NULL DEFAULT '',
                link_user_id uuid,
                created_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL
            )",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "CREATE TEMP TABLE auth_center_codes (
                code_hash text PRIMARY KEY,
                binding_id uuid NOT NULL,
                client_id text NOT NULL,
                redirect_uri text NOT NULL,
                nonce text NOT NULL DEFAULT '',
                code_challenge text NOT NULL DEFAULT '',
                identity_claims jsonb NOT NULL DEFAULT '{}'::jsonb,
                created_at timestamptz NOT NULL,
                expires_at timestamptz NOT NULL,
                used_at timestamptz
            )",
        )
        .await
        .unwrap();

        let state = AppState::new(
            db.clone(),
            ServerConfig::default(),
            AgentRegistry::new(),
        );
        let admin = || {
            AdminUser(AuthUser::new(
                Uuid::new_v4(),
                "admin@example.com",
                "admin",
            ))
        };

        let Json(view) =
            get_settings(State(state.clone()), admin()).await.unwrap();
        assert!(!view.enabled);
        assert!(!view.key_configured);

        let Json(updated) = update_settings(
            State(state.clone()),
            admin(),
            Json(UpdateSettingsRequest {
                enabled: Some(true),
                public_url: Some("auth.pingwaf.local/".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(updated.public_url, "https://auth.pingwaf.local");
        assert!(updated.master_secret_configured);
        assert!(updated.key_configured);
        let kid = updated.kid.clone();
        assert!(!kid.is_empty());

        let Json(again) = update_settings(
            State(state.clone()),
            admin(),
            Json(UpdateSettingsRequest {
                enabled: Some(true),
                public_url: Some("auth.pingwaf.local".to_string()),
            }),
        )
        .await
        .unwrap();
        assert_eq!(again.kid, kid, "material must stay stable on later saves");

        let Json(plugin_list) = list_plugins(admin()).await;
        assert!(plugin_list.plugins.iter().any(|p| p.kind == "oidc"));

        let Json(provider) = create_provider(
            State(state.clone()),
            admin(),
            Json(CreateProviderRequest {
                name: "keycloak".to_string(),
                kind: "oidc".to_string(),
                enabled: None,
                config: json!({"issuer": "https://idp.example.com/realms/main"}),
            }),
        )
        .await
        .unwrap();
        assert_eq!(
            provider.config["issuer"],
            "https://idp.example.com/realms/main"
        );
        assert_eq!(provider.usage.console, 0);

        let duplicate = create_provider(
            State(state.clone()),
            admin(),
            Json(CreateProviderRequest {
                name: "keycloak".to_string(),
                kind: "oidc".to_string(),
                enabled: None,
                config: json!({"issuer": "https://idp.example.com/realms/main"}),
            }),
        )
        .await;
        assert!(duplicate.is_err());

        let Json(binding) = create_binding(
            State(state.clone()),
            admin(),
            Json(CreateBindingRequest {
                provider_id: provider.id,
                consumer_kind: "console".to_string(),
                consumer_id: None,
                enabled: Some(true),
                config: json!({
                    "client_id": "pingwaf",
                    "scopes": ["email"]
                }),
                secrets: BTreeMap::from([(
                    "client_secret".to_string(),
                    "top-secret".to_string(),
                )]),
            }),
        )
        .await
        .unwrap();
        assert_eq!(binding.consumer_kind, "console");
        assert_eq!(binding.secrets["client_secret"], SECRET_MASK);
        assert!(!format!("{binding:?}").contains("top-secret"));
        assert_eq!(binding.config["scopes"], json!(["openid", "email"]));

        let stored = load_binding_secrets(&db, binding.id).await.unwrap();
        assert_eq!(
            stored.get("client_secret").map(String::as_str),
            Some("top-secret")
        );

        let duplicate_binding = create_binding(
            State(state.clone()),
            admin(),
            Json(CreateBindingRequest {
                provider_id: provider.id,
                consumer_kind: "console".to_string(),
                consumer_id: None,
                enabled: Some(true),
                config: json!({"client_id": "pingwaf"}),
                secrets: BTreeMap::new(),
            }),
        )
        .await;
        assert!(duplicate_binding.is_err());

        let Json(kept) = update_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
            Json(UpdateBindingRequest {
                enabled: Some(true),
                config: None,
                secrets: BTreeMap::from([(
                    "client_secret".to_string(),
                    SECRET_MASK.to_string(),
                )]),
            }),
        )
        .await
        .unwrap();
        assert_eq!(kept.secrets["client_secret"], SECRET_MASK);
        let stored = load_binding_secrets(&db, binding.id).await.unwrap();
        assert_eq!(
            stored.get("client_secret").map(String::as_str),
            Some("top-secret")
        );

        let blocked_delete = delete_provider(
            State(state.clone()),
            admin(),
            Path(provider.id.to_string()),
        )
        .await;
        assert!(blocked_delete.is_err());

        let Json(cleared) = update_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
            Json(UpdateBindingRequest {
                enabled: Some(true),
                config: None,
                secrets: BTreeMap::from([(
                    "client_secret".to_string(),
                    String::new(),
                )]),
            }),
        )
        .await
        .unwrap();
        assert_eq!(cleared.secrets["client_secret"], "");
        let stored = load_binding_secrets(&db, binding.id).await.unwrap();
        assert!(!stored.contains_key("client_secret"));

        let Json(consumer_list) =
            console_consumer_bindings(State(state.clone()), admin())
                .await
                .unwrap();
        assert_eq!(consumer_list.len(), 1);
        assert_eq!(consumer_list[0].id, binding.id);

        let _ = delete_binding(
            State(state.clone()),
            admin(),
            Path(binding.id.to_string()),
        )
        .await
        .unwrap();
        let _ = delete_provider(
            State(state.clone()),
            admin(),
            Path(provider.id.to_string()),
        )
        .await
        .unwrap();
    }
}
