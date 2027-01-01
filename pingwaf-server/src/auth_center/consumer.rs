//! Internal consumer adapter for Console login through the unified
//! authentication platform.
//!
//! This module is not an HTTP API. It owns every access Console needs to the
//! auth-center platform tables and derives per-binding downstream credentials
//! in-process so the master secret and derived client secret never leave the
//! auth-center boundary. Console supplies and verifies its own login state;
//! this adapter only resolves enabled console bindings, starts/validates the
//! standard OIDC facade flow, and reports policy counts.

use std::collections::HashSet;

use sea_orm::{
    ColumnTrait, ConnectionTrait, EntityTrait, QueryFilter, Statement,
};
use serde_json::Value;
use uuid::Uuid;

use crate::auth::oidc::{self, Discovery, OidcClientConfig};
use crate::auth_center::plugin_for;
use crate::auth_center::runtime;
use crate::auth_center::secrets::{decrypt_settings_row, load_binding_secrets};
use crate::models::{
    auth_center_setting, auth_provider, auth_provider_binding, role,
};

/// Minimal public projection of one enabled console binding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConsoleBindingChoice {
    pub binding_id: Uuid,
    pub provider_name: String,
    pub provider_kind: String,
}

/// Public metadata needed to start a Console login. Never contains secrets.
#[derive(Debug, Clone)]
pub struct ConsoleBindingMetadata {
    pub binding_id: Uuid,
    pub provider_name: String,
    pub provider_kind: String,
    pub issuer: String,
    pub client_id: String,
    pub scopes: Vec<String>,
    /// Settings/provider/binding configuration versions captured for this flow.
    pub settings_config_version: i64,
    pub provider_config_version: i64,
    pub binding_config_version: i64,
}

/// Browser redirect URL and PKCE verifier produced by the standard OIDC
/// client for an Auth Center Console binding.
#[derive(Debug, Clone)]
pub struct ConsoleLoginStart {
    pub redirect_url: String,
    pub pkce_verifier: String,
    pub settings_config_version: i64,
    pub provider_config_version: i64,
    pub binding_config_version: i64,
}

/// Verified claims returned by the Auth Center token endpoint after the
/// adapter has validated the ID token through the shared OIDC client.
#[derive(Debug, Clone)]
pub struct VerifiedConsoleIdentity {
    pub issuer: String,
    pub subject: String,
    pub email: Option<String>,
    pub name: Option<String>,
    #[allow(dead_code)]
    pub claims: Value,
}

struct LoadedConsoleBinding {
    binding: auth_provider_binding::Model,
    provider: auth_provider::Model,
    settings: auth_center_setting::Model,
    metadata: ConsoleBindingMetadata,
}

fn enabled_settings(
    row: Option<auth_center_setting::Model>,
) -> Result<Option<auth_center_setting::Model>, String> {
    let Some(row) = row else {
        return Ok(None);
    };
    if !row.enabled || row.public_url.trim().is_empty() {
        return Ok(None);
    }
    let row = decrypt_settings_row(row)?;
    if row.master_secret.is_empty() || row.private_key_der_b64.is_empty() {
        return Err(
            "unified authentication platform signing material is missing"
                .to_string(),
        );
    }
    Ok(Some(row))
}

async fn load_enabled_settings<C: ConnectionTrait>(
    db: &C,
) -> Result<Option<auth_center_setting::Model>, String> {
    let row = auth_center_setting::Entity::find_by_id(1)
        .one(db)
        .await
        .map_err(|err| format!("auth-center settings query failed: {err}"))?;
    enabled_settings(row)
}

fn scopes_from_binding_config(config: &Value) -> Result<Vec<String>, String> {
    config["scopes"]
        .as_array()
        .map(|items| {
            items
                .iter()
                .filter_map(Value::as_str)
                .map(str::to_string)
                .collect()
        })
        .ok_or_else(|| "binding configuration has no scopes".to_string())
}

async fn load_enabled_console_binding<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
) -> Result<Option<LoadedConsoleBinding>, String> {
    let Some(settings) = load_enabled_settings(db).await? else {
        return Ok(None);
    };
    let Some(binding) = auth_provider_binding::Entity::find_by_id(binding_id)
        .one(db)
        .await
        .map_err(|err| format!("auth-center binding query failed: {err}"))?
    else {
        return Ok(None);
    };
    if !binding.enabled
        || binding.consumer_kind != "console"
        || binding.consumer_id.is_some()
    {
        return Ok(None);
    }
    let Some(provider) = auth_provider::Entity::find_by_id(binding.provider_id)
        .one(db)
        .await
        .map_err(|err| format!("auth-center provider query failed: {err}"))?
    else {
        return Ok(None);
    };
    if !provider.enabled {
        return Ok(None);
    }
    let Some(plugin) = plugin_for(&provider.kind) else {
        return Err(format!(
            "unsupported auth-center provider kind '{}'",
            provider.kind
        ));
    };
    plugin
        .validate_provider_config(&provider.config)
        .map_err(|err| format!("provider configuration invalid: {err}"))?;
    let secrets = load_binding_secrets(db, binding.id).await?;
    let binding_config = plugin
        .validate_binding_config(&binding.config, &secrets)
        .map_err(|err| format!("binding configuration invalid: {err}"))?;
    let scopes = scopes_from_binding_config(&binding_config)?;
    let issuer = runtime::issuer(&settings.public_url);
    let client_id = runtime::client_id_for_model(&binding);
    let metadata = ConsoleBindingMetadata {
        binding_id: binding.id,
        provider_name: provider.name.clone(),
        provider_kind: provider.kind.clone(),
        issuer,
        client_id,
        scopes,
        settings_config_version: settings.config_version,
        provider_config_version: provider.config_version,
        binding_config_version: binding.config_version,
    };
    Ok(Some(LoadedConsoleBinding {
        binding,
        provider,
        settings,
        metadata,
    }))
}

/// Whether any Auth Center binding row has this UUID (regardless of enabled
/// state or consumer kind). Used for D-4 UUID-collision detection.
pub async fn auth_center_binding_exists<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
) -> Result<bool, String> {
    Ok(auth_provider_binding::Entity::find_by_id(binding_id)
        .one(db)
        .await
        .map_err(|err| format!("auth-center binding lookup failed: {err}"))?
        .is_some())
}

/// Enabled Console bindings for the login page status projection. Returns an
/// empty list while the platform is disabled or its settings cannot be read.
pub async fn console_login_bindings<C: ConnectionTrait>(
    db: &C,
) -> Result<Vec<ConsoleBindingChoice>, String> {
    let Some(_settings) = load_enabled_settings(db).await? else {
        return Ok(Vec::new());
    };
    let bindings = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ConsumerKind.eq("console"))
        .filter(auth_provider_binding::Column::Enabled.eq(true))
        .filter(auth_provider_binding::Column::ConsumerId.is_null())
        .all(db)
        .await
        .map_err(|err| format!("auth-center binding list failed: {err}"))?;
    let provider_ids: HashSet<Uuid> =
        bindings.iter().map(|row| row.provider_id).collect();
    if provider_ids.is_empty() {
        return Ok(Vec::new());
    }
    let providers: std::collections::HashMap<Uuid, auth_provider::Model> =
        auth_provider::Entity::find()
            .filter(auth_provider::Column::Id.is_in(provider_ids))
            .filter(auth_provider::Column::Enabled.eq(true))
            .all(db)
            .await
            .map_err(|err| format!("auth-center provider list failed: {err}"))?
            .into_iter()
            .map(|row| (row.id, row))
            .collect();
    let mut choices: Vec<ConsoleBindingChoice> = bindings
        .into_iter()
        .filter_map(|binding| {
            providers.get(&binding.provider_id).map(|provider| {
                ConsoleBindingChoice {
                    binding_id: binding.id,
                    provider_name: provider.name.clone(),
                    provider_kind: provider.kind.clone(),
                }
            })
        })
        .collect();
    choices.sort_by(|left, right| {
        left.provider_name
            .cmp(&right.provider_name)
            .then_with(|| left.binding_id.cmp(&right.binding_id))
    });
    Ok(choices)
}

/// Public metadata for one enabled Console binding, or `None` when the
/// platform/provider/binding is disabled or missing.
pub async fn console_binding_metadata<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
) -> Result<Option<ConsoleBindingMetadata>, String> {
    Ok(load_enabled_console_binding(db, binding_id)
        .await?
        .map(|loaded| loaded.metadata))
}

fn loopback_discovery_at(
    public_url: &str,
    socket: std::net::SocketAddr,
) -> Discovery {
    let issuer = runtime::issuer(public_url);
    let loopback_base = format!("http://{socket}/auth-center");
    Discovery {
        issuer: issuer.clone(),
        authorization_endpoint: format!("{issuer}/oauth2/authorize"),
        token_endpoint: format!("{loopback_base}/oauth2/token"),
        jwks_uri: format!("{loopback_base}/oauth2/jwks"),
        end_session_endpoint: None,
    }
}

fn loopback_discovery(public_url: &str) -> Result<Discovery, String> {
    let socket = runtime::center_loopback_socket()?;
    Ok(loopback_discovery_at(public_url, socket))
}

fn oidc_client_config(
    loaded: &LoadedConsoleBinding,
    client_secret: &str,
) -> OidcClientConfig {
    OidcClientConfig {
        issuer: loaded.metadata.issuer.clone(),
        client_id: loaded.metadata.client_id.clone(),
        client_secret: client_secret.to_string(),
        // Token/JWKS endpoints are fixed loopback URLs built above; these
        // flags let the controlled client reach only loopback HTTP while
        // still validating every endpoint and issuer strictly.
        allow_insecure_http: true,
        loopback_only_http: true,
        allow_private_network: true,
    }
}

/// Builds the browser authorization URL and PKCE verifier for a Console
/// binding using the shared OIDC client and fixed loopback token/JWKS URLs.
pub async fn start_console_login<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
    redirect_uri: &str,
    state: &str,
    nonce: &str,
) -> Result<Option<ConsoleLoginStart>, String> {
    let Some(loaded) = load_enabled_console_binding(db, binding_id).await?
    else {
        return Ok(None);
    };
    let discovery = loopback_discovery(&loaded.settings.public_url)?;
    let config = oidc_client_config(&loaded, "");
    let authorization = oidc::authorization_url(
        &config,
        &discovery,
        &loaded.metadata.scopes,
        redirect_uri,
        state,
        nonce,
    )
    .await
    .map_err(|err| format!("auth-center authorization URL failed: {err}"))?;
    Ok(Some(ConsoleLoginStart {
        redirect_url: authorization.url,
        pkce_verifier: authorization.pkce_verifier,
        settings_config_version: loaded.metadata.settings_config_version,
        provider_config_version: loaded.metadata.provider_config_version,
        binding_config_version: loaded.metadata.binding_config_version,
    }))
}

/// Exchanges the Auth Center authorization code through the fixed loopback
/// token endpoint, validates the ID token against the public issuer/JWKS and
/// returns the verified identity. Derived credentials stay in this stack frame.
pub async fn exchange_console_code<C: ConnectionTrait>(
    db: &C,
    binding_id: Uuid,
    code: &str,
    redirect_uri: &str,
    code_verifier: &str,
    nonce: &str,
) -> Result<Option<VerifiedConsoleIdentity>, String> {
    let Some(loaded) = load_enabled_console_binding(db, binding_id).await?
    else {
        return Ok(None);
    };
    let discovery = loopback_discovery(&loaded.settings.public_url)?;
    let client_secret = runtime::client_secret_for_binding(
        &loaded.settings.master_secret,
        loaded.binding.id,
    );
    let config = oidc_client_config(&loaded, &client_secret);
    let tokens = oidc::exchange_code_config(
        &config,
        &discovery,
        code,
        redirect_uri,
        code_verifier,
    )
    .await
    .map_err(|err| format!("auth-center token exchange failed: {err}"))?;
    let id_token =
        tokens
            .get("id_token")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                "auth-center token response has no id_token".to_string()
            })?;
    let jwks = oidc::fetch_jwks(&config, &discovery)
        .await
        .map_err(|err| format!("auth-center JWKS fetch failed: {err}"))?;
    let claims =
        oidc::validate_id_token_config(&config, &jwks, id_token, nonce)
            .map_err(|err| format!("auth-center ID token rejected: {err}"))?;
    let issuer = oidc::claim_str(&claims, "iss")
        .filter(|value| *value == loaded.metadata.issuer)
        .ok_or_else(|| "auth-center ID token issuer mismatch".to_string())?
        .to_string();
    let subject = oidc::claim_str(&claims, "sub")
        .filter(|value| !value.trim().is_empty())
        .ok_or_else(|| "auth-center ID token has no subject".to_string())?
        .to_string();
    let email = oidc::claim_str(&claims, "email").map(str::to_string);
    let name = oidc::claim_str(&claims, "name").map(str::to_string);
    tracing::info!(
        binding_id = %loaded.binding.id,
        provider_id = %loaded.provider.id,
        "console auth-center identity verified"
    );
    Ok(Some(VerifiedConsoleIdentity {
        issuer,
        subject,
        email,
        name,
        claims,
    }))
}

/// Count eligible enabled Console Auth Center bindings (platform + provider +
/// binding all enabled). A query/config failure is an error so callers can
/// fail closed.
pub async fn console_enabled_binding_count<C: ConnectionTrait>(
    db: &C,
) -> Result<i64, String> {
    let Some(_settings) = load_enabled_settings(db).await? else {
        return Ok(0);
    };
    let bindings = auth_provider_binding::Entity::find()
        .filter(auth_provider_binding::Column::ConsumerKind.eq("console"))
        .filter(auth_provider_binding::Column::Enabled.eq(true))
        .filter(auth_provider_binding::Column::ConsumerId.is_null())
        .all(db)
        .await
        .map_err(|err| format!("auth-center binding count failed: {err}"))?;
    let provider_ids: HashSet<Uuid> =
        bindings.iter().map(|row| row.provider_id).collect();
    if provider_ids.is_empty() {
        return Ok(0);
    }
    let enabled_providers = auth_provider::Entity::find()
        .filter(auth_provider::Column::Id.is_in(provider_ids))
        .filter(auth_provider::Column::Enabled.eq(true))
        .all(db)
        .await
        .map_err(|err| format!("auth-center provider count failed: {err}"))?
        .len();
    if enabled_providers == 0 {
        return Ok(0);
    }
    let enabled_set: HashSet<Uuid> = auth_provider::Entity::find()
        .filter(auth_provider::Column::Enabled.eq(true))
        .all(db)
        .await
        .map_err(|err| format!("auth-center provider count failed: {err}"))?
        .into_iter()
        .map(|row| row.id)
        .collect();
    Ok(bindings
        .iter()
        .filter(|binding| enabled_set.contains(&binding.provider_id))
        .count() as i64)
}

/// Distinct enabled local administrators with a valid Auth Center Console
/// identity for the current public issuer and an eligible binding. Candidate
/// bindings are also checked through the local provider/binding config and
/// secret decryption path; validation errors fail closed.
pub async fn console_oidc_admin_user_ids<C: ConnectionTrait>(
    db: &C,
) -> Result<Vec<Uuid>, String> {
    let Some(settings) = load_enabled_settings(db).await? else {
        return Ok(Vec::new());
    };
    let issuer = runtime::issuer(&settings.public_url);
    let sql = "SELECT DISTINCT u.id AS user_id, b.id AS binding_id \
               FROM console_auth_center_identities i \
               JOIN users u ON u.id = i.user_id \
               JOIN auth_provider_bindings b ON b.id = i.binding_id \
               JOIN auth_providers p ON p.id = b.provider_id \
               WHERE u.role = $1 AND u.disabled = false \
                 AND b.consumer_kind = 'console' AND b.enabled = true \
                 AND b.consumer_id IS NULL AND p.enabled = true \
                 AND i.issuer = $2";
    let rows = db
        .query_all(Statement::from_sql_and_values(
            db.get_database_backend(),
            sql,
            [role::ADMIN.into(), issuer.clone().into()],
        ))
        .await
        .map_err(|err| format!("auth-center admin query failed: {err}"))?;
    let mut capable_bindings: HashSet<Uuid> = HashSet::new();
    let mut incapable_bindings: HashSet<Uuid> = HashSet::new();
    let mut user_ids: HashSet<Uuid> = HashSet::new();
    for row in rows {
        let user_id: Uuid = row.try_get("", "user_id").map_err(|err| {
            format!("auth-center admin query read failed: {err}")
        })?;
        let binding_id: Uuid =
            row.try_get("", "binding_id").map_err(|err| {
                format!("auth-center admin query read failed: {err}")
            })?;
        if incapable_bindings.contains(&binding_id) {
            continue;
        }
        if !capable_bindings.contains(&binding_id) {
            match load_enabled_console_binding(db, binding_id).await {
                Ok(Some(loaded)) if loaded.metadata.issuer == issuer => {
                    capable_bindings.insert(binding_id);
                },
                Ok(_) => {
                    incapable_bindings.insert(binding_id);
                    continue;
                },
                Err(err) => {
                    return Err(format!(
                        "auth-center binding validation failed: {err}"
                    ));
                },
            }
        }
        user_ids.insert(user_id);
    }
    let mut ids: Vec<Uuid> = user_ids.into_iter().collect();
    ids.sort();
    Ok(ids)
}

/// Count distinct enabled local administrators with a valid Auth Center
/// Console identity (see [`console_oidc_admin_user_ids`]).
#[allow(dead_code)]
pub async fn console_oidc_admin_count<C: ConnectionTrait>(
    db: &C,
) -> Result<i64, String> {
    Ok(console_oidc_admin_user_ids(db).await?.len() as i64)
}

/// Data-plane OIDC configuration resolved from an Auth Center site binding.
/// For OIDC upstreams this is the upstream client directly; for OAuth2/LDAP
/// it targets the Auth Center facade with the derived site client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteOidcBindingConfig {
    pub issuer: String,
    pub client_id: String,
    pub client_secret: String,
    pub scopes: Vec<String>,
}

/// Resolves one site's Auth Center binding for data-plane compilation.
///
/// `Ok(None)` means the reference is unavailable by explicit state (missing
/// binding/provider, disabled platform/binding/provider, or wrong consumer);
/// malformed configuration, secret decryption or database failures return
/// `Err` so the caller can fail closed instead of shipping an open gate.
pub async fn resolve_site_oidc_binding<C: ConnectionTrait>(
    db: &C,
    site_id: Uuid,
    binding_id: Uuid,
) -> Result<Option<SiteOidcBindingConfig>, String> {
    let Some(settings) = load_enabled_settings(db).await? else {
        return Ok(None);
    };
    let Some(binding) = auth_provider_binding::Entity::find_by_id(binding_id)
        .one(db)
        .await
        .map_err(|err| format!("auth-center binding query failed: {err}"))?
    else {
        return Ok(None);
    };
    if !binding.enabled
        || binding.consumer_kind != "site"
        || binding.consumer_id != Some(site_id)
    {
        return Ok(None);
    }
    let Some(provider) = auth_provider::Entity::find_by_id(binding.provider_id)
        .one(db)
        .await
        .map_err(|err| format!("auth-center provider query failed: {err}"))?
    else {
        return Ok(None);
    };
    if !provider.enabled {
        return Ok(None);
    }
    let Some(plugin) = plugin_for(&provider.kind) else {
        return Err(format!(
            "unsupported auth-center provider kind '{}'",
            provider.kind
        ));
    };
    let provider_config = plugin
        .validate_provider_config(&provider.config)
        .map_err(|err| format!("provider configuration invalid: {err}"))?;
    let secrets = load_binding_secrets(db, binding.id).await?;
    let binding_config = plugin
        .validate_binding_config(&binding.config, &secrets)
        .map_err(|err| format!("binding configuration invalid: {err}"))?;
    let scopes = scopes_from_binding_config(&binding_config)?;
    if provider.kind == "oidc" {
        let issuer = provider_config["issuer"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "provider issuer is missing".to_string())?
            .to_string();
        let client_id = binding_config["client_id"]
            .as_str()
            .filter(|value| !value.is_empty())
            .ok_or_else(|| "binding client_id is missing".to_string())?
            .to_string();
        let client_secret =
            secrets.get("client_secret").cloned().unwrap_or_default();
        Ok(Some(SiteOidcBindingConfig {
            issuer,
            client_id,
            client_secret,
            scopes,
        }))
    } else {
        // OAuth2 and LDAP are brokered through the Auth Center OIDC facade;
        // the data plane only receives the derived site client credentials.
        let issuer = runtime::issuer(&settings.public_url);
        let client_id = runtime::client_id_for_binding("site", binding.id);
        let client_secret = runtime::client_secret_for_binding(
            &settings.master_secret,
            binding.id,
        );
        Ok(Some(SiteOidcBindingConfig {
            issuer,
            client_id,
            client_secret,
            scopes,
        }))
    }
}

/// Deletes expired Console Auth Center states (ciphertext rows) and expired or
/// consumed Console codes. Identity mappings are never touched.
pub async fn cleanup_console_auth_center_state<C: ConnectionTrait>(
    db: &C,
) -> Result<(u64, u64), sea_orm::DbErr> {
    use crate::models::{console_auth_center_code, console_auth_center_state};
    use chrono::Utc;
    use sea_orm::QueryFilter;
    let now = Utc::now();
    let states = console_auth_center_state::Entity::delete_many()
        .filter(console_auth_center_state::Column::ExpiresAt.lte(now))
        .exec(db)
        .await?;
    let codes = console_auth_center_code::Entity::delete_many()
        .filter(
            sea_orm::Condition::any()
                .add(console_auth_center_code::Column::ExpiresAt.lte(now))
                .add(console_auth_center_code::Column::UsedAt.is_not_null()),
        )
        .exec(db)
        .await?;
    Ok((states.rows_affected, codes.rows_affected))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_discovery_keeps_public_issuer_and_loopback_protocol_endpoints()
    {
        let discovery = loopback_discovery_at(
            "https://console.test/",
            "127.0.0.1:9082".parse().unwrap(),
        );
        assert_eq!(discovery.issuer, "https://console.test/auth-center");
        assert_eq!(
            discovery.authorization_endpoint,
            "https://console.test/auth-center/oauth2/authorize"
        );
        assert_eq!(
            discovery.token_endpoint,
            "http://127.0.0.1:9082/auth-center/oauth2/token"
        );
        assert_eq!(
            discovery.jwks_uri,
            "http://127.0.0.1:9082/auth-center/oauth2/jwks"
        );
        assert!(
            !discovery.issuer.contains("127.0.0.1"),
            "internal loopback address must never be the issuer"
        );
    }
}

#[cfg(test)]
mod pg_tests {
    use super::*;
    use crate::migration::Migrator;
    use crate::models::{
        auth_binding_secret, auth_center_setting, auth_provider,
        auth_provider_binding, site, user,
    };
    use chrono::Utc;
    use sea_orm::{ActiveModelTrait, Database, DatabaseConnection, Set};
    use sea_orm_migration::MigratorTrait;
    use serde_json::json;

    async fn setup_db() -> (DatabaseConnection, Uuid) {
        let url = std::env::var("PINGWAF_TEST_DATABASE_URL").expect(
            "set PINGWAF_TEST_DATABASE_URL to a throwaway PostgreSQL database",
        );
        let db = Database::connect(&url).await.unwrap();
        Migrator::up(&db, None).await.unwrap();
        db.execute_unprepared("DELETE FROM auth_binding_secrets")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM auth_provider_bindings")
            .await
            .unwrap();
        db.execute_unprepared("DELETE FROM auth_providers")
            .await
            .unwrap();
        db.execute_unprepared(
            "DELETE FROM sites WHERE domain = 'site-binding-test.example'",
        )
        .await
        .unwrap();
        db.execute_unprepared(
            "DELETE FROM users WHERE email = 'site-binding-test@example.com'",
        )
        .await
        .unwrap();
        let now = Utc::now();
        let user_id = Uuid::new_v4();
        user::ActiveModel {
            id: Set(user_id),
            email: Set("site-binding-test@example.com".into()),
            password_hash: Set("hash".into()),
            auth_source: Set(crate::models::auth_source::LOCAL.into()),
            break_glass: Set(false),
            name: Set(None),
            role: Set(crate::models::role::ADMIN.into()),
            disabled: Set(false),
            must_change_password: Set(false),
            token_version: Set(0),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let site_id = Uuid::new_v4();
        site::ActiveModel {
            id: Set(site_id),
            user_id: Set(user_id),
            name: Set("Site binding test".into()),
            domain: Set("site-binding-test.example".into()),
            alternate_domains: Set(Vec::new()),
            target_tags: Set(Vec::new()),
            status: Set("active".into()),
            plan: Set("free".into()),
            cache_quota_mb: Set(1024),
            cache_max_file_size_mb: Set(None),
            cache_type_limits_mb: Set(None),
            cache_type_policy: Set(None),
            image_optimization: Set(None),
            response_compression_enabled: Set(false),
            trust_proxy_headers: Set(false),
            trusted_header: Set("x-forwarded-for".into()),
            trust_last_hop: Set(true),
            failover_policy: Set("inherit".into()),
            trusted_proxy_ranges: Set(Vec::new()),
            forwarded_headers: Set("append".into()),
            trusted_proxy_group_ids: Set(Vec::new()),
            origin_verify_cert: Set(None),
            downstream_timeout_secs: Set(60),
            response_replace: Set(None),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(&db)
        .await
        .unwrap();
        let settings = auth_center_setting::Entity::find_by_id(1)
            .one(&db)
            .await
            .unwrap()
            .unwrap();
        let mut active: auth_center_setting::ActiveModel = settings.into();
        active.enabled = Set(true);
        active.public_url = Set("https://auth.example.com".into());
        active.master_secret = Set("master-secret".into());
        active.private_key_der_b64 = Set("legacy-key".into());
        active.jwk_x = Set("x".into());
        active.jwk_y = Set("y".into());
        active.kid = Set("kid".into());
        active.config_version = Set(1);
        active.updated_at = Set(now);
        active.update(&db).await.unwrap();
        (db, site_id)
    }

    async fn seed_provider(
        db: &DatabaseConnection,
        kind: &str,
        config: Value,
    ) -> auth_provider::Model {
        let now = Utc::now();
        auth_provider::ActiveModel {
            id: Set(Uuid::new_v4()),
            name: Set(format!("{kind}-provider")),
            kind: Set(kind.to_string()),
            enabled: Set(true),
            config: Set(config),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap()
    }

    async fn seed_binding(
        db: &DatabaseConnection,
        provider_id: Uuid,
        site_id: Uuid,
        config: Value,
    ) -> auth_provider_binding::Model {
        let now = Utc::now();
        auth_provider_binding::ActiveModel {
            id: Set(Uuid::new_v4()),
            provider_id: Set(provider_id),
            consumer_kind: Set("site".into()),
            consumer_id: Set(Some(site_id)),
            enabled: Set(true),
            config: Set(config),
            config_version: Set(1),
            created_at: Set(now),
            updated_at: Set(now),
        }
        .insert(db)
        .await
        .unwrap()
    }

    async fn seed_secret(
        db: &DatabaseConnection,
        binding_id: Uuid,
        value: &str,
    ) {
        auth_binding_secret::ActiveModel {
            binding_id: Set(binding_id),
            field: Set("client_secret".into()),
            value: Set(value.to_string()),
        }
        .insert(db)
        .await
        .unwrap();
    }

    async fn drop_binding(db: &DatabaseConnection, binding_id: Uuid) {
        db.execute_unprepared(&format!(
            "DELETE FROM auth_binding_secrets WHERE binding_id = '{binding_id}'"
        ))
        .await
        .unwrap();
        db.execute_unprepared(&format!(
            "DELETE FROM auth_provider_bindings WHERE id = '{binding_id}'"
        ))
        .await
        .unwrap();
    }

    #[tokio::test]
    #[ignore = "needs PINGWAF_TEST_DATABASE_URL pointing at a throwaway PostgreSQL"]
    async fn site_binding_resolution_supports_direct_oidc_and_broker_modes() {
        let (db, site_id) = setup_db().await;

        // Direct OIDC upstream: data plane talks to the external IdP with the
        // binding's upstream client credentials and scopes.
        let oidc_provider = seed_provider(
            &db,
            "oidc",
            json!({"issuer": "https://idp.example.com", "allow_private_network": false}),
        )
        .await;
        let oidc_binding = seed_binding(
            &db,
            oidc_provider.id,
            site_id,
            json!({"client_id": "upstream-client", "scopes": ["openid", "email"]}),
        )
        .await;
        seed_secret(&db, oidc_binding.id, "upstream-secret").await;
        let resolved = resolve_site_oidc_binding(&db, site_id, oidc_binding.id)
            .await
            .unwrap()
            .expect("oidc site binding resolves");
        assert_eq!(resolved.issuer, "https://idp.example.com");
        assert_eq!(resolved.client_id, "upstream-client");
        assert_eq!(resolved.client_secret, "upstream-secret");
        assert_eq!(
            resolved.scopes,
            vec!["openid".to_string(), "email".to_string()]
        );
        assert!(resolve_site_oidc_binding(
            &db,
            Uuid::new_v4(),
            oidc_binding.id
        )
        .await
        .unwrap()
        .is_none());
        db.execute_unprepared(&format!(
            "UPDATE auth_provider_bindings SET enabled = false, config_version = config_version + 1 WHERE id = '{}'",
            oidc_binding.id
        ))
        .await
        .unwrap();
        assert!(resolve_site_oidc_binding(&db, site_id, oidc_binding.id)
            .await
            .unwrap()
            .is_none());
        drop_binding(&db, oidc_binding.id).await;

        // OAuth2 upstream: data plane uses the Auth Center facade and the
        // derived per-binding site client.
        let oauth_provider = seed_provider(
            &db,
            "oauth2",
            json!({
                "issuer": "https://oauth.example.com",
                "authorization_endpoint": "https://oauth.example.com/authorize",
                "token_endpoint": "https://oauth.example.com/token",
                "userinfo_endpoint": "https://oauth.example.com/userinfo",
            }),
        )
        .await;
        let oauth_binding = seed_binding(
            &db,
            oauth_provider.id,
            site_id,
            json!({"client_id": "oauth-client"}),
        )
        .await;
        let broker = resolve_site_oidc_binding(&db, site_id, oauth_binding.id)
            .await
            .unwrap()
            .expect("oauth2 site binding resolves");
        assert_eq!(broker.issuer, "https://auth.example.com/auth-center");
        assert_eq!(
            broker.client_id,
            format!("binding-site-{}", oauth_binding.id)
        );
        assert_eq!(
            broker.client_secret,
            runtime::client_secret_for_binding(
                "master-secret",
                oauth_binding.id
            )
        );
        assert!(broker.scopes.contains(&"openid".to_string()));
        drop_binding(&db, oauth_binding.id).await;

        // LDAP upstream: also brokered through the facade.
        let ldap_provider = seed_provider(
            &db,
            "ldap",
            json!({
                "url": "ldaps://ldap.example.com:636",
                "base_dn": "ou=people,dc=example,dc=com",
                "user_filter": "(uid={username})",
            }),
        )
        .await;
        let ldap_binding =
            seed_binding(&db, ldap_provider.id, site_id, json!({})).await;
        let ldap_broker =
            resolve_site_oidc_binding(&db, site_id, ldap_binding.id)
                .await
                .unwrap()
                .expect("ldap site binding resolves");
        assert_eq!(ldap_broker.issuer, "https://auth.example.com/auth-center");
        assert_eq!(
            ldap_broker.client_id,
            format!("binding-site-{}", ldap_binding.id)
        );
        db.execute_unprepared(&format!(
            "UPDATE auth_providers SET enabled = false, config_version = config_version + 1 WHERE id = '{}'",
            ldap_provider.id
        ))
        .await
        .unwrap();
        assert!(resolve_site_oidc_binding(&db, site_id, ldap_binding.id)
            .await
            .unwrap()
            .is_none());

        // Disabled platform resolves to None for every binding.
        db.execute_unprepared(
            "UPDATE auth_center_settings SET enabled = false WHERE id = 1",
        )
        .await
        .unwrap();
        assert!(resolve_site_oidc_binding(&db, site_id, ldap_binding.id)
            .await
            .unwrap()
            .is_none());
    }
}
