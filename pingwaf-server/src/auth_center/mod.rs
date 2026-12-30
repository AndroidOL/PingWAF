//! Independent unified authentication center (Phase 1A).
//!
//! Providers are external identity sources with a built-in plugin per `kind`.
//! Phase 1A ships the plugin contract and the OIDC provider plugin; consumer
//! bindings, runtime login flows and OIDC Provider facade are added in the
//! following milestones without changing this storage model.

pub mod oidc;
pub mod settings;

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;

/// Replaces stored secret values in API responses.
pub const SECRET_MASK: &str = "***";

/// A configuration field advertised by a provider plugin.
#[derive(Clone, Debug, Serialize)]
pub struct PluginFieldInfo {
    pub key: &'static str,
    /// Where the field lives: `provider` or `binding`.
    pub scope: &'static str,
    /// UI input hint: `text`, `boolean` or `scopes`.
    pub input: &'static str,
    pub required: bool,
    pub secret: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default: Option<Value>,
}

/// Static metadata exposed to the management UI for one plugin kind.
#[derive(Clone, Debug, Serialize)]
pub struct PluginInfo {
    pub kind: String,
    pub display_name: String,
    pub supports_connection_test: bool,
    pub fields: Vec<PluginFieldInfo>,
    pub secret_fields: Vec<&'static str>,
}

/// Built-in provider plugin contract.
///
/// Plugins only perform pure config validation and connection testing here;
/// browser login flows are wired in the runtime milestone.
#[async_trait::async_trait]
pub trait AuthProviderPlugin: Send + Sync {
    fn kind(&self) -> &'static str;
    fn display_name(&self) -> &'static str;
    fn supports_connection_test(&self) -> bool {
        true
    }
    fn fields(&self) -> Vec<PluginFieldInfo>;
    fn secret_fields(&self) -> &'static [&'static str];

    /// Validates and normalises the provider-level non-secret configuration.
    fn validate_provider_config(&self, config: &Value)
        -> Result<Value, String>;

    /// Validates and normalises the binding-level non-secret configuration and
    /// checks the declared secret values (already merged with stored values by
    /// the API layer).
    fn validate_binding_config(
        &self,
        config: &Value,
        secrets: &BTreeMap<String, String>,
    ) -> Result<Value, String>;

    /// Verifies connectivity to the upstream provider. Implementations must
    /// never include secret values in the returned details or error text.
    async fn test_connection(
        &self,
        provider_config: &Value,
        binding_config: Option<&Value>,
        secrets: Option<&BTreeMap<String, String>>,
    ) -> Result<Value, String>;
}

static OIDC_PLUGIN: oidc::OidcPlugin = oidc::OidcPlugin;

/// Looks up a built-in plugin by its persisted `kind` value.
pub fn plugin_for(kind: &str) -> Option<&'static dyn AuthProviderPlugin> {
    match kind.trim() {
        "oidc" => Some(&OIDC_PLUGIN),
        _ => None,
    }
}

/// All built-in plugins in a stable order.
pub fn plugins() -> Vec<&'static dyn AuthProviderPlugin> {
    vec![&OIDC_PLUGIN]
}

/// Builds the serialisable metadata for one plugin.
pub fn plugin_info(plugin: &dyn AuthProviderPlugin) -> PluginInfo {
    PluginInfo {
        kind: plugin.kind().to_string(),
        display_name: plugin.display_name().to_string(),
        supports_connection_test: plugin.supports_connection_test(),
        fields: plugin.fields(),
        secret_fields: plugin.secret_fields().to_vec(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn registry_exposes_only_builtin_kinds() {
        let kinds: Vec<String> = plugins()
            .into_iter()
            .map(|p| p.kind().to_string())
            .collect();
        assert_eq!(kinds, vec!["oidc".to_string()]);
        assert!(plugin_for("oidc").is_some());
        assert!(plugin_for("oidc ").is_some());
        assert!(plugin_for("ldap").is_none());
        assert!(plugin_for("").is_none());
    }

    #[test]
    fn metadata_lists_provider_binding_and_secret_fields() {
        let plugin = plugin_for("oidc").unwrap();
        let info = plugin_info(plugin);
        assert_eq!(info.kind, "oidc");
        assert!(info.supports_connection_test);
        assert_eq!(info.secret_fields, vec!["client_secret"]);
        assert!(info.fields.iter().any(|field| {
            field.key == "issuer"
                && field.scope == "provider"
                && field.required
                && !field.secret
        }));
        assert!(info.fields.iter().any(|field| {
            field.key == "client_secret"
                && field.scope == "binding"
                && field.secret
        }));
    }
}
