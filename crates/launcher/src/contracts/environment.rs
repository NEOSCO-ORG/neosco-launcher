use serde::{Deserialize, Serialize};

use super::ValidationError;
use super::naming::{validate_domains, validate_name};

/// Desired operational state used at both environment and application levels.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum DesiredState {
    #[serde(rename = "RUNNING")]
    Running,
    #[serde(rename = "STOPPED")]
    #[default]
    Stopped,
}

fn default_schema_version() -> String {
    "1".to_owned()
}

fn default_channel() -> String {
    "stable".to_owned()
}

fn default_true() -> bool {
    true
}

/// Portable environment configuration document (excluding runtime state).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct EnvironmentDoc {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_app: Option<String>,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub canonical_domain_only: bool,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
}

/// Full environment contract including its desired master-gate state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Environment {
    #[serde(default = "default_schema_version")]
    pub schema_version: String,
    pub slug: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub group: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_app: Option<String>,
    #[serde(default = "default_channel")]
    pub channel: String,
    #[serde(default)]
    pub canonical_domain_only: bool,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
    #[serde(default)]
    pub desired_state: DesiredState,
}

struct EnvValidationView<'a> {
    schema_version: &'a str,
    slug: &'a str,
    alias: Option<&'a str>,
    display_name: Option<&'a str>,
    group: Option<&'a str>,
    domains: &'a [String],
    default_app: Option<&'a str>,
    channel: &'a str,
    canonical_domain_only: bool,
}

fn validate_env_fields(view: EnvValidationView<'_>) -> Result<(), ValidationError> {
    if view.schema_version != "1" {
        return Err(ValidationError::new("schemaVersion", "must be \"1\""));
    }
    validate_name(view.slug).map_err(|e| ValidationError::new("slug", e.message))?;
    if let Some(alias) = view.alias {
        validate_name(alias).map_err(|e| ValidationError::new("alias", e.message))?;
    }
    if let Some(display_name) = view.display_name
        && display_name.trim().is_empty()
    {
        return Err(ValidationError::new(
            "displayName",
            "must not be blank when provided",
        ));
    }
    if let Some(group) = view.group
        && group.trim().is_empty()
    {
        return Err(ValidationError::new(
            "group",
            "must not be blank when provided",
        ));
    }
    validate_domains(view.domains)?;
    if let Some(default_app) = view.default_app {
        validate_name(default_app).map_err(|e| ValidationError::new("defaultApp", e.message))?;
    }
    validate_name(view.channel).map_err(|e| ValidationError::new("channel", e.message))?;
    if view.canonical_domain_only && view.domains.is_empty() {
        return Err(ValidationError::new(
            "canonicalDomainOnly",
            "requires at least one domain in domains[]",
        ));
    }
    Ok(())
}

impl EnvironmentDoc {
    pub fn effective_alias(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.slug)
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_env_fields(EnvValidationView {
            schema_version: &self.schema_version,
            slug: &self.slug,
            alias: self.alias.as_deref(),
            display_name: self.display_name.as_deref(),
            group: self.group.as_deref(),
            domains: &self.domains,
            default_app: self.default_app.as_deref(),
            channel: &self.channel,
            canonical_domain_only: self.canonical_domain_only,
        })
    }
}

impl Environment {
    pub fn effective_alias(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.slug)
    }

    pub fn from_doc(doc: EnvironmentDoc, desired_state: DesiredState) -> Self {
        Self {
            schema_version: doc.schema_version,
            slug: doc.slug,
            alias: doc.alias,
            display_name: doc.display_name,
            group: doc.group,
            domains: doc.domains,
            default_app: doc.default_app,
            channel: doc.channel,
            canonical_domain_only: doc.canonical_domain_only,
            public_status_visible: doc.public_status_visible,
            desired_state,
        }
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        validate_env_fields(EnvValidationView {
            schema_version: &self.schema_version,
            slug: &self.slug,
            alias: self.alias.as_deref(),
            display_name: self.display_name.as_deref(),
            group: self.group.as_deref(),
            domains: &self.domains,
            default_app: self.default_app.as_deref(),
            channel: &self.channel,
            canonical_domain_only: self.canonical_domain_only,
        })
    }
}

impl From<Environment> for EnvironmentDoc {
    fn from(env: Environment) -> Self {
        Self {
            schema_version: env.schema_version,
            slug: env.slug,
            alias: env.alias,
            display_name: env.display_name,
            group: env.group,
            domains: env.domains,
            default_app: env.default_app,
            channel: env.channel,
            canonical_domain_only: env.canonical_domain_only,
            public_status_visible: env.public_status_visible,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPEC_ENV_JSON: &str = r#"{
      "schemaVersion": "1",
      "slug": "site-prod",
      "alias": "production",
      "displayName": "Site Production",
      "group": "production",
      "domains": ["prod.example.com"],
      "defaultApp": "portal",
      "channel": "stable"
    }"#;

    #[test]
    fn environment_doc_spec_example_round_trips_and_validates() {
        let doc: EnvironmentDoc = serde_json::from_str(SPEC_ENV_JSON).expect("parse spec env doc");
        assert!(doc.validate().is_ok());
        assert_eq!(doc.effective_alias(), "production");
        assert!(doc.public_status_visible);
        assert!(!doc.canonical_domain_only);

        let serialized = serde_json::to_string(&doc).expect("serialize");
        let reparsed: EnvironmentDoc = serde_json::from_str(&serialized).expect("reparse");
        assert_eq!(doc, reparsed);
    }

    #[test]
    fn environment_round_trips_with_desired_state() {
        let doc: EnvironmentDoc = serde_json::from_str(SPEC_ENV_JSON).expect("parse doc");
        let env = Environment::from_doc(doc, DesiredState::Running);
        assert!(env.validate().is_ok());
        let json = serde_json::to_value(&env).expect("to_value");
        assert_eq!(json["desiredState"], "RUNNING");

        let parsed: Environment = serde_json::from_value(json).expect("from_value");
        assert_eq!(parsed, env);
    }

    #[test]
    fn environment_validation_rejects_invalid_fields() {
        let mut env: Environment = serde_json::from_str(SPEC_ENV_JSON).expect("parse");
        env.slug = "Bad_Slug".to_owned();
        assert!(env.validate().is_err());

        let mut env: Environment = serde_json::from_str(SPEC_ENV_JSON).expect("parse");
        env.domains.clear();
        env.canonical_domain_only = true;
        assert!(env.validate().is_err());

        let mut env: Environment = serde_json::from_str(SPEC_ENV_JSON).expect("parse");
        env.domains = vec!["Prod.Example.com".to_owned()];
        assert!(env.validate().is_err());
    }
}
