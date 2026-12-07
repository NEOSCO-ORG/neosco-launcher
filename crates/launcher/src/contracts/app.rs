use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::ValidationError;
pub use super::environment::DesiredState;
use super::environment::Environment;
use super::naming::{validate_domains, validate_name};

/// Supported application kinds within an environment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum AppKind {
    Database,
    Process,
    Static,
}

fn default_true() -> bool {
    true
}

fn default_settings() -> Value {
    Value::Object(serde_json::Map::new())
}

/// Application contract within an environment.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct App {
    pub id: String,
    pub environment: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alias: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub display_name: Option<String>,
    #[serde(default)]
    pub domains: Vec<String>,
    pub kind: AppKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider: Option<String>,
    #[serde(default = "default_settings")]
    pub settings: Value,
    #[serde(default)]
    pub desired_state: DesiredState,
    #[serde(default = "default_true")]
    pub public_status_visible: bool,
    #[serde(default)]
    pub canonical_domain_only: bool,
    pub created_at: String,
    pub updated_at: String,
}

impl App {
    pub fn effective_alias(&self) -> &str {
        self.alias.as_deref().unwrap_or(&self.name)
    }

    pub fn can_be_default_app(&self) -> bool {
        self.kind != AppKind::Database
    }

    pub fn validate(&self) -> Result<(), ValidationError> {
        if self.id.trim().is_empty() {
            return Err(ValidationError::new("id", "must not be empty"));
        }
        validate_name(&self.environment)
            .map_err(|e| ValidationError::new("environment", e.message))?;
        validate_name(&self.name).map_err(|e| ValidationError::new("name", e.message))?;
        if let Some(ref alias) = self.alias {
            validate_name(alias).map_err(|e| ValidationError::new("alias", e.message))?;
        }
        if let Some(ref display_name) = self.display_name
            && display_name.trim().is_empty()
        {
            return Err(ValidationError::new(
                "displayName",
                "must not be blank when provided",
            ));
        }
        validate_domains(&self.domains)?;

        if self.kind == AppKind::Database {
            if !self.domains.is_empty() {
                return Err(ValidationError::new(
                    "domains",
                    "database apps cannot bind domains",
                ));
            }
            if self.canonical_domain_only {
                return Err(ValidationError::new(
                    "canonicalDomainOnly",
                    "database apps cannot enable canonicalDomainOnly",
                ));
            }
        } else if self.canonical_domain_only && self.domains.is_empty() {
            return Err(ValidationError::new(
                "canonicalDomainOnly",
                "requires at least one domain in domains[]",
            ));
        }

        if !self.settings.is_object() {
            return Err(ValidationError::new("settings", "must be a JSON object"));
        }

        Ok(())
    }
}

/// Validates that an environment's configured `defaultApp`, if present in `apps`, is not a database app.
pub fn validate_environment_default_app(
    env: &Environment,
    apps: &[App],
) -> Result<(), ValidationError> {
    let Some(ref default_app_name) = env.default_app else {
        return Ok(());
    };
    if let Some(app) = apps
        .iter()
        .find(|app| app.environment == env.slug && app.name == *default_app_name)
        && !app.can_be_default_app()
    {
        return Err(ValidationError::new(
            "defaultApp",
            "database apps cannot be the environment defaultApp",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::contracts::environment::EnvironmentDoc;

    fn sample_app(kind: AppKind) -> App {
        App {
            id: "app-1".to_owned(),
            environment: "site-prod".to_owned(),
            name: "api".to_owned(),
            alias: Some("v1-api".to_owned()),
            display_name: Some("Core API".to_owned()),
            domains: vec![],
            kind,
            provider: None,
            settings: serde_json::json!({ "channel": "stable" }),
            desired_state: DesiredState::Running,
            public_status_visible: true,
            canonical_domain_only: false,
            created_at: "2026-12-01T00:00:00Z".to_owned(),
            updated_at: "2026-12-01T00:00:00Z".to_owned(),
        }
    }

    #[test]
    fn app_round_trips_and_validates() {
        let mut app = sample_app(AppKind::Process);
        app.domains = vec!["api.example.com".to_owned()];
        app.canonical_domain_only = true;
        assert!(app.validate().is_ok());
        assert_eq!(app.effective_alias(), "v1-api");

        let json = serde_json::to_string(&app).expect("serialize");
        let parsed: App = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(app, parsed);
    }

    #[test]
    fn database_app_cannot_bind_domains_or_canonical_or_default_app() {
        let mut db_with_domain = sample_app(AppKind::Database);
        db_with_domain.name = "primary-db".to_owned();
        db_with_domain.provider = Some("postgresql".to_owned());
        db_with_domain.domains = vec!["db.example.com".to_owned()];
        assert!(db_with_domain.validate().is_err());

        let mut db_canonical = sample_app(AppKind::Database);
        db_canonical.name = "primary-db".to_owned();
        db_canonical.canonical_domain_only = true;
        assert!(db_canonical.validate().is_err());

        let db_ok = sample_app(AppKind::Database);
        assert!(db_ok.validate().is_ok());
        assert!(!db_ok.can_be_default_app());

        let env_doc = EnvironmentDoc {
            schema_version: "1".to_owned(),
            slug: "site-prod".to_owned(),
            alias: None,
            display_name: None,
            group: None,
            domains: vec![],
            default_app: Some("api".to_owned()),
            channel: "stable".to_owned(),
            canonical_domain_only: false,
            public_status_visible: true,
        };
        let env = Environment::from_doc(env_doc, DesiredState::Running);
        assert!(validate_environment_default_app(&env, &[db_ok]).is_err());
    }
}
