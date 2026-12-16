// SPDX-License-Identifier: Apache-2.0

//! Configuration for the PostgreSQL outbox adapter.

use serde::{Deserialize, Serialize};

use crate::sink::SinkError;

/// Configuration document schema version.
pub const CONFIG_SCHEMA_VERSION: u32 = 1;

/// Default outbox table.
pub const DEFAULT_TABLE: &str = "tirbase_outbox";

/// A validated adapter configuration.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PostgresOutboxConfig {
    /// Schema version.
    pub schema_version: u32,
    /// Connector name.
    pub connector: String,
    /// PostgreSQL schema name.
    #[serde(default = "default_schema")]
    pub pg_schema: String,
    /// Outbox table name.
    #[serde(default = "default_table")]
    pub table: String,
    /// Source-of-truth ownership: "external" means the customer database stays authoritative.
    #[serde(default = "default_authority")]
    pub authoritative_source: String,
}

fn default_schema() -> String {
    "public".to_string()
}

fn default_table() -> String {
    DEFAULT_TABLE.to_string()
}

fn default_authority() -> String {
    "external".to_string()
}

/// Configuration error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError {
    /// Offending field.
    pub field: String,
    /// Why it is unusable.
    pub detail: String,
}

impl ConfigError {
    /// Build an error.
    pub fn new(field: impl Into<String>, detail: impl Into<String>) -> Self {
        Self {
            field: field.into(),
            detail: detail.into(),
        }
    }
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid postgres outbox config {}: {}", self.field, self.detail)
    }
}

impl std::error::Error for ConfigError {}

impl PostgresOutboxConfig {
    /// Parse and validate a TOML document.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: PostgresOutboxConfig = toml::from_str(text).map_err(|error| {
            ConfigError::new("document", format!("cannot parse: {error}"))
        })?;
        config.validate()?;
        Ok(config)
    }

    /// Validate every field.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if self.schema_version != CONFIG_SCHEMA_VERSION {
            return Err(ConfigError::new(
                "schema_version",
                format!(
                    "unsupported version {} (supported {CONFIG_SCHEMA_VERSION})",
                    self.schema_version
                ),
            ));
        }
        let trimmed = self.connector.trim();
        if trimmed.is_empty() || trimmed.len() > 64 {
            return Err(ConfigError::new("connector", "must be 1..=64 characters"));
        }
        if !trimmed
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        {
            return Err(ConfigError::new(
                "connector",
                "may contain only letters, digits, '-', '_' and '.'",
            ));
        }
        if self.pg_schema.trim().is_empty() {
            return Err(ConfigError::new("pg_schema", "must not be empty"));
        }
        if self.table.trim().is_empty() {
            return Err(ConfigError::new("table", "must not be empty"));
        }
        if self.authoritative_source != "external" && self.authoritative_source != "tirbase" {
            return Err(ConfigError::new(
                "authoritative_source",
                "must be 'external' or 'tirbase'",
            ));
        }
        Ok(())
    }
}

impl From<ConfigError> for SinkError {
    fn from(error: ConfigError) -> Self {
        SinkError::new(error.to_string())
    }
}