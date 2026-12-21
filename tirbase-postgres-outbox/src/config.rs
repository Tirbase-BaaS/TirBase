// SPDX-License-Identifier: Apache-2.0

//! Configuration for the PostgreSQL outbox adapter.

use serde::{Deserialize, Serialize};

use crate::sink::SinkError;

/// Source of truth for the exchanged data.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthoritativeSource {
    /// The customer database remains authoritative (TirBase stores only trust/execution records).
    External,
    /// TirBase is explicitly designated authoritative for the exchanged field.
    Tirbase,
}

impl Default for AuthoritativeSource {
    fn default() -> Self {
        AuthoritativeSource::External
    }
}

impl AuthoritativeSource {
    /// Parse a wire name.
    pub fn parse(value: &str) -> Option<Self> {
        match value.to_ascii_lowercase().as_str() {
            "external" => Some(AuthoritativeSource::External),
            "tirbase" => Some(AuthoritativeSource::Tirbase),
            _ => None,
        }
    }

    /// Stable wire name.
    pub fn as_str(self) -> &'static str {
        match self {
            AuthoritativeSource::External => "external",
            AuthoritativeSource::Tirbase => "tirbase",
        }
    }
}

/// How a conflict between TirBase and the external system is resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ConflictResolution {
    /// Defer to the declared authoritative source.
    KeepAuthoritative,
    /// Keep the external system's value.
    KeepExternal,
    /// Keep TirBase's value.
    KeepTirbase,
    /// The incoming update wins.
    LastWriteWins,
    /// Reject the conflicting update.
    Reject,
    /// Merge the two values (shallow object merge).
    Merge,
}

impl Default for ConflictResolution {
    fn default() -> Self {
        ConflictResolution::KeepAuthoritative
    }
}

/// Direction in which data is synchronised.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncDirection {
    /// TirBase -> external system.
    TirbaseToExternal,
    /// External system -> TirBase.
    ExternalToTirbase,
    /// Both directions.
    Bidirectional,
}

impl Default for SyncDirection {
    fn default() -> Self {
        SyncDirection::TirbaseToExternal
    }
}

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
    /// How a conflict between TirBase and the external system is resolved.
    #[serde(
        default,
        alias = "merge_rule",
        alias = "conflict_policy",
        alias = "conflict_rule"
    )]
    pub conflict_resolution: ConflictResolution,
    /// Direction in which data is synchronised.
    #[serde(default, alias = "direction", alias = "sync")]
    pub sync_direction: SyncDirection,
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
        write!(
            f,
            "invalid postgres outbox config {}: {}",
            self.field, self.detail
        )
    }
}

impl std::error::Error for ConfigError {}

impl PostgresOutboxConfig {
    /// Parse and validate a TOML document.
    pub fn from_toml(text: &str) -> Result<Self, ConfigError> {
        let config: PostgresOutboxConfig = toml::from_str(text)
            .map_err(|error| ConfigError::new("document", format!("cannot parse: {error}")))?;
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
        // A declared conflict rule must not contradict the declared authority when it
        // names a specific side.
        match (self.authoritative(), self.conflict_resolution) {
            (AuthoritativeSource::External, ConflictResolution::KeepTirbase)
            | (AuthoritativeSource::Tirbase, ConflictResolution::KeepExternal) => {
                return Err(ConfigError::new(
                    "conflict_resolution",
                    "conflict_resolution contradicts authoritative_source",
                ))
            }
            _ => {}
        }
        Ok(())
    }

    /// Typed view of `authoritative_source`.
    pub fn authoritative(&self) -> AuthoritativeSource {
        AuthoritativeSource::parse(&self.authoritative_source).unwrap_or_default()
    }

    /// Alias for [`Self::authoritative`].
    pub fn authority(&self) -> AuthoritativeSource {
        self.authoritative()
    }

    /// Alias for [`Self::authoritative`].
    pub fn authoritative_source_enum(&self) -> AuthoritativeSource {
        self.authoritative()
    }

    /// Alias for the `conflict_resolution` field.
    pub fn merge_rule(&self) -> ConflictResolution {
        self.conflict_resolution
    }

    /// Alias for the `sync_direction` field.
    pub fn direction(&self) -> SyncDirection {
        self.sync_direction
    }
}

impl From<ConfigError> for SinkError {
    fn from(error: ConfigError) -> Self {
        SinkError::new(error.to_string())
    }
}
