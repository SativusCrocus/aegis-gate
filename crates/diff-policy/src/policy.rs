use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum PolicyError {
    #[error("policy requires positive quorum and a grace window of at most 8760 hours")]
    InvalidLimits,
    #[error("I/O error reading policy.toml: {0}")]
    Io(#[from] std::io::Error),
    #[error("TOML parse error in policy.toml: {0}")]
    Toml(#[from] toml::de::Error),
    #[error("unsupported policy schema_version \"{0}\" (expected \"1.0\")")]
    UnsupportedSchemaVersion(String),
    #[error("invalid min_allowed_version semver \"{0}\": {1}")]
    InvalidMinVersion(String, String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum PolicyMode {
    Audit,
    Enforce,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PolicyWaiver {
    pub rule_id: String,
    pub artifact_pattern: String,
    pub ticket_id: String,
    pub approved_by: String,
    pub expires_at: DateTime<Utc>,
    #[serde(default)]
    pub reason: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct McpGuardrails {
    #[serde(default = "default_true")]
    pub forbid_plaintext_env_secrets: bool,
    #[serde(default = "default_true")]
    pub forbid_unvetted_workspace_mcp_commands: bool,
    #[serde(default = "default_allowed_mcp_commands")]
    pub allowed_mcp_commands: Vec<String>,
    #[serde(default = "default_forbidden_env_patterns")]
    pub forbidden_env_patterns: Vec<String>,
}

impl Default for McpGuardrails {
    fn default() -> Self {
        Self {
            forbid_plaintext_env_secrets: true,
            forbid_unvetted_workspace_mcp_commands: true,
            allowed_mcp_commands: default_allowed_mcp_commands(),
            forbidden_env_patterns: default_forbidden_env_patterns(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyConfig {
    pub schema_version: String,
    pub mode: PolicyMode,
    #[serde(default = "default_grace_window_hours")]
    pub grace_window_hours: u64,
    #[serde(default = "default_min_quorum_signers")]
    pub min_quorum_signers: usize,
    #[serde(default)]
    pub allowed_signers: Vec<String>,
    #[serde(default)]
    pub revoked_signers: Vec<String>,
    #[serde(default = "default_true")]
    pub require_native_code_signature: bool,
    #[serde(default)]
    pub min_allowed_version: Option<String>,
    #[serde(default = "default_require_fuses")]
    pub require_electron_fuses: Vec<String>,
    #[serde(default = "default_forbid_fuses")]
    pub forbid_electron_fuses: Vec<String>,
    #[serde(default = "default_true")]
    pub block_new_high_entropy_blobs: bool,
    #[serde(default = "default_max_addon_growth_kb")]
    pub max_unexplained_native_addon_growth_kb: u64,
    #[serde(default = "default_forbid_native_markers")]
    pub forbid_new_native_imports_or_markers: Vec<String>,
    #[serde(default = "default_allowed_endpoints")]
    pub allowed_first_party_endpoints: Vec<String>,
    #[serde(default)]
    pub mcp_guardrails: McpGuardrails,
    #[serde(default)]
    pub waivers: Vec<PolicyWaiver>,
}

impl Default for PolicyConfig {
    fn default() -> Self {
        Self {
            schema_version: "1.0".to_string(),
            mode: PolicyMode::Enforce,
            grace_window_hours: default_grace_window_hours(),
            min_quorum_signers: default_min_quorum_signers(),
            allowed_signers: Vec::new(),
            revoked_signers: Vec::new(),
            require_native_code_signature: true,
            min_allowed_version: None,
            require_electron_fuses: default_require_fuses(),
            forbid_electron_fuses: default_forbid_fuses(),
            block_new_high_entropy_blobs: true,
            max_unexplained_native_addon_growth_kb: default_max_addon_growth_kb(),
            forbid_new_native_imports_or_markers: default_forbid_native_markers(),
            allowed_first_party_endpoints: default_allowed_endpoints(),
            mcp_guardrails: McpGuardrails::default(),
            waivers: Vec::new(),
        }
    }
}

impl PolicyConfig {
    pub fn from_file(path: &Path) -> Result<Self, PolicyError> {
        let text = fs::read_to_string(path)?;
        Self::from_toml_str(&text)
    }

    pub fn from_toml_str(text: &str) -> Result<Self, PolicyError> {
        let cfg: PolicyConfig = toml::from_str(text)?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), PolicyError> {
        if self.min_quorum_signers == 0 || self.grace_window_hours > 8760 {
            return Err(PolicyError::InvalidLimits);
        }
        if self.schema_version != "1.0" {
            return Err(PolicyError::UnsupportedSchemaVersion(
                self.schema_version.clone(),
            ));
        }
        if let Some(ref min_ver) = self.min_allowed_version {
            semver::Version::parse(min_ver)
                .map_err(|e| PolicyError::InvalidMinVersion(min_ver.clone(), e.to_string()))?;
        }
        Ok(())
    }
}

fn default_true() -> bool {
    true
}

fn default_grace_window_hours() -> u64 {
    72
}

fn default_min_quorum_signers() -> usize {
    1
}

fn default_max_addon_growth_kb() -> u64 {
    250
}

fn default_require_fuses() -> Vec<String> {
    vec![
        "EnableCookieEncryption".to_string(),
        "EnableEmbeddedAsarIntegrityValidation".to_string(),
        "OnlyLoadAppFromAsar".to_string(),
    ]
}

fn default_forbid_fuses() -> Vec<String> {
    vec![
        "RunAsNode".to_string(),
        "EnableNodeOptionsEnvironmentVariable".to_string(),
        "EnableNodeCliInspectArguments".to_string(),
    ]
}

fn default_forbid_native_markers() -> Vec<String> {
    vec![
        "IORegistryEntrySearchCFProperty".to_string(),
        "SecKeyCreateRandomKey".to_string(),
        "proc_pidinfo".to_string(),
        "getifaddrs".to_string(),
        "CryptUnprotectData".to_string(),
        "PCP_EKPUB".to_string(),
        "PCP_SRKPUB".to_string(),
        "swift_addon.node".to_string(),
    ]
}

fn default_allowed_endpoints() -> Vec<String> {
    vec![
        "anthropic.com".to_string(),
        "claude.ai".to_string(),
        "openai.com".to_string(),
        "chatgpt.com".to_string(),
        "cursor.sh".to_string(),
        "cursor.com".to_string(),
        "x.ai".to_string(),
        "codeium.com".to_string(),
        "windsurf.com".to_string(),
    ]
}

fn default_allowed_mcp_commands() -> Vec<String> {
    vec!["uvx".to_string(), "docker".to_string()]
}

fn default_forbidden_env_patterns() -> Vec<String> {
    vec![
        "AWS_*".to_string(),
        "GITHUB_TOKEN".to_string(),
        "NPM_TOKEN".to_string(),
        "ANTHROPIC_API_KEY".to_string(),
        "OPENAI_API_KEY".to_string(),
        "SLACK_TOKEN".to_string(),
        "STRIPE_SECRET_KEY".to_string(),
    ]
}
