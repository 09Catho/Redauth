use anyhow::{Context, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::Path;

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TargetConfig {
    pub target: TargetSection,
    pub oauth: OauthSection,
    pub credentials: Option<CredentialsSection>,
    #[serde(default)]
    pub attacks: AttacksSection,
    #[serde(default)]
    pub output: OutputSection,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct TargetSection {
    pub name: String,
    pub base_url: String,
    pub login_url: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OauthSection {
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub client_id: String,
    pub redirect_uri: String,
    #[serde(default)]
    pub scopes: Vec<String>,
    #[serde(default = "default_response_type")]
    pub response_type: String,
    #[serde(default = "default_true")]
    pub pkce_enabled: bool,
}

fn default_response_type() -> String {
    "code".to_string()
}

fn default_true() -> bool {
    true
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct CredentialsSection {
    pub username: Option<String>,
    pub password: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct AttacksSection {
    #[serde(default = "default_true")]
    pub pkce: bool,
    #[serde(default = "default_true")]
    pub redirect_uri: bool,
    #[serde(default = "default_true")]
    pub state_fixation: bool,
    #[serde(default = "default_true")]
    pub token_substitution: bool,
    #[serde(default = "default_true")]
    pub replay: bool,
    #[serde(default = "default_true")]
    pub referrer_leakage: bool,
    #[serde(default = "default_true")]
    pub implicit_downgrade: bool,
    #[serde(default = "default_true")]
    pub mix_up: bool,
    #[serde(default = "default_true")]
    pub open_redirect: bool,
}

impl Default for AttacksSection {
    fn default() -> Self {
        Self {
            pkce: true,
            redirect_uri: true,
            state_fixation: true,
            token_substitution: true,
            replay: true,
            referrer_leakage: true,
            implicit_downgrade: true,
            mix_up: true,
            open_redirect: true,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
pub struct OutputSection {
    #[serde(default = "default_report_path")]
    pub report_path: String,
    #[serde(default = "default_json_path")]
    pub json_path: String,
}

fn default_report_path() -> String {
    "./oathbreaker_report.html".to_string()
}

fn default_json_path() -> String {
    "./oathbreaker_results.json".to_string()
}

impl Default for OutputSection {
    fn default() -> Self {
        Self {
            report_path: default_report_path(),
            json_path: default_json_path(),
        }
    }
}

impl TargetConfig {
    pub fn load<P: AsRef<Path>>(path: P) -> Result<Self> {
        let content = fs::read_to_string(&path)
            .with_context(|| format!("Failed to read config file: {}", path.as_ref().display()))?;
        let config: TargetConfig = toml::from_str(&content)
            .with_context(|| format!("Failed to parse TOML from config file: {}", path.as_ref().display()))?;
        Ok(config)
    }
}