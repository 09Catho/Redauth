use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use crate::config::TargetConfig;
use crate::browser::driver::BrowserDriver;
use crate::flow::runner::BaselineFlowResult;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum Severity {
    Critical,
    High,
    Medium,
    Low,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Evidence {
    pub step: String,
    pub expected: String,
    pub actual: String,
    pub request: Option<String>,
    pub response: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttackResult {
    pub attack_name: String,
    pub vulnerable: bool,
    pub severity: Severity,
    pub evidence: Vec<Evidence>,
    pub description: String,
    pub remediation: String,
}

pub mod pkce;
pub mod redirect_uri;
pub mod replay;
pub mod state;
pub mod token_substitution;
pub mod referrer_leakage;
pub mod implicit_downgrade;
pub mod mix_up;
pub mod open_redirect;

#[async_trait]
pub trait Attack {
    fn name(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn cve_references(&self) -> Vec<&'static str>;
    fn rfc_references(&self) -> Vec<&'static str>;

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult;
}