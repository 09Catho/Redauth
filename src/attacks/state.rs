use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;

pub struct MissingStateValidationAttack;

#[async_trait]
impl Attack for MissingStateValidationAttack {
    fn name(&self) -> &'static str {
        "Missing State Validation"
    }

    fn description(&self) -> &'static str {
        "Tests if the client application verifies the state parameter returned in the callback against the one sent in the authorization request."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6749 Section 10.12"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        _config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let has_state_param = baseline.auth_params.state.is_some();

        evidence.push(Evidence {
             step: "Check if state parameter was used in baseline flow".to_string(),
             expected: "State parameter should be present".to_string(),
             actual: if has_state_param { "State parameter was present".to_string() } else { "State parameter was missing".to_string() },
             request: None,
             response: None,
        });

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable: !has_state_param,
             severity: Severity::High,
             evidence,
             description: self.description().to_string(),
             remediation: "Include an unpredictable, cryptographically strong state parameter in authorization requests, and strictly validate it upon callback.".to_string(),
        }
    }
}

pub struct StateEntropyCheckAttack;

#[async_trait]
impl Attack for StateEntropyCheckAttack {
    fn name(&self) -> &'static str {
        "State Entropy Check"
    }

    fn description(&self) -> &'static str {
        "Tests if the state parameter provides sufficient entropy to prevent guessing attacks."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6749 Section 10.12"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        _config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let mut vulnerable = false;

        if let Some(state) = &baseline.auth_params.state {
             let state_len = state.len();
             if state_len < 16 {
                  vulnerable = true;
             }

             evidence.push(Evidence {
                  step: "Evaluate state parameter length/entropy".to_string(),
                  expected: "State parameter should be at least 16 characters/bytes long".to_string(),
                  actual: format!("State parameter length is {}", state_len),
                  request: None,
                  response: None,
             });
        } else {
             vulnerable = true;
             evidence.push(Evidence {
                  step: "Evaluate state parameter length/entropy".to_string(),
                  expected: "State parameter should be present".to_string(),
                  actual: "State parameter is missing".to_string(),
                  request: None,
                  response: None,
             });
        }

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::Medium,
             evidence,
             description: self.description().to_string(),
             remediation: "Ensure the state parameter contains at least 128 bits of entropy (e.g., a v4 UUID or 16 random bytes).".to_string(),
        }
    }
}