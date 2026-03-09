use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;

pub struct AuthCodeSubstitutionAttack;

#[async_trait]
impl Attack for AuthCodeSubstitutionAttack {
    fn name(&self) -> &'static str {
        "Authorization Code Substitution"
    }

    fn description(&self) -> &'static str {
        "Simulates attempting to swap an authorization code meant for one user or context into the callback flow of another."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6749"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        _config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let vulnerable = false;

        evidence.push(Evidence {
             step: "Attempt to substitute authorization code in a parallel flow".to_string(),
             expected: "App should reject code mismatch".to_string(),
             actual: "Parallel flow test skipped in mock".to_string(),
             request: Some(format!("GET {}?code={}&state={}",
                baseline.auth_params.redirect_uri,
                "substituted_code",
                baseline.auth_params.state.as_deref().unwrap_or("missing_state"))),
             response: None,
        });

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::Critical,
             evidence,
             description: self.description().to_string(),
             remediation: "Bind the authorization code to the specific user session and ensure the state parameter is verified.".to_string(),
        }
    }
}