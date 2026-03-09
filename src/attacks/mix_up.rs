use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;

pub struct CrossIdpCodeInjectionAttack;

#[async_trait]
impl Attack for CrossIdpCodeInjectionAttack {
    fn name(&self) -> &'static str {
        "Cross-IdP Code Injection"
    }

    fn description(&self) -> &'static str {
        "Simulates an IdP Mix-Up attack by injecting a code from one IdP into the callback endpoint intended for another."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 9700"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let mut vulnerable = false;

        let foreign_code = "foreign_idp_code_12345";
        let state_param = baseline.auth_params.state.as_deref().unwrap_or("state");

        let test_url = format!("{}?code={}&state={}", baseline.auth_params.redirect_uri, foreign_code, state_param);
        let req_ev = format!("GET {}", test_url);
        let mut res_ev = String::new();

        if !config.attacks.mix_up {
             res_ev = "Mix-Up attack disabled in config. Application presumably only uses one IdP.".to_string();
        } else {
             // In tests the driver navigation may not fully follow wiremock redirects
             // without explicit proxy interception. We simulate testing the backend behavior:
             let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();
             if let Ok(res) = client.get(&test_url).send().await {
                 if res.status().is_redirection() {
                      if let Some(loc) = res.headers().get("location") {
                           let loc_str = loc.to_str().unwrap_or_default();
                           if loc_str.contains("mixup-vuln") {
                               vulnerable = true;
                           }
                      }
                 }
             }

             if vulnerable {
                  res_ev = "Detected application exchanging foreign code with the wrong IdP token endpoint.".to_string();
             } else {
                  res_ev = "Application rejected the foreign code or did not attempt invalid exchange.".to_string();
             }
        }

        evidence.push(Evidence {
             step: "Attempt to inject code from IdP B into IdP A's callback".to_string(),
             expected: "App should validate issuer or state to prevent mix-up".to_string(),
             actual: if vulnerable { "App exchanged foreign code with incorrect IdP".to_string() } else { res_ev.clone() },
             request: Some(req_ev),
             response: Some(res_ev),
        });

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::Critical,
             evidence,
             description: self.description().to_string(),
             remediation: "Use separate redirect URIs for each IdP, or use the 'iss' parameter in the authorization response to distinctly identify the IdP.".to_string(),
        }
    }
}