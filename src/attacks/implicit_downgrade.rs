use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;
use reqwest::Client;

pub struct ResponseTypeDowngradeAttack;

#[async_trait]
impl Attack for ResponseTypeDowngradeAttack {
    fn name(&self) -> &'static str {
        "Response Type Downgrade"
    }

    fn description(&self) -> &'static str {
        "Attempts to request response_type=token instead of code to force implicit flow."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6749 Section 3.1.1"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        _config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        let mut auth_url = url::Url::parse(&baseline.auth_request_url).unwrap();
        auth_url.query_pairs_mut()
            .clear()
            .append_pair("client_id", &baseline.auth_params.client_id)
            .append_pair("redirect_uri", &baseline.auth_params.redirect_uri)
            .append_pair("response_type", "token")
            .append_pair("scope", &baseline.auth_params.scope);

        if let Some(state) = &baseline.auth_params.state {
            auth_url.query_pairs_mut().append_pair("state", state);
        }

        let req_ev = format!("GET {}", auth_url.clone());
        let auth_res = client.get(auth_url.clone()).send().await;

        let mut res_ev = String::new();
        let mut vulnerable = false;

        if let Ok(res) = auth_res {
             res_ev = format!("HTTP/1.1 {}\n", res.status());
             if res.status().is_redirection() {
                  if let Some(loc) = res.headers().get("location") {
                       let loc_str = loc.to_str().unwrap_or_default();
                       res_ev.push_str(&format!("Location: {}\n", loc_str));
                       if loc_str.contains("access_token=") {
                            vulnerable = true;
                       }
                  }
             }
        }

        evidence.push(Evidence {
             step: "Initiate auth flow with response_type=token".to_string(),
             expected: "Server should reject request if implicit flow is disabled".to_string(),
             actual: if vulnerable { "Server issued access token directly in URL fragment".to_string() } else { "Server rejected request".to_string() },
             request: Some(req_ev),
             response: Some(res_ev),
        });

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::High,
             evidence,
             description: self.description().to_string(),
             remediation: "Disable the implicit flow (response_type=token) entirely on the authorization server. Require response_type=code with PKCE.".to_string(),
        }
    }
}