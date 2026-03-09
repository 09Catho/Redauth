use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;
use reqwest::Client;
use std::collections::HashMap;

pub struct AuthorizationCodeReplayAttack;

#[async_trait]
impl Attack for AuthorizationCodeReplayAttack {
    fn name(&self) -> &'static str {
        "Authorization Code Replay"
    }

    fn description(&self) -> &'static str {
        "Attempts to exchange an authorization code that has already been used once."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6749 Section 4.1.2"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        let mut params = HashMap::new();
        params.insert("grant_type", "authorization_code");
        params.insert("code", &baseline.code);
        params.insert("client_id", &baseline.auth_params.client_id);
        params.insert("redirect_uri", &baseline.auth_params.redirect_uri);

        if let Some(verifier) = &baseline.auth_params.code_challenge {
             params.insert("code_verifier", verifier);
        }

        let req_ev = format!("POST {}\ncode={}", config.oauth.token_endpoint, baseline.code);
        let token_res = client.post(&config.oauth.token_endpoint)
            .form(&params)
            .send()
            .await;

        let mut vulnerable = false;
        let mut res_ev = String::new();

        if let Ok(res) = token_res {
             res_ev = format!("HTTP/1.1 {}\n", res.status());
             if res.status().is_success() {
                 vulnerable = true;
             }
             if let Ok(text) = res.text().await {
                 res_ev.push_str(&text);
             }
        }

        evidence.push(Evidence {
             step: "Attempt to exchange previously used authorization code".to_string(),
             expected: "Server should reject request and ideally invalidate the original token".to_string(),
             actual: if vulnerable { "Server issued another access token".to_string() } else { "Server rejected request".to_string() },
             request: Some(req_ev),
             response: Some(res_ev),
        });

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::High,
             evidence,
             description: self.description().to_string(),
             remediation: "Ensure authorization codes are single-use. If a code is replayed, revoke all tokens previously issued based on that code.".to_string(),
        }
    }
}