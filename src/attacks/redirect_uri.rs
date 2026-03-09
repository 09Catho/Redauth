use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;
use reqwest::Client;

pub struct OpenRedirectPathTraversalAttack;

#[async_trait]
impl Attack for OpenRedirectPathTraversalAttack {
    fn name(&self) -> &'static str {
        "Open Redirect via Path Traversal"
    }

    fn description(&self) -> &'static str {
        "Tests if the authorization server accepts directory traversal sequences in the redirect_uri."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6749 Section 3.1.2"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        _config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let mut vulnerable = false;
        let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        let malicious_uris = vec![
            format!("{}/../evil", baseline.auth_params.redirect_uri),
            format!("{}%2F%2E%2E%2Fevil", baseline.auth_params.redirect_uri),
        ];

        for malicious_uri in malicious_uris {
             let mut auth_url = url::Url::parse(&baseline.auth_request_url).unwrap();
             auth_url.query_pairs_mut()
                 .clear()
                 .append_pair("client_id", &baseline.auth_params.client_id)
                 .append_pair("redirect_uri", &malicious_uri)
                 .append_pair("response_type", &baseline.auth_params.response_type)
                 .append_pair("scope", &baseline.auth_params.scope);

             if let Some(state) = &baseline.auth_params.state {
                 auth_url.query_pairs_mut().append_pair("state", state);
             }

             let req_ev = format!("GET {}", auth_url.clone());
             let auth_res = client.get(auth_url.clone()).send().await;

             let mut res_ev = String::new();
             let mut was_accepted = false;

             if let Ok(res) = auth_res {
                 res_ev = format!("HTTP/1.1 {}\n", res.status());
                 if res.status().is_redirection() {
                      if let Some(loc) = res.headers().get("location") {
                           let loc_str = loc.to_str().unwrap_or_default();
                           res_ev.push_str(&format!("Location: {}\n", loc_str));
                           if loc_str.contains("evil") {
                                was_accepted = true;
                                vulnerable = true;
                           }
                      }
                 } else if res.status().is_success() {
                     res_ev.push_str("Response body omitted");
                 }
             }

             evidence.push(Evidence {
                  step: format!("Initiate flow with redirect_uri={}", malicious_uri),
                  expected: "Server should reject request".to_string(),
                  actual: if was_accepted { "Server accepted redirect_uri".to_string() } else { "Server rejected request".to_string() },
                  request: Some(req_ev),
                  response: Some(res_ev),
             });
        }

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::High,
             evidence,
             description: self.description().to_string(),
             remediation: "Perform strict exact matching of the redirect_uri against registered values. Do not allow path traversal sequences.".to_string(),
        }
    }
}

pub struct SubdomainConfusionAttack;

#[async_trait]
impl Attack for SubdomainConfusionAttack {
    fn name(&self) -> &'static str {
        "Subdomain Confusion"
    }

    fn description(&self) -> &'static str {
        "Tests if the authorization server validates the redirect_uri host loosely, allowing attacker subdomains."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6749 Section 3.1.2"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        _config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let mut vulnerable = false;
        let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        let parsed_uri = url::Url::parse(&baseline.auth_params.redirect_uri).unwrap();
        let host = parsed_uri.host_str().unwrap_or("");

        let malicious_uris = vec![
            baseline.auth_params.redirect_uri.replace(host, &format!("evil.{}", host)),
            baseline.auth_params.redirect_uri.replace(host, &format!("{}.evil.com", host)),
        ];

        for malicious_uri in malicious_uris {
             let mut auth_url = url::Url::parse(&baseline.auth_request_url).unwrap();
             auth_url.query_pairs_mut()
                 .clear()
                 .append_pair("client_id", &baseline.auth_params.client_id)
                 .append_pair("redirect_uri", &malicious_uri)
                 .append_pair("response_type", &baseline.auth_params.response_type)
                 .append_pair("scope", &baseline.auth_params.scope);

             let req_ev = format!("GET {}", auth_url.clone());
             let auth_res = client.get(auth_url.clone()).send().await;

             let mut res_ev = String::new();
             let mut was_accepted = false;

             if let Ok(res) = auth_res {
                 res_ev = format!("HTTP/1.1 {}\n", res.status());
                 if res.status().is_redirection() {
                      if let Some(loc) = res.headers().get("location") {
                           let loc_str = loc.to_str().unwrap_or_default();
                           res_ev.push_str(&format!("Location: {}\n", loc_str));
                           if loc_str.contains("evil") {
                                was_accepted = true;
                                vulnerable = true;
                           }
                      }
                 }
             }

             evidence.push(Evidence {
                  step: format!("Initiate flow with redirect_uri={}", malicious_uri),
                  expected: "Server should reject request".to_string(),
                  actual: if was_accepted { "Server accepted redirect_uri".to_string() } else { "Server rejected request".to_string() },
                  request: Some(req_ev),
                  response: Some(res_ev),
             });
        }

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::High,
             evidence,
             description: self.description().to_string(),
             remediation: "Perform strict exact matching of the redirect_uri against registered values.".to_string(),
        }
    }
}