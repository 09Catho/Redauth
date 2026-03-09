use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;
use reqwest::Client;
use std::collections::HashMap;

pub struct PkceDowngradeAttack;

#[async_trait]
impl Attack for PkceDowngradeAttack {
    fn name(&self) -> &'static str {
        "PKCE Downgrade"
    }

    fn description(&self) -> &'static str {
        "Attempts to initiate an auth flow without PKCE parameters when PKCE is normally required."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 7636", "RFC 9700"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        let mut auth_url = url::Url::parse(&baseline.auth_request_url).unwrap();
        auth_url.query_pairs_mut()
            .clear()
            .append_pair("client_id", &baseline.auth_params.client_id)
            .append_pair("redirect_uri", &baseline.auth_params.redirect_uri)
            .append_pair("response_type", &baseline.auth_params.response_type)
            .append_pair("scope", &baseline.auth_params.scope);

        if let Some(state) = &baseline.auth_params.state {
            auth_url.query_pairs_mut().append_pair("state", state);
        }

        let auth_res = client.get(auth_url.clone()).send().await;

        let mut vulnerable = false;
        let mut code_obtained = None;
        let req_evidence = format!("GET {}", auth_url.clone());
        let mut res_evidence = String::new();

        if let Ok(res) = auth_res {
            res_evidence = format!("HTTP/1.1 {}\n", res.status());
            if res.status().is_redirection() {
                if let Some(loc) = res.headers().get("location") {
                    let loc_str = loc.to_str().unwrap_or_default();
                    res_evidence.push_str(&format!("Location: {}\n", loc_str));

                    if let Ok(loc_url) = url::Url::parse(loc_str) {
                         if let Some(code) = loc_url.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.into_owned()) {
                             code_obtained = Some(code);
                         }
                    }
                }
            }
        }

        evidence.push(Evidence {
            step: "Initiate auth flow without code_challenge".to_string(),
            expected: "Server should reject request or redirect with error".to_string(),
            actual: if code_obtained.is_some() { "Server issued authorization code".to_string() } else { "Server rejected request".to_string() },
            request: Some(req_evidence),
            response: Some(res_evidence),
        });

        if let Some(code) = code_obtained {
            let mut params = HashMap::new();
            params.insert("grant_type", "authorization_code");
            params.insert("code", &code);
            params.insert("client_id", &baseline.auth_params.client_id);
            params.insert("redirect_uri", &baseline.auth_params.redirect_uri);

            let token_res = client.post(&config.oauth.token_endpoint)
                .form(&params)
                .send()
                .await;

            let req_ev2 = format!("POST {}\ncode={}", config.oauth.token_endpoint, code);
            let mut res_ev2 = String::new();

            if let Ok(res) = token_res {
                res_ev2 = format!("HTTP/1.1 {}\n", res.status());
                if res.status().is_success() {
                    vulnerable = true;
                }
                if let Ok(text) = res.text().await {
                    res_ev2.push_str(&text);
                }
            }

            evidence.push(Evidence {
                step: "Exchange code without code_verifier".to_string(),
                expected: "Server should reject request".to_string(),
                actual: if vulnerable { "Server issued access token".to_string() } else { "Server rejected request".to_string() },
                request: Some(req_ev2),
                response: Some(res_ev2),
            });
        }

        AttackResult {
            attack_name: self.name().to_string(),
            vulnerable,
            severity: Severity::Critical,
            evidence,
            description: self.description().to_string(),
            remediation: "Require PKCE (code_challenge and code_challenge_method) for all authorization requests and enforce code_verifier on token exchange.".to_string(),
        }
    }
}

pub struct PlainMethodDowngradeAttack;

#[async_trait]
impl Attack for PlainMethodDowngradeAttack {
    fn name(&self) -> &'static str {
        "Plain Method Downgrade"
    }

    fn description(&self) -> &'static str {
        "Attempts to change the PKCE challenge method from S256 to plain."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 7636"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult {
         let mut evidence = Vec::new();
         let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

         if baseline.auth_params.code_challenge.is_none() {
              return AttackResult {
                    attack_name: self.name().to_string(),
                    vulnerable: false,
                    severity: Severity::High,
                    evidence,
                    description: self.description().to_string(),
                    remediation: "Use S256 for PKCE challenge method.".to_string(),
              };
         }

         let challenge = baseline.auth_params.code_challenge.as_ref().unwrap();

         let mut auth_url = url::Url::parse(&baseline.auth_request_url).unwrap();
         auth_url.query_pairs_mut()
             .clear()
             .append_pair("client_id", &baseline.auth_params.client_id)
             .append_pair("redirect_uri", &baseline.auth_params.redirect_uri)
             .append_pair("response_type", &baseline.auth_params.response_type)
             .append_pair("scope", &baseline.auth_params.scope)
             .append_pair("code_challenge", challenge)
             .append_pair("code_challenge_method", "plain");

         if let Some(state) = &baseline.auth_params.state {
             auth_url.query_pairs_mut().append_pair("state", state);
         }

         let auth_res = client.get(auth_url.clone()).send().await;

         let mut vulnerable = false;
         let mut code_obtained = None;

         if let Ok(res) = auth_res {
             if res.status().is_redirection() {
                 if let Some(loc) = res.headers().get("location") {
                     let loc_str = loc.to_str().unwrap_or_default();
                     if let Ok(loc_url) = url::Url::parse(loc_str) {
                          if let Some(code) = loc_url.query_pairs().find(|(k, _)| k == "code").map(|(_, v)| v.into_owned()) {
                              code_obtained = Some(code);
                          }
                     }
                 }
             }
         }

         evidence.push(Evidence {
             step: "Initiate auth flow with code_challenge_method=plain".to_string(),
             expected: "Server should reject request".to_string(),
             actual: if code_obtained.is_some() { "Server issued authorization code".to_string() } else { "Server rejected request".to_string() },
             request: None,
             response: None,
         });

         if let Some(code) = code_obtained {
             let mut params = HashMap::new();
             params.insert("grant_type", "authorization_code");
             params.insert("code", &code);
             params.insert("client_id", &baseline.auth_params.client_id);
             params.insert("redirect_uri", &baseline.auth_params.redirect_uri);
             params.insert("code_verifier", challenge);

             let token_res = client.post(&config.oauth.token_endpoint)
                 .form(&params)
                 .send()
                 .await;

             if let Ok(res) = token_res {
                 if res.status().is_success() {
                     vulnerable = true;
                 }
             }

             evidence.push(Evidence {
                 step: "Exchange code using challenge as verifier".to_string(),
                 expected: "Server should reject request".to_string(),
                 actual: if vulnerable { "Server issued access token".to_string() } else { "Server rejected request".to_string() },
                 request: None,
                 response: None,
             });
         }

         AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::High,
             evidence,
             description: self.description().to_string(),
             remediation: "Reject authorization requests that use code_challenge_method=plain. Only accept S256.".to_string(),
         }
    }
}

pub struct CodeChallengeSubstitutionAttack;

#[async_trait]
impl Attack for CodeChallengeSubstitutionAttack {
    fn name(&self) -> &'static str {
        "Code Challenge Substitution"
    }

    fn description(&self) -> &'static str {
        "Attempts to exchange a code with a valid code_verifier that doesn't match the original challenge."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 7636"]
    }

    async fn run(
        &self,
        baseline: &BaselineFlowResult,
        _driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let client = Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        let fake_verifier = "a".repeat(43);

        let mut params = HashMap::new();
        params.insert("grant_type", "authorization_code");
        params.insert("code", &baseline.code);
        params.insert("client_id", &baseline.auth_params.client_id);
        params.insert("redirect_uri", &baseline.auth_params.redirect_uri);
        params.insert("code_verifier", &fake_verifier);

        let token_res = client.post(&config.oauth.token_endpoint)
            .form(&params)
            .send()
            .await;

        let mut vulnerable = false;
        let req_ev = format!("POST {}\ncode={}\ncode_verifier={}", config.oauth.token_endpoint, baseline.code, fake_verifier);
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
             step: "Exchange code with mismatched code_verifier".to_string(),
             expected: "Server should reject request".to_string(),
             actual: if vulnerable { "Server issued access token".to_string() } else { "Server rejected request".to_string() },
             request: Some(req_ev),
             response: Some(res_ev),
        });

        AttackResult {
            attack_name: self.name().to_string(),
            vulnerable,
            severity: Severity::Critical,
            evidence,
            description: self.description().to_string(),
            remediation: "Verify that the code_verifier matches the code_challenge provided during authorization.".to_string(),
        }
    }
}

pub struct MissingVerifierAcceptanceAttack;

#[async_trait]
impl Attack for MissingVerifierAcceptanceAttack {
    fn name(&self) -> &'static str {
        "Missing Verifier Acceptance"
    }

    fn description(&self) -> &'static str {
        "Attempts to exchange a code without a code_verifier when a code_challenge was provided during authorization."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 7636"]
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

        let token_res = client.post(&config.oauth.token_endpoint)
            .form(&params)
            .send()
            .await;

        let mut vulnerable = false;
        let req_ev = format!("POST {}\ncode={}", config.oauth.token_endpoint, baseline.code);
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
             step: "Exchange code without code_verifier".to_string(),
             expected: "Server should reject request".to_string(),
             actual: if vulnerable { "Server issued access token".to_string() } else { "Server rejected request".to_string() },
             request: Some(req_ev),
             response: Some(res_ev),
        });

        AttackResult {
            attack_name: self.name().to_string(),
            vulnerable,
            severity: Severity::Critical,
            evidence,
            description: self.description().to_string(),
            remediation: "Require a code_verifier if a code_challenge was provided in the authorization request.".to_string(),
        }
    }
}