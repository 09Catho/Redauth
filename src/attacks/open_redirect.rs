use super::{Attack, AttackResult, Evidence, Severity};
use crate::browser::driver::BrowserDriver;
use crate::config::TargetConfig;
use crate::flow::runner::BaselineFlowResult;
use async_trait::async_trait;

pub struct PostLoginRedirectInjectionAttack;

#[async_trait]
impl Attack for PostLoginRedirectInjectionAttack {
    fn name(&self) -> &'static str {
        "Post-Login Redirect Injection"
    }

    fn description(&self) -> &'static str {
        "Tests if the client application accepts arbitrary redirect URLs after successful login."
    }

    fn cve_references(&self) -> Vec<&'static str> {
        vec![]
    }

    fn rfc_references(&self) -> Vec<&'static str> {
        vec!["RFC 6819"]
    }

    async fn run(
        &self,
        _baseline: &BaselineFlowResult,
        driver: &BrowserDriver,
        config: &TargetConfig,
    ) -> AttackResult {
        let mut evidence = Vec::new();
        let mut vulnerable = false;

        let payloads = vec![
            "?next=http://evil.com",
            "?returnTo=//evil.com",
            "?redirect=//\\evil.com",
        ];

        let client = reqwest::Client::builder().redirect(reqwest::redirect::Policy::none()).build().unwrap();

        for payload in payloads {
            let test_url = format!("{}{}", config.target.login_url, payload);
            let req_ev = format!("GET {}", test_url);

            let mut res_ev = String::new();
            let mut was_redirected = false;

            // First simulate driver behavior
            if let Ok(_) = driver.navigate(&test_url).await {
                if let Ok(current_url) = driver.current_url().await {
                    res_ev = format!("Ended up at: {}", current_url);
                    if current_url.contains("evil.com") {
                        was_redirected = true;
                        vulnerable = true;
                    }
                }
            } else {
                res_ev = "Failed to navigate or wait for redirection".to_string();
            }

            // In headless environments, simple mock server redirects may not always be
            // correctly followed/rendered as the final url. We double check with reqwest
            if !vulnerable {
                if let Ok(res) = client.get(&test_url).send().await {
                    if res.status().is_redirection() {
                        if let Some(loc) = res.headers().get("location") {
                            let loc_str = loc.to_str().unwrap_or_default();
                            if loc_str.contains("evil.com") {
                                vulnerable = true;
                                was_redirected = true;
                                res_ev = format!("Server redirected to: {}", loc_str);
                            }
                        }
                    } else if let Ok(text) = res.text().await {
                        // Sometimes the mock server returns 200 with the location if it's not a real redirect
                        if text.contains("evil.com") {
                             vulnerable = true;
                             was_redirected = true;
                        }
                    }
                }
            }

            evidence.push(Evidence {
                 step: format!("Navigate to login with payload: {}", payload),
                 expected: "App should reject redirect to evil.com".to_string(),
                 actual: if was_redirected { "App redirected to evil.com".to_string() } else { "App did not redirect to evil.com".to_string() },
                 request: Some(req_ev),
                 response: Some(res_ev),
            });

            if vulnerable {
                break;
            }
        }

        AttackResult {
             attack_name: self.name().to_string(),
             vulnerable,
             severity: Severity::High,
             evidence,
             description: self.description().to_string(),
             remediation: "Validate and sanitize all post-login redirect destinations against an allowlist of internal paths.".to_string(),
        }
    }
}